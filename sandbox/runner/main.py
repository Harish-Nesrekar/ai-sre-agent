import io
import os
import re
import hmac
import tarfile
import logging
from pathlib import PurePosixPath
from typing import Literal

import docker
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sandbox-runner")

app = FastAPI(title="AI SRE Sandbox Runner")

SANDBOX_IMAGES = {
    "python": os.getenv("SANDBOX_IMAGE_PYTHON", "ai-sre-sandbox-base:latest"),
    "javascript": os.getenv("SANDBOX_IMAGE_JAVASCRIPT", "ai-sre-sandbox-javascript:latest"),
    "typescript": os.getenv("SANDBOX_IMAGE_TYPESCRIPT", "ai-sre-sandbox-typescript:latest"),
    "java": os.getenv("SANDBOX_IMAGE_JAVA", "ai-sre-sandbox-java:latest"),
}
SANDBOX_RUNNER_TOKEN = os.getenv("SANDBOX_RUNNER_TOKEN", "").strip()

MAX_FILES = 30
MAX_FILE_SIZE = 100_000
MAX_TOTAL_SIZE = 500_000
MAX_OUTPUT_SIZE = 20_000
EXECUTION_TIMEOUT_SECONDS = 25
EXECUTION_KILL_GRACE_SECONDS = 3

LANGUAGE_EXTENSIONS = {
    "python": {".py", ".txt"},
    "javascript": {".js", ".mjs", ".cjs"},
    "typescript": {".ts", ".mts", ".cts"},
    "java": {".java"},
}

TEST_PATTERNS = {
    "python": re.compile(r"tests/test_[A-Za-z0-9_]+\.py"),
    "javascript": re.compile(r"tests/(?:[A-Za-z0-9_/-]+/)?[A-Za-z0-9_.-]+\.(?:test|spec)\.(?:js|mjs|cjs)"),
    "typescript": re.compile(r"tests/(?:[A-Za-z0-9_/-]+/)?[A-Za-z0-9_.-]+\.(?:test|spec)\.(?:ts|mts|cts)"),
    "java": re.compile(r"tests/(?:[A-Za-z0-9_/-]+/)?[A-Za-z0-9_]+Tests?\.java"),
}

docker_client = docker.from_env(timeout=75)


class SandboxRequest(BaseModel):
    language: Literal["python", "javascript", "typescript", "java"] = "python"
    files: dict[str, str] = Field(min_length=2, max_length=MAX_FILES)


def validate_files(language, files):
    if language not in LANGUAGE_EXTENSIONS:
        raise ValueError("Unsupported sandbox language")

    validated = {}
    total_size = 0
    has_application_source = False
    has_test = False
    allowed_extensions = LANGUAGE_EXTENSIONS[language]

    for filename, content in files.items():
        path = PurePosixPath(filename)

        if path.is_absolute() or ".." in path.parts or not path.parts:
            raise ValueError("Unsafe file path")
        if not (filename.startswith("apps/") or filename.startswith("tests/")):
            raise ValueError("Files must be inside apps/ or tests/")
        if any(part.startswith(".") for part in path.parts):
            raise ValueError("Hidden paths are not allowed")
        if path.suffix not in allowed_extensions:
            raise ValueError(f"Unsupported {language} file extension: {path.suffix}")
        if not re.fullmatch(r"[A-Za-z0-9_./-]+", filename):
            raise ValueError("File path contains unsupported characters")
        if not isinstance(content, str):
            raise ValueError("File content must be text")

        encoded = content.encode("utf-8")
        if len(encoded) > MAX_FILE_SIZE:
            raise ValueError(f"File too large: {filename}")

        total_size += len(encoded)
        if total_size > MAX_TOTAL_SIZE:
            raise ValueError("Total source size exceeds the limit")

        if filename.startswith("apps/"):
            has_application_source = True
        if TEST_PATTERNS[language].fullmatch(filename):
            has_test = True
        validated[filename] = encoded

    # Python 3.12 unittest discovery requires the start directory to be importable.
    if language == "python":
        validated.setdefault("tests/__init__.py", b"")

    if not has_application_source:
        raise ValueError("At least one application source file under apps/ is required")
    if not has_test:
        raise ValueError(f"A valid {language} test file under tests/ is required")

    return validated


def create_archive(files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        directories = set()
        for filename in files:
            parent = PurePosixPath(filename).parent
            while str(parent) != ".":
                directories.add(str(parent))
                parent = parent.parent

        for directory in sorted(directories):
            info = tarfile.TarInfo(name=directory + "/")
            info.type = tarfile.DIRTYPE
            info.mode = 0o755
            info.uid = 10001
            info.gid = 10001
            archive.addfile(info)

        for filename, content in files.items():
            info = tarfile.TarInfo(name=filename)
            info.size = len(content)
            info.mode = 0o644
            info.uid = 10001
            info.gid = 10001
            info.type = tarfile.REGTYPE
            archive.addfile(info, io.BytesIO(content))

    buffer.seek(0)
    return buffer.getvalue()


def _test_files(files, language):
    return sorted(
        name for name in files
        if name.startswith("tests/") and TEST_PATTERNS[language].fullmatch(name)
    )


def _bounded_command(command):
    """Run one compiler/test command with a hard process-group timeout."""
    return [
        "timeout",
        "--signal=TERM",
        f"--kill-after={EXECUTION_KILL_GRACE_SECONDS}s",
        f"{EXECUTION_TIMEOUT_SECONDS}s",
        *command,
    ]


def _execution_steps(language, files):
    source_files = sorted(name for name in files if name.startswith("apps/"))
    test_files = _test_files(files, language)

    if language == "python":
        return [[
            "python", "-m", "unittest", "discover",
            "-s", "/workspace/tests", "-p", "test_*.py", "-v",
        ]]

    if language == "javascript":
        return [["node", "--test", *test_files]]

    if language == "typescript":
        return [
            [
                "tsc", "--noEmit", "--target", "ES2022",
                "--module", "NodeNext", "--moduleResolution", "NodeNext", "--skipLibCheck",
                "--typeRoots", "/usr/local/lib/node_modules/@types",
                "--allowImportingTsExtensions",
                *source_files, *test_files,
            ],
            ["node", "--experimental-strip-types", "--test", *test_files],
        ]

    if language == "java":
        java_files = source_files + test_files
        return [
            [
                "javac", "-cp", "/opt/junit-platform-console-standalone.jar",
                "-d", "/tmp", *java_files,
            ],
            [
                "java", "-jar", "/opt/junit-platform-console-standalone.jar",
                "execute", "--class-path", "/tmp",
                "--scan-class-path",
            ],
        ]

    raise ValueError("Unsupported sandbox language")


@app.get("/health")
def health():
    try:
        docker_client.ping()
        available = {}
        for language, image in SANDBOX_IMAGES.items():
            docker_client.images.get(image)
            available[language] = image
        return {"status": "ready", "docker": "connected", "sandbox_images": available}
    except Exception as error:
        raise HTTPException(
            status_code=503,
            detail=f"Sandbox unavailable: {str(error)[:300]}",
        )


def authenticate_runner_request(authorization: str | None):
    if not SANDBOX_RUNNER_TOKEN:
        raise HTTPException(
            status_code=503,
            detail="Sandbox runner authentication is not configured",
        )

    scheme, separator, supplied_token = (authorization or "").partition(" ")
    supplied = supplied_token.strip().encode("utf-8")
    expected = SANDBOX_RUNNER_TOKEN.encode("utf-8")
    if (
        not separator
        or scheme.lower() != "bearer"
        or not hmac.compare_digest(supplied, expected)
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing sandbox runner token",
            headers={"WWW-Authenticate": "Bearer"},
        )


@app.post("/run")
def run_tests(
    request: SandboxRequest,
    authorization: str | None = Header(default=None),
):
    authenticate_runner_request(authorization)
    container = None

    try:
        language = request.language
        files = validate_files(language, request.files)
        image = SANDBOX_IMAGES[language]
        archive = create_archive(files)

        container = docker_client.containers.create(
            image=image,
            command=["sleep", "300"],
            working_dir="/workspace",
            user="10001:10001",
            network_mode="none",
            # Docker put_archive requires a writable container rootfs.
            # The only writable workspace is the bounded tmpfs mounted below;
            # execution remains non-root, capability-free, and network-isolated.
            read_only=False,
            mem_limit="512m",
            nano_cpus=1_000_000_000,
            pids_limit=128,
            cap_drop=["ALL"],
            security_opt=["no-new-privileges:true"],
            tmpfs={
                "/tmp": "rw,noexec,nosuid,nodev,size=64m",
                "/workspace": "rw,noexec,nosuid,nodev,size=128m,uid=10001,gid=10001,mode=755",
                "/var/log/sre": "rw,noexec,nosuid,nodev,size=16m,uid=10001,gid=10001,mode=755",
            },
            labels={"app": "ai-sre-agent", "purpose": "isolated-test", "language": language},
        )
        container.start()

        # Docker's archive API extracts into the container root filesystem and
        # does not reliably target a tmpfs mount point. Stage in /var/tmp, then
        # copy from inside the container into the isolated /workspace tmpfs.
        if not container.put_archive("/var/tmp", archive):
            raise RuntimeError("Could not transfer source archive into sandbox staging directory")

        transfer = container.exec_run(
            ["sh", "-c", "cp -a /var/tmp/apps /workspace/ && cp -a /var/tmp/tests /workspace/ && rm -rf /var/tmp/apps /var/tmp/tests"],
            user="10001:10001",
            stdout=True,
            stderr=True,
        )
        transfer_output = transfer.output or b""
        if isinstance(transfer_output, tuple):
            transfer_output = b"".join(part or b"" for part in transfer_output)
        if transfer.exit_code != 0:
            raise RuntimeError("Could not stage source files into isolated workspace: " + transfer_output.decode("utf-8", errors="replace"))

        # Verify the payload is visible before invoking any language runtime.
        verification = container.exec_run(
            ["sh", "-c", "printf 'PWD='; pwd; printf 'WORKSPACE='; stat -c '%A %u:%g %n' /workspace; printf 'CONTENTS\n'; find /workspace -maxdepth 4 -printf '%y %u:%g %p\n' | head -80; printf 'MOUNT='; grep ' /workspace ' /proc/mounts || true"],
            user="10001:10001",
            stdout=True,
            stderr=True,
        )
        verification_output = verification.output or b""
        if isinstance(verification_output, tuple):
            verification_output = b"".join(part or b"" for part in verification_output)
        detail = verification_output.decode("utf-8", errors="replace")
        if verification.exit_code != 0 or not ("/workspace/apps" in detail and "/workspace/tests" in detail):
            logger.error("Sandbox workspace verification failed: exit=%s details=%s", verification.exit_code, detail)
            raise RuntimeError(f"Sandbox source transfer verification failed (exit={verification.exit_code}): {detail[:450]}")

        output_parts = []
        exit_code = 0
        timed_out = False
        for command in _execution_steps(language, files):
            bounded_command = _bounded_command(command)
            execution = container.exec_run(
                bounded_command,
                workdir="/workspace",
                user="10001:10001",
                stdout=True,
                stderr=True,
                demux=False,
                tty=False,
            )
            raw = execution.output or b""
            if isinstance(raw, tuple):
                raw = b"".join(part or b"" for part in raw)
            output_parts.append(raw.decode("utf-8", errors="replace"))
            exit_code = execution.exit_code
            if exit_code == 124:
                timed_out = True
                output_parts.append(
                    f"\nTEST_TIMEOUT: command exceeded {EXECUTION_TIMEOUT_SECONDS} seconds\n"
                )
                break
            if exit_code != 0:
                break

        output = "".join(output_parts)[-MAX_OUTPUT_SIZE:]
        logger.info(
            "Sandbox execution completed: language=%s exit_code=%s",
            language, exit_code,
        )
        return {
            "passed": exit_code == 0,
            "exit_code": exit_code,
            "language": language,
            "timed_out": timed_out,
            "output": output,
        }

    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    except Exception as error:
        logger.exception("Sandbox execution failed")
        raise HTTPException(
            status_code=500,
            detail=f"Sandbox execution failed: {str(error)[:500]}",
        )
    finally:
        if container is not None:
            try:
                container.remove(force=True)
            except Exception:
                logger.exception("Could not remove sandbox container")
