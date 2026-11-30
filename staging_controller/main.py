from __future__ import annotations

import base64
import hmac
import json
import logging
import os
import re
import tempfile
import time
import threading
import sqlite3
from contextlib import contextmanager
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

import docker
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

TOKEN = os.getenv("STAGING_CONTROLLER_TOKEN", "")
STAGING_API_URL = os.getenv("STAGING_API_URL", "http://api:8000").rstrip("/")
STATE_PATH = os.getenv("STAGING_STATE_PATH", "/var/lib/staging/state.sqlite3")
logger = logging.getLogger("staging-controller")
MAX_SOURCE_BYTES = 100 * 1024
client = docker.from_env()
app = FastAPI(title="AI SRE Local Staging Controller", version="1.1.0")
deploy_lock = threading.Lock()


class DeployRequest(BaseModel):
    deployment_id: str = Field(min_length=1, max_length=80)
    workspace_id: UUID
    repository: str = Field(min_length=3, max_length=200)
    pull_request_number: int = Field(ge=1)
    head_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    approval_mode: Literal["solo", "dual"] = "dual"


@contextmanager
def db():
    Path(STATE_PATH).parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(STATE_PATH, timeout=20)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("""CREATE TABLE IF NOT EXISTS staging_deployments (
            deployment_id TEXT PRIMARY KEY, pr_number INTEGER NOT NULL, head_sha TEXT NOT NULL,
            container_id TEXT NOT NULL, container_name TEXT NOT NULL, network_name TEXT NOT NULL,
            staging_url TEXT NOT NULL, status TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 0,
            created_at REAL NOT NULL, details TEXT NOT NULL DEFAULT '{}'
        )""")
        connection.commit()
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def get_verified_source(body: DeployRequest) -> bytes:
    """Ask the API to revalidate workspace approval and return bounded source.

    The staging controller has Docker-socket access and must never receive a
    workspace GitHub credential. The API retains the credential and performs
    the live GitHub/approval checks on every call.
    """
    if not TOKEN:
        raise HTTPException(503, "Staging controller authentication is not configured")

    payload = {
        "workspace_id": str(body.workspace_id),
        "repository": body.repository,
        "pull_request_number": body.pull_request_number,
        "head_sha": body.head_sha,
        "approval_mode": body.approval_mode,
    }
    request = urllib.request.Request(
        f"{STAGING_API_URL}/internal/staging/source",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {TOKEN}",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            result = json.loads(response.read(150_000).decode("utf-8"))
    except urllib.error.HTTPError as error:
        try:
            detail = json.loads(error.read(4_000).decode("utf-8")).get(
                "detail", "API rejected staging verification"
            )
        except Exception:
            detail = "API rejected staging verification"
        raise HTTPException(
            status_code=error.code if 400 <= error.code < 600 else 502,
            detail=str(detail)[:1000],
        ) from error
    except (urllib.error.URLError, TimeoutError):
        raise HTTPException(
            502,
            "Could not reach the API for live staging approval verification",
        ) from None
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise HTTPException(502, "API returned an invalid staging verification response")

    if not isinstance(result, dict):
        raise HTTPException(502, "API returned an invalid staging verification response")
    if (
        result.get("repository") != body.repository
        or result.get("pull_request_number") != body.pull_request_number
        or result.get("head_sha") != body.head_sha
    ):
        raise HTTPException(
            409,
            "API verification response does not match the requested repository, PR and commit.",
        )
    source_base64 = result.get("source_base64")
    if not isinstance(source_base64, str) or not source_base64:
        raise HTTPException(502, "API did not return the verified staging source")
    try:
        source_bytes = base64.b64decode(source_base64, validate=True)
        source = source_bytes.decode("utf-8")
        compile(source, "apps/demo/main.py", "exec")
    except (ValueError, UnicodeDecodeError, SyntaxError) as error:
        raise HTTPException(422, "API returned invalid verified staging source") from error
    if not source_bytes or len(source_bytes) > MAX_SOURCE_BYTES:
        raise HTTPException(413, "Staging source is empty or exceeds 100 KB")
    return source_bytes


def health_check(container, timeout_seconds: int = 60) -> bool:
    deadline = time.monotonic() + timeout_seconds
    script = (
        "import json,urllib.request;"
        "h=json.load(urllib.request.urlopen('http://127.0.0.1:8000/health',timeout=2));"
        "assert h.get('status')=='healthy';"
        "r=json.load(urllib.request.urlopen('http://127.0.0.1:8000/demo/ok',timeout=2));"
        "assert r.get('status')=='success'"
    )
    while time.monotonic() < deadline:
        container.reload()
        if container.status == "exited":
            return False
        result = container.exec_run(["python", "-c", script], demux=True)
        if result.exit_code == 0:
            return True
        time.sleep(2)
    return False


def require_token(authorization: str | None) -> None:
    supplied = authorization.removeprefix("Bearer ").strip() if authorization else ""
    if not TOKEN or not hmac.compare_digest(supplied, TOKEN):
        raise HTTPException(401, "Invalid staging controller token")


@app.get("/health")
def health():
    return {"status": "healthy", "docker": client.ping()}


def _deploy_locked(body: DeployRequest, authorization: str | None = None):
    require_token(authorization)
    source = get_verified_source(body)
    with db() as connection:
        old = connection.execute(
            "SELECT * FROM staging_deployments WHERE deployment_id=?",
            (body.deployment_id,),
        ).fetchone()
        if old and old["status"] == "healthy":
            return {
                "status": "healthy",
                "staging_url": old["staging_url"],
                "deployed_sha": old["head_sha"],
                "container_id": old["container_id"],
                "idempotent": True,
            }

    safe_sha = body.head_sha[:12]
    container_name = f"sre-staging-pr{body.pull_request_number}-{safe_sha}"
    network_name = f"sre-staging-pr{body.pull_request_number}-{safe_sha}"
    image_tag = f"ai-sre-staging-demo:pr{body.pull_request_number}-{safe_sha}"
    created_container = None
    created_network = None
    network_created = False
    try:
        with tempfile.TemporaryDirectory(prefix="sre-staging-build-") as directory:
            context = Path(directory)
            (context / "main.py").write_bytes(source)
            (context / "requirements.txt").write_text(
                "fastapi==0.115.12\nuvicorn[standard]==0.34.2\nprometheus-client==0.21.1\n"
            )
            (context / "Dockerfile").write_text("""FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 LOG_DIRECTORY=/tmp/sre
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --system --uid 10001 --no-create-home appuser
COPY --chown=10001:10001 main.py .
USER 10001:10001
EXPOSE 8000
CMD ["uvicorn","main:app","--host","0.0.0.0","--port","8000"]
""")
            client.images.build(path=directory, tag=image_tag, rm=True, forcerm=True)
        try:
            created_network = client.networks.get(network_name)
        except docker.errors.NotFound:
            created_network = client.networks.create(
                network_name,
                driver="bridge",
                internal=True,
                labels={"managed-by": "ai-sre-staging"},
            )
            network_created = True
        created_container = client.containers.run(
            image_tag,
            name=container_name,
            detach=True,
            network=network_name,
            ports={"8000/tcp": ("127.0.0.1", 0)},
            read_only=True,
            user="10001:10001",
            tmpfs={"/tmp": "rw,noexec,nosuid,size=32m"},
            mem_limit="256m",
            nano_cpus=500_000_000,
            pids_limit=64,
            cap_drop=["ALL"],
            security_opt=["no-new-privileges:true"],
            restart_policy={"Name": "no"},
            labels={
                "managed-by": "ai-sre-staging",
                "pr": str(body.pull_request_number),
                "sha": body.head_sha,
                "deployment-id": body.deployment_id,
            },
        )
        if not health_check(created_container):
            raise HTTPException(502, "Staging container failed /health and /demo/ok verification")
        # Revalidate live GitHub state and approvals after build/startup. The
        # API retains the GitHub credential; the controller receives source
        # bytes only and refuses activation if the returned snapshot changed.
        if get_verified_source(body) != source:
            raise HTTPException(
                409,
                "Verified staging source changed during startup; refusing activation.",
            )
        created_container.reload()
        binding = created_container.attrs["NetworkSettings"]["Ports"]["8000/tcp"][0]
        staging_url = f"http://127.0.0.1:{binding['HostPort']}"
        with db() as connection:
            connection.execute(
                "UPDATE staging_deployments SET active=0 WHERE pr_number=?",
                (body.pull_request_number,),
            )
            connection.execute(
                """INSERT OR REPLACE INTO staging_deployments
                (deployment_id,pr_number,head_sha,container_id,container_name,network_name,
                 staging_url,status,active,created_at,details)
                VALUES (?,?,?,?,?,?,?,'healthy',1,?,?)""",
                (
                    body.deployment_id,
                    body.pull_request_number,
                    body.head_sha,
                    created_container.id,
                    container_name,
                    network_name,
                    staging_url,
                    time.time(),
                    json.dumps({"health": "/health", "regression": "/demo/ok"}),
                ),
            )
            # Retain the two newest healthy containers per PR for rollback.
            stale = connection.execute(
                """SELECT container_id,network_name FROM staging_deployments
                WHERE pr_number=? ORDER BY created_at DESC LIMIT -1 OFFSET 2""",
                (body.pull_request_number,),
            ).fetchall()
            connection.execute(
                """DELETE FROM staging_deployments WHERE pr_number=?
                AND deployment_id NOT IN (SELECT deployment_id FROM staging_deployments
                WHERE pr_number=? ORDER BY created_at DESC LIMIT 2)""",
                (body.pull_request_number, body.pull_request_number),
            )
        for item in stale:
            try:
                client.containers.get(item["container_id"]).remove(force=True)
            except docker.errors.NotFound:
                pass
            except Exception:
                logger.exception("Could not remove stale staging container %s", item["container_id"])
            try:
                client.networks.get(item["network_name"]).remove()
            except docker.errors.NotFound:
                pass
            except Exception:
                logger.exception("Could not remove stale staging network %s", item["network_name"])
        return {
            "status": "healthy",
            "staging_url": staging_url,
            "deployed_sha": body.head_sha,
            "container_id": created_container.id,
            "health_status": "health_and_regression_passed",
            "idempotent": False,
        }
    except Exception:
        if created_container is not None:
            try:
                created_container.remove(force=True)
            except Exception:
                pass
        if network_created and created_network is not None:
            try:
                created_network.remove()
            except Exception:
                pass
        raise


@app.post("/deploy")
def deploy(body: DeployRequest, authorization: str | None = Header(default=None)):
    require_token(authorization)
    with deploy_lock:
        return _deploy_locked(body, authorization)


@app.post("/rollback/{deployment_id}")
def rollback(deployment_id: str, authorization: str | None = Header(default=None)):
    require_token(authorization)
    with deploy_lock, db() as connection:
        target = connection.execute(
            "SELECT * FROM staging_deployments WHERE deployment_id=? AND status='healthy'",
            (deployment_id,),
        ).fetchone()
        if not target:
            raise HTTPException(404, "Healthy rollback target not found")
        try:
            container = client.containers.get(target["container_id"])
            if container.status != "running" or not health_check(container, timeout_seconds=12):
                raise HTTPException(409, "Rollback target container failed health verification")
        except docker.errors.NotFound as exc:
            raise HTTPException(409, "Rollback target container no longer exists") from exc
        connection.execute(
            "UPDATE staging_deployments SET active=0 WHERE pr_number=?",
            (target["pr_number"],),
        )
        connection.execute(
            "UPDATE staging_deployments SET active=1 WHERE deployment_id=?",
            (deployment_id,),
        )
        return {
            "status": "healthy",
            "staging_url": target["staging_url"],
            "deployed_sha": target["head_sha"],
            "health_status": "rollback_target_verified",
        }
