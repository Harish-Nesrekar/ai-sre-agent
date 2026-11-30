"""Workspace-isolated GitHub source discovery and verified PR creation.

GitHub credentials are decrypted and used only inside the API process. The
worker receives bounded source snapshots, never a GitHub credential.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
from typing import Any
from urllib.parse import quote
from uuid import UUID

import psycopg
from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field
from psycopg.types.json import Jsonb

from github_integrations import github_api_request, normalize_repository
from workspace_github_runtime import workspace_github_token
from source_safety import contains_secret_material


DATABASE_URL = os.environ["DATABASE_URL"]
WORKER_API_TOKEN = os.getenv("WORKER_API_TOKEN", "").strip()

router = APIRouter()

_SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_MAX_CANDIDATES = 20
_MAX_SOURCE_BYTES = 48_000
_MAX_TOTAL_SOURCE_BYTES = 350_000
_MAX_PATCH_BYTES = 100_000

_EXCLUDED_PARTS = {
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    "site-packages",
    "migrations",
    "tests",
    "test",
    "fixtures",
    "generated",
    "dist",
    "build",
}

_EXCLUDED_NAMES = {
    "__init__.py", "conftest.py", "package-lock.json", "pnpm-lock.yaml",
    "yarn.lock", "bun.lockb",
}
_SUPPORTED_SOURCE_SUFFIXES = {".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"}
# Static sites commonly keep their browser entry point at the repository root
# (for example, GitHub Pages repositories with /app.js). Keep this exception
# narrow: root-level JavaScript/TypeScript only; Python and arbitrary root files
# remain outside the automatic-repair source scope.
_ROOT_BROWSER_SUFFIXES = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"}


class RepositoryDiscoveryRequest(BaseModel):
    task_id: UUID
    workspace_id: UUID
    incident_id: UUID
    worker_id: str = Field(min_length=1, max_length=255)
    repository: str | None = Field(default=None, max_length=255)
    source_hint: str | None = Field(default=None, max_length=500)


class VerifiedPatchSubmission(BaseModel):
    task_id: UUID
    workspace_id: UUID
    incident_id: UUID
    worker_id: str = Field(min_length=1, max_length=255)
    repository: str = Field(min_length=3, max_length=255)
    source_path: str = Field(min_length=1, max_length=500)
    base_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    source_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    patched_source: str = Field(min_length=1, max_length=100_000)
    change_summary: str = Field(min_length=1, max_length=2_000)


def _verify_internal_token(value: str) -> None:
    if not WORKER_API_TOKEN:
        raise HTTPException(
            status_code=503,
            detail="Worker API authentication is not configured.",
        )

    if not value or not hmac.compare_digest(value, WORKER_API_TOKEN):
        raise HTTPException(
            status_code=401,
            detail="Internal worker authentication failed.",
        )


def _verify_live_task(
    task_id: UUID,
    workspace_id: UUID,
    incident_id: UUID,
    worker_id: str,
) -> None:
    with psycopg.connect(DATABASE_URL) as connection:
        row = connection.execute(
            """
            SELECT
                t.workspace_id,
                t.task_type,
                t.status,
                t.payload,
                t.lease_owner,
                o.status,
                o.lease_owner
            FROM tasks t
            JOIN task_outbox o ON o.task_id = t.id
            WHERE t.id = %s
            """,
            (task_id,),
        ).fetchone()

        live = connection.execute(
            """
            SELECT 1
            FROM tasks t
            JOIN task_outbox o ON o.task_id = t.id
            WHERE
                t.id = %s
                AND t.workspace_id = %s
                AND t.task_type = 'investigate_incident'
                AND t.status = 'processing'
                AND o.status = 'processing'
                AND t.lease_owner = %s
                AND o.lease_owner = %s
                AND t.lease_expires_at > NOW()
                AND o.lease_expires_at > NOW()
                AND t.payload->>'incident_id' = %s
            """,
            (
                task_id,
                workspace_id,
                worker_id,
                worker_id,
                str(incident_id),
            ),
        ).fetchone()

    if not row:
        raise HTTPException(
            status_code=404,
            detail="Worker task was not found.",
        )

    if row[0] != workspace_id:
        raise HTTPException(
            status_code=403,
            detail="Task workspace does not match.",
        )

    if row[1] != "investigate_incident":
        raise HTTPException(
            status_code=403,
            detail="This task type cannot access repository sources.",
        )

    # row[2] = task status
    # row[4] = task lease owner
    # row[5] = outbox status
    # row[6] = outbox lease owner
    if (
        row[2] != "processing"
        or row[5] != "processing"
        or row[4] != worker_id
        or row[6] != worker_id
    ):
        raise HTTPException(
            status_code=409,
            detail="Worker does not own both active task leases.",
        )

    if not live:
        raise HTTPException(
            status_code=409,
            detail="Task or outbox lease expired or incident mismatch.",
        )


def _safe_source_path(path: str) -> bool:
    if not isinstance(path, str) or not path or path.startswith("/") or "\\" in path:
        return False

    parts = path.split("/")
    if any(part in {"", ".", "..", ".git"} for part in parts):
        return False
    if any(part.startswith(".") for part in parts):
        return False

    suffix = "." + parts[-1].rsplit(".", 1)[-1].lower() if "." in parts[-1] else ""
    under_apps = parts[0] == "apps" and len(parts) > 1
    root_browser_entry = len(parts) == 1 and suffix in _ROOT_BROWSER_SUFFIXES
    if not (under_apps or root_browser_entry):
        return False

    if any(part.lower() in _EXCLUDED_PARTS for part in parts):
        return False
    if parts[-1].lower() in _EXCLUDED_NAMES:
        return False
    if suffix not in _SUPPORTED_SOURCE_SUFFIXES:
        return False
    if any(part.lower().startswith("test_") for part in parts):
        return False

    return True


def _patch_branch_comparison_is_safe(
    comparison: dict[str, Any],
    source_path: str,
) -> bool:
    """Require the task branch to contain exactly one commit and one modified file."""
    if not isinstance(comparison, dict):
        return False
    files = comparison.get("files")
    return (
        comparison.get("status") == "ahead"
        and type(comparison.get("ahead_by")) is int
        and comparison.get("ahead_by") == 1
        and type(comparison.get("behind_by")) is int
        and comparison.get("behind_by") == 0
        and type(comparison.get("total_commits")) is int
        and comparison.get("total_commits") == 1
        and isinstance(files, list)
        and len(files) == 1
        and isinstance(files[0], dict)
        and files[0].get("filename") == source_path
        and files[0].get("status") == "modified"
    )



async def _github_json(
    token: str,
    method: str,
    path: str,
    data: dict[str, Any] | None = None,
):
    return await github_api_request(
        token,
        method,
        path,
        json_body=data,
    )


def _resolve_repository(
    workspace_id: UUID,
    requested: str | None,
) -> str:
    repository = normalize_repository(requested) if requested else None

    with psycopg.connect(DATABASE_URL) as connection:
        rows = connection.execute(
            """
            SELECT repository
            FROM workspace_github_repositories
            WHERE workspace_id = %s AND provider = 'github'
            ORDER BY repository
            """,
            (workspace_id,),
        ).fetchall()

    registered = [row[0] for row in rows]

    if repository is None:
        if len(registered) != 1:
            raise HTTPException(
                status_code=409,
                detail="Specify one repository registered in this workspace.",
            )

        repository = registered[0]

    if repository not in registered:
        raise HTTPException(
            status_code=403,
            detail="Repository is not registered in this workspace.",
        )

    return repository


async def _get_default_branch_state(
    token: str,
    repo_path: str,
) -> tuple[str, str]:
    info = await _github_json(token, "GET", repo_path)

    default_branch = info.get("default_branch")

    if not default_branch:
        raise HTTPException(
            status_code=502,
            detail="GitHub repository has no default branch.",
        )

    ref = await _github_json(
        token,
        "GET",
        f"{repo_path}/git/ref/heads/{quote(default_branch, safe='/')}",
    )

    base_sha = (ref.get("object") or {}).get("sha")

    if not isinstance(base_sha, str) or not _SHA1_RE.fullmatch(base_sha):
        raise HTTPException(
            status_code=502,
            detail="GitHub returned an invalid default-branch SHA.",
        )

    return default_branch, base_sha


@router.post("/internal/repository-sources")
async def discover_repository_sources(
    body: RepositoryDiscoveryRequest,
    authorization: str = Header(default=""),
):
    supplied = (
        authorization[7:].strip()
        if authorization.startswith("Bearer ")
        else ""
    )

    _verify_internal_token(supplied)

    _verify_live_task(
        body.task_id,
        body.workspace_id,
        body.incident_id,
        body.worker_id,
    )

    repository = _resolve_repository(
        body.workspace_id,
        body.repository,
    )
    source_hint = body.source_hint.strip() if body.source_hint else None
    if source_hint and not _safe_source_path(source_hint):
        raise HTTPException(
            status_code=422,
            detail="Browser source hint is outside the supported source scope.",
        )

    token = workspace_github_token(
        body.workspace_id,
        repository,
    )

    try:
        owner, repo_name = repository.split("/", 1)
        repo_path = f"/repos/{quote(owner)}/{quote(repo_name)}"

        default_branch, base_sha = await _get_default_branch_state(
            token,
            repo_path,
        )

        # Git Trees API requires a tree SHA, not a commit SHA.
        commit = await _github_json(
            token,
            "GET",
            f"{repo_path}/git/commits/{base_sha}",
        )

        tree_sha = (commit.get("tree") or {}).get("sha")

        if not isinstance(tree_sha, str) or not _SHA1_RE.fullmatch(tree_sha):
            raise HTTPException(
                status_code=502,
                detail="GitHub returned an invalid commit tree SHA.",
            )

        tree = await _github_json(
            token,
            "GET",
            f"{repo_path}/git/trees/{tree_sha}?recursive=1",
        )

        if tree.get("truncated"):
            raise HTTPException(
                status_code=409,
                detail="Repository tree is too large for safe automatic discovery.",
            )

        candidates = []
        total_bytes = 0
        tree_items = tree.get("tree", [])
        if source_hint:
            hinted_item = next(
                (
                    item for item in tree_items
                    if item.get("type") == "blob"
                    and item.get("path") == source_hint
                ),
                None,
            )
            if hinted_item is None:
                return {
                    "repository": repository,
                    "default_branch": default_branch,
                    "base_sha": base_sha,
                    "candidate_count": 0,
                    "status": "source_hint_not_found",
                    "source_hint": source_hint,
                    "candidates": [],
                }
            tree_items = [hinted_item]

        for item in tree_items:
            path = item.get("path", "")

            if item.get("type") != "blob" or not _safe_source_path(path):
                continue

            size = item.get("size")

            if (
                not isinstance(size, int)
                or size < 1
                or size > _MAX_SOURCE_BYTES
            ):
                continue

            if total_bytes + size > _MAX_TOTAL_SOURCE_BYTES:
                break

            content = await _github_json(
                token,
                "GET",
                f"{repo_path}/contents/{quote(path, safe='/')}?ref={base_sha}",
            )

            if (
                content.get("encoding") != "base64"
                or not content.get("content")
            ):
                continue

            try:
                raw = base64.b64decode(
                    content["content"],
                    validate=False,
                )
                source = raw.decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                continue

            if len(raw) != size or b"\x00" in raw:
                continue
            if contains_secret_material(source):
                continue

            candidates.append(
                {
                    "path": path,
                    "source": source,
                    "source_sha256": hashlib.sha256(raw).hexdigest(),
                    "blob_sha": item.get("sha"),
                    "size": len(raw),
                }
            )

            total_bytes += len(raw)

            if len(candidates) >= _MAX_CANDIDATES:
                break

        return {
            "repository": repository,
            "default_branch": default_branch,
            "base_sha": base_sha,
            "candidate_count": len(candidates),
            "source_hint": source_hint,
            "status": (
                "candidates_found"
                if candidates
                else "no_eligible_source"
            ),
            "candidates": candidates,
        }

    finally:
        token = ""


@router.post("/internal/patch-submissions")
async def submit_verified_patch(
    body: VerifiedPatchSubmission,
    authorization: str = Header(default=""),
):
    supplied = (
        authorization[7:].strip()
        if authorization.startswith("Bearer ")
        else ""
    )

    _verify_internal_token(supplied)

    _verify_live_task(
        body.task_id,
        body.workspace_id,
        body.incident_id,
        body.worker_id,
    )

    repository = _resolve_repository(
        body.workspace_id,
        body.repository,
    )

    if not _safe_source_path(body.source_path):
        raise HTTPException(
            status_code=400,
            detail=(
                "Patch path is outside the supported application source scope "
                "(Python/JavaScript/TypeScript under apps/, or a root-level "
                "JavaScript/TypeScript entry point)."
            ),
        )

    if not _SHA256_RE.fullmatch(body.source_sha256):
        raise HTTPException(
            status_code=422,
            detail="Invalid source SHA-256.",
        )

    patched_bytes = body.patched_source.encode("utf-8")

    if len(patched_bytes) > _MAX_PATCH_BYTES:
        raise HTTPException(
            status_code=413,
            detail="Patched source exceeds the 100 KB limit.",
        )

    token = workspace_github_token(
        body.workspace_id,
        repository,
    )

    try:
        owner, repo_name = repository.split("/", 1)
        repo_path = f"/repos/{quote(owner)}/{quote(repo_name)}"

        default_branch, current_base_sha = await _get_default_branch_state(
            token,
            repo_path,
        )

        if current_base_sha != body.base_sha:
            raise HTTPException(
                status_code=409,
                detail=(
                    "Default branch advanced after source discovery; "
                    "rediscover and rerun sandbox verification."
                ),
            )

        remote_file = await _github_json(
            token,
            "GET",
            (
                f"{repo_path}/contents/"
                f"{quote(body.source_path, safe='/')}?ref={body.base_sha}"
            ),
        )

        if (
            remote_file.get("encoding") != "base64"
            or not remote_file.get("content")
        ):
            raise HTTPException(
                status_code=409,
                detail=(
                    "Remote source file cannot be verified "
                    "at the discovered commit."
                ),
            )

        try:
            original = base64.b64decode(
                remote_file["content"],
                validate=False,
            )
        except (ValueError, TypeError):
            raise HTTPException(
                status_code=502,
                detail="GitHub returned invalid source content.",
            )

        actual_source_sha256 = hashlib.sha256(original).hexdigest()

        if not hmac.compare_digest(
            actual_source_sha256,
            body.source_sha256,
        ):
            raise HTTPException(
                status_code=409,
                detail=(
                    "Remote source differs from the "
                    "sandbox-verified snapshot."
                ),
            )

        branch = f"ai-sre/patch-{body.task_id}"

        try:
            branch_ref = await _github_json(
                token,
                "GET",
                f"{repo_path}/git/ref/heads/{quote(branch, safe='/')}",
            )

            branch_sha = (branch_ref.get("object") or {}).get("sha")
            branch_exists = True

        except HTTPException as exc:
            if exc.status_code != 404:
                raise

            branch_sha = None
            branch_exists = False

        if not branch_exists:
            _verify_live_task(
                body.task_id,
                body.workspace_id,
                body.incident_id,
                body.worker_id,
            )

            created = await _github_json(
                token,
                "POST",
                f"{repo_path}/git/refs",
                {
                    "ref": f"refs/heads/{branch}",
                    "sha": body.base_sha,
                },
            )

            branch_sha = (created.get("object") or {}).get("sha")

        if not isinstance(branch_sha, str) or not _SHA1_RE.fullmatch(branch_sha):
            raise HTTPException(
                status_code=502,
                detail="Could not resolve patch branch SHA.",
            )

        branch_file = await _github_json(
            token,
            "GET",
            (
                f"{repo_path}/contents/"
                f"{quote(body.source_path, safe='/')}?"
                f"ref={quote(branch, safe='/')}"
            ),
        )

        try:
            existing_bytes = base64.b64decode(
                branch_file.get("content", ""),
                validate=False,
            )
        except (ValueError, TypeError):
            raise HTTPException(
                status_code=502,
                detail="GitHub returned invalid patch-branch file content.",
            )

        if existing_bytes != patched_bytes:
            if branch_sha != body.base_sha:
                raise HTTPException(
                    status_code=409,
                    detail=(
                        "The deterministic patch branch already contains "
                        "different changes. Refusing to overwrite it."
                    ),
                )

            _verify_live_task(
                body.task_id,
                body.workspace_id,
                body.incident_id,
                body.worker_id,
            )

            branch_file_sha = branch_file.get("sha")

            if not branch_file_sha:
                raise HTTPException(
                    status_code=502,
                    detail=(
                        "GitHub did not return the source file SHA "
                        "for the patch branch."
                    ),
                )

            await _github_json(
                token,
                "PUT",
                f"{repo_path}/contents/{quote(body.source_path, safe='/')}",
                {
                    "message": f"fix: {body.change_summary[:120]}",
                    "content": base64.b64encode(patched_bytes).decode("ascii"),
                    "branch": branch,
                    "sha": branch_file_sha,
                },
            )

        _verify_live_task(
            body.task_id,
            body.workspace_id,
            body.incident_id,
            body.worker_id,
        )

        # Re-read the branch after the content write and compare its complete
        # diff to the immutable base. A collaborator must not be able to add
        # unrelated commits/files to the deterministic task branch.
        branch_ref = await _github_json(
            token,
            "GET",
            f"{repo_path}/git/ref/heads/{quote(branch, safe='/')}",
        )
        branch_sha = (branch_ref.get("object") or {}).get("sha")
        if not isinstance(branch_sha, str) or not _SHA1_RE.fullmatch(branch_sha):
            raise HTTPException(
                status_code=502,
                detail="Could not revalidate the final patch branch SHA.",
            )

        comparison = await _github_json(
            token,
            "GET",
            f"{repo_path}/compare/{body.base_sha}...{branch_sha}",
        )
        if not _patch_branch_comparison_is_safe(comparison, body.source_path):
            raise HTTPException(
                status_code=409,
                detail=(
                    "Patch branch must contain exactly one commit modifying "
                    "only the selected source file. Refusing to open a PR "
                    "with unrelated or concurrent changes."
                ),
            )

        # The default branch may advance while the branch/file operations run.
        # Refuse to open a PR from a stale discovery snapshot.
        _, latest_base_sha = await _get_default_branch_state(
            token,
            repo_path,
        )
        if latest_base_sha != body.base_sha:
            raise HTTPException(
                status_code=409,
                detail=(
                    "Default branch advanced before pull request creation; "
                    "rediscover and rerun sandbox verification."
                ),
            )

        head_filter = quote(
            f"{owner}:{branch}",
            safe=":",
        )

        open_prs = await _github_json(
            token,
            "GET",
            (
                f"{repo_path}/pulls?state=open"
                f"&head={head_filter}"
                f"&base={quote(default_branch)}"
                "&per_page=10"
            ),
        )

        if not isinstance(open_prs, list):
            raise HTTPException(
                status_code=502,
                detail="GitHub returned an invalid pull request response.",
            )

        pull = open_prs[0] if open_prs else None

        if pull is None:
            all_prs = await _github_json(
                token,
                "GET",
                (
                    f"{repo_path}/pulls?state=all"
                    f"&head={head_filter}"
                    f"&base={quote(default_branch)}"
                    "&per_page=10"
                ),
            )

            if not isinstance(all_prs, list):
                raise HTTPException(
                    status_code=502,
                    detail="GitHub returned an invalid pull request response.",
                )

            if all_prs:
                prior = all_prs[0]

                if prior.get("merged_at"):
                    raise HTTPException(
                        status_code=409,
                        detail=(
                            "The deterministic patch branch already has "
                            "a merged PR; create a new investigation task."
                        ),
                    )

                if prior.get("state") == "closed":
                    raise HTTPException(
                        status_code=409,
                        detail=(
                            "The previous patch PR is closed; create a new "
                            "investigation task instead of silently reopening it."
                        ),
                    )

            _verify_live_task(
                body.task_id,
                body.workspace_id,
                body.incident_id,
                body.worker_id,
            )

            pull = await _github_json(
                token,
                "POST",
                f"{repo_path}/pulls",
                {
                    "title": f"fix: {body.change_summary[:180]}",
                    "head": branch,
                    "base": default_branch,
                    "body": (
                        "## AI SRE verified patch\n\n"
                        + body.change_summary
                        + f"\n\n- Incident: `{body.incident_id}`"
                        + f"\n- Task: `{body.task_id}`"
                        + "\n- Sandbox verification: passed"
                        + f"\n- Updated file: `{body.source_path}`"
                    ),
                },
            )

        head = pull.get("head") or {}
        user = pull.get("user") or {}
        head_sha = head.get("sha")

        if not isinstance(head_sha, str) or not _SHA1_RE.fullmatch(head_sha):
            raise HTTPException(
                status_code=502,
                detail="GitHub PR response has no valid head SHA.",
            )
        if head_sha != branch_sha:
            raise HTTPException(
                status_code=409,
                detail=(
                    "Patch branch changed while the pull request was being "
                    "created. Refusing to record an unverified PR head."
                ),
            )

        _verify_live_task(
            body.task_id,
            body.workspace_id,
            body.incident_id,
            body.worker_id,
        )

        with psycopg.connect(DATABASE_URL) as connection:
            row = connection.execute(
                """
                INSERT INTO pull_requests (
                    workspace_id,
                    repository,
                    number,
                    title,
                    url,
                    state,
                    head_sha,
                    head_branch,
                    base_branch,
                    github_author,
                    github_approved,
                    github_approvers,
                    github_approved_sha,
                    last_synced_at
                )
                VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                    FALSE, '[]', NULL, NOW()
                )
                ON CONFLICT (workspace_id, repository, number)
                DO UPDATE SET
                    title = EXCLUDED.title,
                    url = EXCLUDED.url,
                    state = EXCLUDED.state,
                    head_branch = EXCLUDED.head_branch,
                    base_branch = EXCLUDED.base_branch,
                    github_author = EXCLUDED.github_author,
                    github_approved = CASE
                        WHEN pull_requests.head_sha
                            IS DISTINCT FROM EXCLUDED.head_sha
                        THEN FALSE
                        ELSE pull_requests.github_approved
                    END,
                    github_approvers = CASE
                        WHEN pull_requests.head_sha
                            IS DISTINCT FROM EXCLUDED.head_sha
                        THEN '[]'::jsonb
                        ELSE pull_requests.github_approvers
                    END,
                    github_approved_sha = CASE
                        WHEN pull_requests.head_sha
                            IS DISTINCT FROM EXCLUDED.head_sha
                        THEN NULL
                        ELSE pull_requests.github_approved_sha
                    END,
                    head_sha = EXCLUDED.head_sha,
                    last_synced_at = NOW()
                RETURNING id
                """,
                (
                    body.workspace_id,
                    repository,
                    int(pull["number"]),
                    pull.get("title", "AI SRE patch"),
                    pull["html_url"],
                    pull.get("state", "open"),
                    head_sha,
                    head.get("ref", branch),
                    (pull.get("base") or {}).get("ref", default_branch),
                    user.get("login"),
                ),
            ).fetchone()

            connection.execute(
                """
                INSERT INTO audit_logs (
                    workspace_id,
                    actor_id,
                    action,
                    resource_type,
                    resource_id,
                    details
                )
                VALUES (
                    %s,
                    NULL,
                    'github.patch.pull_request_created',
                    'pull_request',
                    %s,
                    %s
                )
                """,
                (
                    body.workspace_id,
                    str(row[0]),
                    Jsonb(
                        {
                            "task_id": str(body.task_id),
                            "incident_id": str(body.incident_id),
                            "repository": repository,
                            "number": int(pull["number"]),
                            "head_sha": head_sha,
                            "branch": branch,
                            "source_path": body.source_path,
                            "base_sha": body.base_sha,
                        }
                    ),
                ),
            )

        return {
            "status": "reused" if open_prs else "created",
            "repository": repository,
            "number": int(pull["number"]),
            "url": pull["html_url"],
            "head_sha": head_sha,
            "branch": branch,
            "base_branch": default_branch,
            "source_path": body.source_path,
            "pull_request_id": row[0],
        }

    finally:
        token = ""
