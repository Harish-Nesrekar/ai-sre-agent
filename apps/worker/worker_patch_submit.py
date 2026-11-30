"""Internal API client for workspace-scoped GitHub source discovery and PR submission."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

INTERNAL_API_URL = os.getenv("INTERNAL_API_URL", "http://api:8000").rstrip("/")
WORKER_API_TOKEN = os.getenv("WORKER_API_TOKEN", "").strip()


def _post(path: str, payload: dict, timeout: int = 60):
    if not WORKER_API_TOKEN:
        raise RuntimeError("WORKER_API_TOKEN is not configured")
    request = urllib.request.Request(
        f"{INTERNAL_API_URL}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {WORKER_API_TOKEN}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            result = json.loads(response.read(500_000).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            detail = json.loads(exc.read(4_000).decode("utf-8")).get("detail", "")
        except Exception:
            detail = ""
        raise RuntimeError(f"Internal GitHub workflow rejected (HTTP {exc.code}): {str(detail)[:500]}") from None
    except (urllib.error.URLError, TimeoutError):
        raise RuntimeError("Could not reach the internal API for the GitHub workflow") from None
    if not isinstance(result, dict):
        raise RuntimeError("Internal API returned an invalid GitHub workflow response")
    return result


def discover_repository_sources(*, task_id, workspace_id, incident_id, worker_id, repository=None, source_hint=None):
    """Return a bounded, lease-verified source snapshot from the registered GitHub repo."""
    return _post("/internal/repository-sources", {
        "task_id": str(task_id),
        "workspace_id": str(workspace_id),
        "incident_id": str(incident_id),
        "worker_id": str(worker_id),
        "repository": repository,
        "source_hint": source_hint,
    }, timeout=90)


def submit_verified_patch(
    *, task_id, workspace_id, incident_id, worker_id, repository,
    source_path, base_sha, source_sha256, patched_source, change_summary,
):
    return _post("/internal/patch-submissions", {
        "task_id": str(task_id),
        "workspace_id": str(workspace_id),
        "incident_id": str(incident_id),
        "worker_id": str(worker_id),
        "repository": repository,
        "source_path": source_path,
        "base_sha": base_sha,
        "source_sha256": source_sha256,
        "patched_source": patched_source,
        "change_summary": change_summary,
    }, timeout=90)
