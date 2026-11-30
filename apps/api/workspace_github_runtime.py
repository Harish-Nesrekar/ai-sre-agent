"""Synchronous, workspace-scoped GitHub access for FastAPI routes.

This module never uses global GitHub credentials. It loads an encrypted token
only when the caller supplies a workspace ID and a repository registered to
that workspace.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import quote
from uuid import UUID

import psycopg
from fastapi import HTTPException

from github_integrations import decrypt_github_token, normalize_repository

DATABASE_URL = os.environ["DATABASE_URL"]


def workspace_github_token(workspace_id: UUID, repository: str) -> str:
    """Return a decrypted token only for a repo registered to this workspace."""
    normalized = normalize_repository(repository)
    with psycopg.connect(DATABASE_URL) as connection:
        row = connection.execute(
            """
            SELECT wi.encrypted_token
            FROM workspace_integrations AS wi
            JOIN workspace_github_repositories AS wr
              ON wr.workspace_id = wi.workspace_id
             AND wr.provider = wi.provider
            WHERE wi.workspace_id = %s
              AND wi.provider = 'github'
              AND wr.repository = %s
            """,
            (workspace_id, normalized),
        ).fetchone()

    if not row:
        raise HTTPException(
            status_code=409,
            detail="Connect GitHub and register this repository in the current workspace.",
        )
    return decrypt_github_token(row[0])


def github_get(token: str, path: str) -> Any:
    """Make a read-only GitHub API request without exposing credentials."""
    if not path.startswith("/") or path.startswith("//"):
        raise HTTPException(status_code=400, detail="Invalid GitHub API path.")
    request = urllib.request.Request(
        "https://api.github.com" + path,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "ai-sre-agent",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            raise HTTPException(status_code=401, detail="Workspace GitHub token is invalid or expired.") from exc
        if exc.code == 403:
            raise HTTPException(status_code=403, detail="GitHub denied access; check workspace token permissions.") from exc
        if exc.code == 404:
            raise HTTPException(status_code=404, detail="GitHub pull request or repository was not found.") from exc
        raise HTTPException(status_code=502, detail=f"GitHub API returned HTTP {exc.code}.") from exc
    except urllib.error.URLError as exc:
        raise HTTPException(status_code=502, detail="Could not connect to GitHub API.") from exc


def github_pull_and_approvals(token: str, repo: str, number: int):
    """Fetch current PR state and reviews tied to its exact head SHA."""
    normalized = normalize_repository(repo)
    owner, name = normalized.split("/", 1)
    api_repo = f"{quote(owner, safe='')}/{quote(name, safe='')}"
    pull = github_get(token, f"/repos/{api_repo}/pulls/{number}")
    head_sha = (pull.get("head") or {}).get("sha")
    if not head_sha:
        raise HTTPException(status_code=502, detail="GitHub did not return a pull request head SHA.")

    reviews = []
    for page in range(1, 21):
        chunk = github_get(
            token,
            f"/repos/{api_repo}/pulls/{number}/reviews?per_page=100&page={page}",
        )
        if not isinstance(chunk, list):
            raise HTTPException(status_code=502, detail="GitHub returned an invalid pull request review list.")
        reviews.extend(chunk)
        if len(chunk) < 100:
            break
    else:
        raise HTTPException(
            status_code=409,
            detail="Pull request has too many review records to verify safely.",
        )

    author = (pull.get("user") or {}).get("login")
    reviews.sort(
        key=lambda review: (
            str(review.get("submitted_at") or ""),
            int(review.get("id") or 0),
        )
    )
    latest: dict[str, str] = {}
    for review in reviews:
        login = (review.get("user") or {}).get("login")
        if login and login != author and review.get("commit_id") == head_sha:
            latest[login] = review.get("state", "")

    changes_requested = any(
        state == "CHANGES_REQUESTED" for state in latest.values()
    )
    approvers = sorted(
        login for login, state in latest.items()
        if state == "APPROVED"
    )
    return pull, head_sha, approvers, changes_requested


def registered_workspace_repositories(workspace_id: UUID) -> list[str]:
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
    return [row[0] for row in rows]
