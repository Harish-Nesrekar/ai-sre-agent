"""Workspace-scoped GitHub integration helpers.

GitHub access tokens are encrypted before persistence. This module never logs
or returns token material.
"""
from __future__ import annotations

import os
import re
from typing import Any
from urllib.parse import quote

import httpx
from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException


GITHUB_API_URL = "https://api.github.com"
GITHUB_ENCRYPTION_KEY = os.getenv("GITHUB_ENCRYPTION_KEY", "").strip()
_REPOSITORY_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def _fernet() -> Fernet:
    if not GITHUB_ENCRYPTION_KEY:
        raise HTTPException(
            status_code=503,
            detail="GitHub credential encryption is not configured.",
        )
    try:
        return Fernet(GITHUB_ENCRYPTION_KEY.encode("utf-8"))
    except (TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=503,
            detail="GitHub credential encryption is misconfigured.",
        ) from exc


def encrypt_github_token(token: str) -> str:
    normalized = token.strip()
    if not normalized:
        raise HTTPException(status_code=422, detail="GitHub token cannot be empty.")
    if len(normalized) > 500:
        raise HTTPException(status_code=422, detail="GitHub token is too long.")
    return _fernet().encrypt(normalized.encode("utf-8")).decode("ascii")


def decrypt_github_token(encrypted_token: str) -> str:
    try:
        return _fernet().decrypt(encrypted_token.encode("ascii")).decode("utf-8")
    except (InvalidToken, TypeError, ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Stored GitHub credentials cannot be decrypted. Check the encryption key.",
        ) from exc


def normalize_repository(repository: str) -> str:
    value = repository.strip()
    if not _REPOSITORY_PATTERN.fullmatch(value):
        raise HTTPException(
            status_code=422,
            detail="Repository must be in owner/repository format.",
        )
    owner, name = value.split("/", 1)
    if owner in {".", ".."} or name in {".", ".."}:
        raise HTTPException(status_code=422, detail="Invalid repository name.")
    return f"{owner}/{name}"


async def github_api_request(
    token: str,
    method: str,
    path: str,
    *,
    json_body: dict[str, Any] | None = None,
) -> Any:
    if not path.startswith("/") or path.startswith("//"):
        raise HTTPException(status_code=400, detail="Invalid GitHub API path.")

    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ai-sre-agent",
    }

    try:
        async with httpx.AsyncClient(timeout=20.0, follow_redirects=False) as client:
            response = await client.request(
                method,
                f"{GITHUB_API_URL}{path}",
                headers=headers,
                json=json_body,
            )
    except httpx.TimeoutException as exc:
        raise HTTPException(
            status_code=504,
            detail="GitHub API request timed out.",
        ) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail="Could not connect to GitHub API.",
        ) from exc

    if response.status_code == 401:
        raise HTTPException(status_code=401, detail="GitHub token is invalid or expired.")
    if response.status_code == 403:
        raise HTTPException(
            status_code=403,
            detail="GitHub denied this operation. Check the token permissions and rate limits.",
        )
    if response.status_code == 404:
        raise HTTPException(
            status_code=404,
            detail="GitHub resource was not found or is not accessible to this token.",
        )
    if response.status_code == 422:
        raise HTTPException(status_code=422, detail="GitHub rejected the supplied resource.")
    if response.status_code >= 400:
        raise HTTPException(
            status_code=502,
            detail=f"GitHub API returned HTTP {response.status_code}.",
        )

    if not response.content:
        return None

    try:
        return response.json()
    except ValueError as exc:
        raise HTTPException(
            status_code=502,
            detail="GitHub returned an invalid response.",
        ) from exc


async def verify_github_token(token: str) -> dict[str, Any]:
    user = await github_api_request(token, "GET", "/user")
    if not isinstance(user, dict) or not user.get("login"):
        raise HTTPException(
            status_code=502,
            detail="GitHub did not return a valid authenticated account.",
        )
    return {"login": str(user["login"]), "id": user.get("id")}


async def verify_github_repository(token: str, repository: str) -> dict[str, Any]:
    normalized = normalize_repository(repository)
    owner, name = normalized.split("/", 1)
    result = await github_api_request(
        token,
        "GET",
        f"/repos/{quote(owner, safe='')}/{quote(name, safe='')}",
    )
    if not isinstance(result, dict) or not result.get("full_name"):
        raise HTTPException(
            status_code=502,
            detail="GitHub did not return a valid repository.",
        )
    return {
        "full_name": str(result["full_name"]),
        "private": bool(result.get("private", False)),
        "default_branch": result.get("default_branch"),
    }
