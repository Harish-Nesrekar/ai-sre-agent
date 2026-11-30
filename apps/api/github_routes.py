"""Authenticated, workspace-scoped GitHub integration routes."""
from __future__ import annotations

import os
from typing import Any
from uuid import UUID

import psycopg
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from psycopg.types.json import Jsonb

from github_integrations import (
    decrypt_github_token,
    encrypt_github_token,
    normalize_repository,
    verify_github_repository,
    verify_github_token,
)


DATABASE_URL = os.environ["DATABASE_URL"]
router = APIRouter(tags=["GitHub integrations"])


class GitHubConnectRequest(BaseModel):
    token: str = Field(min_length=1, max_length=500)


class GitHubRepositoryRequest(BaseModel):
    repository: str = Field(min_length=3, max_length=300)


def _authenticated_user(request: Request) -> dict[str, Any]:
    user = getattr(request.state, "user", None)
    if not user or not user.get("sub"):
        raise HTTPException(status_code=401, detail="Authentication required.")
    return user


def _workspace_id(connection, user_id: str) -> UUID:
    row = connection.execute(
        """
        SELECT w.id
        FROM workspaces w
        JOIN users u ON u.id = w.owner_id
        WHERE w.owner_id = %s AND u.active = TRUE
        """,
        (user_id,),
    ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=409,
            detail="Personal workspace is not configured.",
        )
    return row[0]


def _audit(
    connection,
    workspace_id: UUID,
    actor_id: str,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    details: dict[str, Any] | None = None,
    ip: str | None = None,
) -> None:
    connection.execute(
        """
        INSERT INTO audit_logs
            (workspace_id, actor_id, action, resource_type,
             resource_id, details, ip_address)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        """,
        (
            workspace_id,
            actor_id,
            action,
            resource_type,
            resource_id,
            Jsonb(details or {}),
            ip,
        ),
    )


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _load_token(connection, workspace_id: UUID) -> str:
    row = connection.execute(
        """
        SELECT encrypted_token
        FROM workspace_integrations
        WHERE workspace_id = %s AND provider = 'github'
        """,
        (workspace_id,),
    ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=404,
            detail="This workspace has not connected GitHub.",
        )
    return decrypt_github_token(row[0])


@router.get("/integrations/github")
def get_github_integration(request: Request):
    user = _authenticated_user(request)
    with psycopg.connect(DATABASE_URL) as connection:
        workspace_id = _workspace_id(connection, user["sub"])
        integration = connection.execute(
            """
            SELECT account_login, created_at, updated_at
            FROM workspace_integrations
            WHERE workspace_id = %s AND provider = 'github'
            """,
            (workspace_id,),
        ).fetchone()

        repositories = connection.execute(
            """
            SELECT repository, created_at
            FROM workspace_github_repositories
            WHERE workspace_id = %s AND provider = 'github'
            ORDER BY repository
            """,
            (workspace_id,),
        ).fetchall()

    return {
        "connected": integration is not None,
        "account_login": integration[0] if integration else None,
        "created_at": integration[1] if integration else None,
        "updated_at": integration[2] if integration else None,
        "repositories": [
            {"repository": row[0], "created_at": row[1]}
            for row in repositories
        ],
    }


@router.put("/integrations/github")
async def connect_github(body: GitHubConnectRequest, request: Request):
    user = _authenticated_user(request)

    # Verify before storing anything. The token is never written to logs or returned.
    account = await verify_github_token(body.token)
    encrypted_token = encrypt_github_token(body.token)

    with psycopg.connect(DATABASE_URL) as connection:
        workspace_id = _workspace_id(connection, user["sub"])
        connection.execute(
            """
            INSERT INTO workspace_integrations
                (workspace_id, provider, encrypted_token, account_login)
            VALUES (%s, 'github', %s, %s)
            ON CONFLICT (workspace_id, provider)
            DO UPDATE SET
                encrypted_token = EXCLUDED.encrypted_token,
                account_login = EXCLUDED.account_login,
                updated_at = NOW()
            """,
            (workspace_id, encrypted_token, account["login"]),
        )
        _audit(
            connection,
            workspace_id,
            user["sub"],
            "github.integration.connected",
            "github_integration",
            details={"account_login": account["login"]},
            ip=_client_ip(request),
        )

    return {
        "connected": True,
        "account_login": account["login"],
        "message": "GitHub account connected successfully.",
    }


@router.delete("/integrations/github")
def disconnect_github(request: Request):
    user = _authenticated_user(request)
    with psycopg.connect(DATABASE_URL) as connection:
        workspace_id = _workspace_id(connection, user["sub"])
        row = connection.execute(
            """
            SELECT account_login
            FROM workspace_integrations
            WHERE workspace_id = %s AND provider = 'github'
            """,
            (workspace_id,),
        ).fetchone()

        if row is None:
            raise HTTPException(
                status_code=404,
                detail="This workspace has no GitHub integration.",
            )

        # Repository mappings cascade; historical PRs and deployments are retained.
        connection.execute(
            """
            DELETE FROM workspace_integrations
            WHERE workspace_id = %s AND provider = 'github'
            """,
            (workspace_id,),
        )
        _audit(
            connection,
            workspace_id,
            user["sub"],
            "github.integration.disconnected",
            "github_integration",
            details={"account_login": row[0]},
            ip=_client_ip(request),
        )

    return {"connected": False, "message": "GitHub disconnected."}


@router.post("/integrations/github/repositories")
async def add_github_repository(
    body: GitHubRepositoryRequest,
    request: Request,
):
    user = _authenticated_user(request)
    repository = normalize_repository(body.repository)

    with psycopg.connect(DATABASE_URL) as connection:
        workspace_id = _workspace_id(connection, user["sub"])
        token = _load_token(connection, workspace_id)

    # Verify that the connected account can access this exact repository.
    verified = await verify_github_repository(token, repository)
    canonical_name = verified["full_name"]

    with psycopg.connect(DATABASE_URL) as connection:
        workspace_id = _workspace_id(connection, user["sub"])
        if connection.execute(
            """
            SELECT 1 FROM workspace_integrations
            WHERE workspace_id = %s AND provider = 'github'
            """,
            (workspace_id,),
        ).fetchone() is None:
            raise HTTPException(
                status_code=404,
                detail="GitHub was disconnected while adding the repository.",
            )

        connection.execute(
            """
            INSERT INTO workspace_github_repositories
                (workspace_id, provider, repository)
            VALUES (%s, 'github', %s)
            ON CONFLICT (workspace_id, repository) DO NOTHING
            """,
            (workspace_id, canonical_name),
        )
        _audit(
            connection,
            workspace_id,
            user["sub"],
            "github.repository.added",
            "github_repository",
            resource_id=canonical_name,
            details={
                "private": verified["private"],
                "default_branch": verified["default_branch"],
            },
            ip=_client_ip(request),
        )

    return {
        "repository": canonical_name,
        "private": verified["private"],
        "default_branch": verified["default_branch"],
        "message": "Repository added to this workspace.",
    }


@router.delete("/integrations/github/repositories/{owner}/{repository}")
def remove_github_repository(
    owner: str,
    repository: str,
    request: Request,
):
    user = _authenticated_user(request)
    repository_name = normalize_repository(f"{owner}/{repository}")

    with psycopg.connect(DATABASE_URL) as connection:
        workspace_id = _workspace_id(connection, user["sub"])
        deleted = connection.execute(
            """
            DELETE FROM workspace_github_repositories
            WHERE workspace_id = %s
              AND provider = 'github'
              AND lower(repository) = lower(%s)
            RETURNING repository
            """,
            (workspace_id, repository_name),
        ).fetchone()

        if deleted is None:
            raise HTTPException(
                status_code=404,
                detail="Repository is not registered in this workspace.",
            )

        _audit(
            connection,
            workspace_id,
            user["sub"],
            "github.repository.removed",
            "github_repository",
            resource_id=deleted[0],
            ip=_client_ip(request),
        )

    return {"repository": deleted[0], "message": "Repository removed."}
