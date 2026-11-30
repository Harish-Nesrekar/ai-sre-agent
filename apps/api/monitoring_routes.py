"""Workspace-scoped website monitoring target management."""
from __future__ import annotations

import ipaddress
import os
import socket
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from psycopg.types.json import Jsonb

DATABASE_URL = os.environ["DATABASE_URL"]

router = APIRouter(tags=["Website monitoring"])


class MonitoringTargetCreate(BaseModel):
    repository: str = Field(min_length=3, max_length=300)
    target_url: str = Field(min_length=10, max_length=2048)
    check_interval_seconds: int = Field(default=300, ge=30, le=86400)


class MonitoringTargetUpdate(BaseModel):
    target_url: str | None = Field(default=None, max_length=2048)
    check_interval_seconds: int | None = Field(default=None, ge=30, le=86400)
    enabled: bool | None = None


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


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _audit(
    connection,
    workspace_id: UUID,
    actor_id: str,
    action: str,
    resource_id: str | None,
    details: dict[str, Any],
    ip: str | None,
) -> None:
    connection.execute(
        """
        INSERT INTO audit_logs (
            workspace_id, actor_id, action, resource_type,
            resource_id, details, ip_address
        )
        VALUES (%s, %s, %s, 'monitoring_target', %s, %s, %s)
        """,
        (
            workspace_id,
            actor_id,
            action,
            resource_id,
            Jsonb(details),
            ip,
        ),
    )


def _validate_target_url(value: str) -> str:
    """Allow public HTTPS URLs only; reject obvious SSRF destinations."""
    value = value.strip()

    if not value or len(value) > 2048:
        raise HTTPException(status_code=422, detail="Invalid target URL.")

    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Invalid target URL.") from exc

    if (
        parsed.scheme.lower() != "https"
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or port not in (None, 443)
    ):
        raise HTTPException(
            status_code=422,
            detail="Target URL must be a public HTTPS URL on port 443.",
        )

    hostname = hostname.rstrip(".").lower()

    if (
        "%" in hostname
        or hostname == "localhost"
        or hostname.endswith((".localhost", ".local", ".internal",
                              ".test", ".invalid", ".example"))
        or "." not in hostname
    ):
        raise HTTPException(
            status_code=422,
            detail="Private or local target hosts are not allowed.",
        )

    try:
        literal_ip = ipaddress.ip_address(hostname)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if not literal_ip.is_global:
            raise HTTPException(
                status_code=422,
                detail="Private or reserved IP addresses are not allowed.",
            )
    else:
        try:
            addresses = socket.getaddrinfo(
                hostname,
                443,
                type=socket.SOCK_STREAM,
            )
        except (socket.gaierror, OSError) as exc:
            raise HTTPException(
                status_code=422,
                detail="Target hostname could not be resolved.",
            ) from exc

        resolved_ips = {
            ipaddress.ip_address(item[4][0])
            for item in addresses
        }

        if not resolved_ips or any(not address.is_global for address in resolved_ips):
            raise HTTPException(
                status_code=422,
                detail="Target hostname must resolve only to public IP addresses.",
            )

    return value


def _serialize(row) -> dict[str, Any]:
    return {
        "id": str(row[0]),
        "repository": row[1],
        "target_url": row[2],
        "check_interval_seconds": row[3],
        "enabled": row[4],
        "created_at": row[5],
        "updated_at": row[6],
    }


@router.get("/monitoring-targets")
def list_monitoring_targets(request: Request):
    user = _authenticated_user(request)

    with psycopg.connect(DATABASE_URL) as connection:
        workspace_id = _workspace_id(connection, user["sub"])

        rows = connection.execute(
            """
            SELECT id, repository, target_url, check_interval_seconds,
                   enabled, created_at, updated_at
            FROM monitoring_targets
            WHERE workspace_id = %s
            ORDER BY created_at DESC
            """,
            (workspace_id,),
        ).fetchall()

    return [_serialize(row) for row in rows]


@router.post("/monitoring-targets", status_code=201)
def create_monitoring_target(body: MonitoringTargetCreate, request: Request):
    user = _authenticated_user(request)
    target_url = _validate_target_url(body.target_url)
    target_id = uuid4()

    with psycopg.connect(DATABASE_URL) as connection:
        with connection.cursor() as cursor:
            workspace_id = _workspace_id(connection, user["sub"])

            registered = cursor.execute(
                """
                SELECT 1
                FROM workspace_github_repositories
                WHERE workspace_id = %s AND repository = %s
                """,
                (workspace_id, body.repository),
            ).fetchone()

            if not registered:
                raise HTTPException(
                    status_code=404,
                    detail="Repository is not registered in this workspace.",
                )

            row = cursor.execute(
                """
                INSERT INTO monitoring_targets (
                    id, workspace_id, repository, target_url,
                    check_interval_seconds, enabled
                )
                VALUES (%s, %s, %s, %s, %s, FALSE)
                ON CONFLICT (workspace_id, repository) DO NOTHING
                RETURNING id, repository, target_url, check_interval_seconds,
                          enabled, created_at, updated_at
                """,
                (
                    target_id,
                    workspace_id,
                    body.repository,
                    target_url,
                    body.check_interval_seconds,
                ),
            ).fetchone()

            if row is None:
                raise HTTPException(
                    status_code=409,
                    detail="A monitoring target already exists for this repository.",
                )

            _audit(
                connection,
                workspace_id,
                user["sub"],
                "monitoring_target.created",
                str(target_id),
                {
                    "repository": body.repository,
                    "target_url": target_url,
                    "enabled": False,
                },
                _client_ip(request),
            )

    return _serialize(row)


@router.patch("/monitoring-targets/{target_id}")
def update_monitoring_target(
    target_id: UUID,
    body: MonitoringTargetUpdate,
    request: Request,
):
    user = _authenticated_user(request)
    changes = body.model_dump(exclude_unset=True)

    if not changes:
        raise HTTPException(status_code=422, detail="No update fields supplied.")

    if any(value is None for value in changes.values()):
        raise HTTPException(
            status_code=422,
            detail="Update fields cannot be null.",
        )

    if "target_url" in changes:
        changes["target_url"] = _validate_target_url(changes["target_url"])

    with psycopg.connect(DATABASE_URL) as connection:
        with connection.cursor() as cursor:
            workspace_id = _workspace_id(connection, user["sub"])

            existing = cursor.execute(
                """
                SELECT id, repository, target_url, check_interval_seconds,
                       enabled, created_at, updated_at
                FROM monitoring_targets
                WHERE id = %s AND workspace_id = %s
                FOR UPDATE
                """,
                (target_id, workspace_id),
            ).fetchone()

            if existing is None:
                raise HTTPException(status_code=404, detail="Monitoring target not found.")

            new_url = changes.get("target_url", existing[2])
            new_interval = changes.get(
                "check_interval_seconds", existing[3]
            )
            new_enabled = changes.get("enabled", existing[4])

            updated = cursor.execute(
                """
                UPDATE monitoring_targets
                SET target_url = %s,
                    check_interval_seconds = %s,
                    enabled = %s,
                    updated_at = NOW()
                WHERE id = %s AND workspace_id = %s
                RETURNING id, repository, target_url, check_interval_seconds,
                          enabled, created_at, updated_at
                """,
                (
                    new_url,
                    new_interval,
                    new_enabled,
                    target_id,
                    workspace_id,
                ),
            ).fetchone()

            _audit(
                connection,
                workspace_id,
                user["sub"],
                "monitoring_target.updated",
                str(target_id),
                {
                    "repository": existing[1],
                    "changed_fields": sorted(changes.keys()),
                    "enabled": new_enabled,
                },
                _client_ip(request),
            )

    return _serialize(updated)


@router.delete("/monitoring-targets/{target_id}")
def delete_monitoring_target(target_id: UUID, request: Request):
    user = _authenticated_user(request)

    with psycopg.connect(DATABASE_URL) as connection:
        with connection.cursor() as cursor:
            workspace_id = _workspace_id(connection, user["sub"])

            row = cursor.execute(
                """
                DELETE FROM monitoring_targets
                WHERE id = %s AND workspace_id = %s
                RETURNING repository, target_url
                """,
                (target_id, workspace_id),
            ).fetchone()

            if row is None:
                raise HTTPException(status_code=404, detail="Monitoring target not found.")

            _audit(
                connection,
                workspace_id,
                user["sub"],
                "monitoring_target.deleted",
                str(target_id),
                {"repository": row[0]},
                _client_ip(request),
            )

    return {"deleted": True, "id": str(target_id)}


@router.get("/internal/browser-monitor/targets")
def browser_monitor_targets():
    """Read enabled targets for the configured detector workspace.

    Authentication is enforced by the API middleware using a dedicated
    browser-monitor service token.
    """
    workspace_value = os.getenv("DETECTOR_WORKSPACE_ID", "").strip()
    try:
        workspace_id = UUID(workspace_value)
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=503,
            detail="Monitoring workspace is not configured.",
        )

    with psycopg.connect(DATABASE_URL) as connection:
        rows = connection.execute(
            """
            SELECT id, repository, target_url, check_interval_seconds
            FROM monitoring_targets
            WHERE workspace_id = %s AND enabled = TRUE
            ORDER BY created_at
            """,
            (workspace_id,),
        ).fetchall()

    return [
        {
            "id": str(row[0]),
            "repository": row[1],
            "target_url": row[2],
            "check_interval_seconds": row[3],
        }
        for row in rows
    ]
