"""AI SRE Agent API: task management and idempotent incident lifecycle ingestion."""
from __future__ import annotations

import logging
import os
import base64
import hashlib
import hmac
import json
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import asynccontextmanager
from typing import Any, Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from prometheus_client import Counter, generate_latest
from psycopg.types.json import Jsonb

from database import initialize_database
from incident_event_policy import active_event_transition
from staging_policy import staging_pr_shape_error
from starlette.middleware.sessions import SessionMiddleware
from auth import (
    router as oauth_router,
    get_session_claims,
    set_session_cookies,
    sha256,
)
from workspace_github_runtime import (
    workspace_github_token,
    github_get,
    github_pull_and_approvals,
    registered_workspace_repositories,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sre-api")

DATABASE_URL = os.environ["DATABASE_URL"]
STAGING_CONTROLLER_URL = os.getenv("STAGING_CONTROLLER_URL", "").rstrip("/")
STAGING_CONTROLLER_TOKEN = os.getenv("STAGING_CONTROLLER_TOKEN", "").strip()
JWT_SECRET = os.getenv("JWT_SECRET", "").strip()
DETECTOR_INGEST_TOKEN = os.getenv("DETECTOR_INGEST_TOKEN", "").strip()
DETECTOR_WORKSPACE_ID = os.getenv("DETECTOR_WORKSPACE_ID", "").strip()
WORKER_API_TOKEN = os.getenv("WORKER_API_TOKEN", "").strip()
BROWSER_MONITOR_TOKEN = os.getenv("BROWSER_MONITOR_TOKEN", "").strip()
TOKEN_TTL_SECONDS = int(os.getenv("ACCESS_TOKEN_TTL_SECONDS", "28800"))

REQUEST_COUNT = Counter("api_requests_total", "Total API requests", ["method", "endpoint"])
ERROR_COUNT = Counter("api_errors_total", "Total API errors")


class TaskCreate(BaseModel):
    task_type: Literal["demo_task"]
    payload: dict[str, Any] = Field(default_factory=dict)


class IncidentCreate(BaseModel):
    incident_type: str = Field(min_length=1, max_length=100)
    service: str = Field(default="demo-service", min_length=1, max_length=100)
    endpoint: str | None = Field(default=None, max_length=255)
    status_code: int | None = Field(default=None, ge=100, le=599)
    details: dict[str, Any] = Field(default_factory=dict)


class IncidentEventCreate(BaseModel):
    fingerprint: str = Field(min_length=1, max_length=64)
    state: Literal["active", "resolved"]
    incident_type: str | None = Field(default=None, max_length=100)
    service: str = Field(min_length=1, max_length=100)
    endpoint: str | None = Field(default=None, max_length=255)
    status_code: int | None = Field(default=None, ge=100, le=599)
    severity: Literal["info", "warning", "critical"] = "warning"
    detected_at: float | None = None
    resolved_at: float | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class StagingSourceRequest(BaseModel):
    workspace_id: UUID
    repository: str = Field(min_length=3, max_length=200)
    pull_request_number: int = Field(ge=1)
    head_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    approval_mode: Literal["solo", "dual"]


@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_database()
    bootstrap_admin()
    logger.info("API started; PostgreSQL schema, auth and durable task outbox are ready")
    yield
    logger.info("API stopped")


app = FastAPI(title="AI SRE Agent", version="4.1.0", lifespan=lifespan)

FRONTEND_ORIGIN = os.getenv(
    "FRONTEND_ORIGIN", "http://localhost:3000"
).rstrip("/")
SESSION_SIGNING_SECRET = os.getenv(
    "SESSION_SIGNING_SECRET", JWT_SECRET
).strip()

if len(SESSION_SIGNING_SECRET) < 32:
    raise RuntimeError(
        "SESSION_SIGNING_SECRET (or JWT_SECRET fallback) "
        "must contain at least 32 characters"
    )

app.add_middleware(
    SessionMiddleware,
    secret_key=SESSION_SIGNING_SECRET,
    max_age=int(os.getenv("SESSION_TTL_SECONDS", "28800")),
    same_site="lax",
    https_only=os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true",
)

from fastapi.middleware.cors import CORSMiddleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=[FRONTEND_ORIGIN],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-CSRF-Token"],
)

app.include_router(oauth_router)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

def _token_for(user_id: str, email: str, role: str) -> str:
    if not JWT_SECRET or len(JWT_SECRET) < 32:
        raise RuntimeError("JWT_SECRET must contain at least 32 characters")
    now = int(time.time())
    header = _b64(b'{"alg":"HS256","typ":"JWT"}')
    payload = _b64(json.dumps({"sub": user_id, "email": email, "role": role, "iat": now, "exp": now + TOKEN_TTL_SECONDS}, separators=(",", ":")).encode())
    signing = f"{header}.{payload}".encode()
    signature = _b64(hmac.new(JWT_SECRET.encode(), signing, hashlib.sha256).digest())
    return f"{header}.{payload}.{signature}"

def _decode_token(token: str) -> dict[str, Any] | None:
    if len(JWT_SECRET) < 32:
        return None
    try:
        header, payload, signature = token.split(".")
        signing = f"{header}.{payload}".encode()
        expected = _b64(hmac.new(JWT_SECRET.encode(), signing, hashlib.sha256).digest())
        if not hmac.compare_digest(signature, expected):
            return None
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        if int(claims.get("exp", 0)) <= int(time.time()):
            return None
        return claims
    except Exception:
        return None

def _password_hash(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310000)
    return f"pbkdf2_sha256$310000${_b64(salt)}${_b64(digest)}"

def _password_matches(password: str, encoded: str) -> bool:
    try:
        algorithm, rounds, salt, expected = encoded.split("$")
        if algorithm != "pbkdf2_sha256": return False
        actual = _b64(hashlib.pbkdf2_hmac("sha256", password.encode(), base64.urlsafe_b64decode(salt + "=" * (-len(salt) % 4)), int(rounds)))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False

def bootstrap_admin() -> None:
    email = os.getenv("ADMIN_EMAIL", "").strip().lower()
    password = os.getenv("ADMIN_PASSWORD", "")
    if not email and not password:
        return
    if len(JWT_SECRET) < 32:
        raise RuntimeError("JWT_SECRET must contain at least 32 characters")
    if not email or len(password) < 12:
        raise RuntimeError("Set both ADMIN_EMAIL and ADMIN_PASSWORD (minimum 12 characters)")
    with psycopg.connect(DATABASE_URL) as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1 FROM users WHERE email=%s", (email,))
            if cursor.fetchone() is None:
                cursor.execute(
                    "INSERT INTO users(id,email,password_hash,role) VALUES (%s,%s,%s,'admin')",
                    (uuid4(), email, _password_hash(password)),
                )
            admin_row = cursor.execute(
                "SELECT id FROM users WHERE email=%s", (email,)
            ).fetchone()
            if admin_row:
                admin_id = admin_row[0]
                has_workspace = cursor.execute(
                    "SELECT 1 FROM workspace_members WHERE user_id=%s LIMIT 1",
                    (admin_id,),
                ).fetchone()
                if not has_workspace:
                    suffix = str(admin_id).replace("-", "")[:8]
                    base = "".join(
                        char.lower() if char.isalnum() else "-"
                        for char in email.split("@", 1)[0]
                    ).strip("-") or "admin"
                    slug = f"{base[:40]}-{suffix}"
                    workspace_id = uuid4()
                    cursor.execute(
                        """
                        INSERT INTO workspaces (id,name,slug,owner_id)
                        VALUES (%s,%s,%s,%s)
                        ON CONFLICT (slug) DO NOTHING
                        """,
                        (workspace_id, f"{email.split('@', 1)[0]} Workspace", slug, admin_id),
                    )
                    cursor.execute(
                        """
                        INSERT INTO workspace_members (workspace_id,user_id,role)
                        SELECT id,%s,'owner' FROM workspaces WHERE slug=%s
                        ON CONFLICT (workspace_id,user_id) DO NOTHING
                        """,
                        (admin_id, slug),
                    )


def workspace_id_for_user(connection, user_id: str) -> UUID:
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
        raise HTTPException(status_code=409, detail="Personal workspace is not configured")
    return row[0]


def require_workspace_owner(connection, workspace_id: UUID, user_id: str) -> None:
    owned = connection.execute(
        "SELECT 1 FROM workspaces WHERE id = %s AND owner_id = %s",
        (workspace_id, user_id),
    ).fetchone()
    if not owned:
        raise HTTPException(status_code=404, detail="Workspace not found")


def audit(actor_id, action, resource_type, resource_id=None, details=None, ip=None) -> None:
    with psycopg.connect(DATABASE_URL) as connection:
        connection.execute(
            """
            INSERT INTO audit_logs
                (workspace_id, actor_id, action, resource_type, resource_id, details, ip_address)
            SELECT w.id, %s, %s, %s, %s, %s, %s
            FROM workspaces w
            WHERE w.owner_id = %s
            LIMIT 1
            """,
            (actor_id, action, resource_type,
             str(resource_id) if resource_id is not None else None,
             Jsonb(details or {}), ip, actor_id),
        )


@app.middleware("http")
async def require_authentication(request: Request, call_next):
    path = request.url.path

    # The staging controller has Docker-socket access but never receives a
    # GitHub credential. It asks the API to revalidate the PR and return only
    # the bounded source file required for the fixed demo staging contract.
    if path == "/internal/staging/source":
        authorization = request.headers.get("authorization", "")
        supplied = authorization[7:] if authorization.lower().startswith("bearer ") else ""
        if not STAGING_CONTROLLER_TOKEN:
            return Response(
                content='{"detail":"Staging controller authentication is not configured"}',
                status_code=503,
                media_type="application/json",
            )
        if not supplied or not hmac.compare_digest(supplied, STAGING_CONTROLLER_TOKEN):
            return Response(
                content='{"detail":"Staging controller authentication failed"}',
                status_code=401,
                media_type="application/json",
            )
        return await call_next(request)

    # Internal worker callback uses its own service credential, not a user session.
    if path in {"/internal/patch-submissions", "/internal/repository-sources"}:
        authorization = request.headers.get("authorization", "")
        supplied = authorization[7:] if authorization.lower().startswith("bearer ") else ""
        if not WORKER_API_TOKEN:
            return Response(
                content='{"detail":"Worker API authentication is not configured"}',
                status_code=503, media_type="application/json",
            )
        if not supplied or not hmac.compare_digest(supplied, WORKER_API_TOKEN):
            return Response(
                content='{"detail":"Internal worker authentication failed"}',
                status_code=401, media_type="application/json",
            )
        return await call_next(request)

    if path == "/internal/browser-monitor/targets":
        authorization = request.headers.get("authorization", "")
        supplied = (
            authorization[7:]
            if authorization.lower().startswith("bearer ")
            else ""
        )
        if not BROWSER_MONITOR_TOKEN:
            return Response(
                content='{"detail":"Browser monitor authentication is not configured"}',
                status_code=503,
                media_type="application/json",
            )
        if not supplied or not hmac.compare_digest(
            supplied, BROWSER_MONITOR_TOKEN
        ):
            return Response(
                content='{"detail":"Browser monitor authentication failed"}',
                status_code=401,
                media_type="application/json",
            )
        return await call_next(request)

    public_paths = {
        "/health",
        "/health/ready",
        "/metrics",
        "/auth/login",
    }
    public_oauth_endpoint = (
        path.startswith("/auth/oauth/")
        and (path.endswith("/login") or path.endswith("/callback"))
    )

    if (
        request.method == "OPTIONS"
        or path in public_paths
        or public_oauth_endpoint
        or path.startswith("/docs")
        or path.startswith("/openapi.json")
    ):
        return await call_next(request)

    if path == "/incidents/events":
        detector_supplied = request.headers.get("x-detector-token", "")
        browser_supplied = request.headers.get("x-browser-monitor-token", "")
        detector_ok = bool(DETECTOR_INGEST_TOKEN) and bool(detector_supplied) and hmac.compare_digest(
            detector_supplied, DETECTOR_INGEST_TOKEN
        )
        browser_ok = bool(BROWSER_MONITOR_TOKEN) and bool(browser_supplied) and hmac.compare_digest(
            browser_supplied, BROWSER_MONITOR_TOKEN
        )
        if not DETECTOR_INGEST_TOKEN and not BROWSER_MONITOR_TOKEN:
            return Response(
                content='{"detail":"Incident ingestion authentication is not configured"}',
                status_code=503,
                media_type="application/json",
            )
        if not (detector_ok or browser_ok):
            return Response(
                content='{"detail":"Incident ingestion authentication required"}',
                status_code=401,
                media_type="application/json",
            )
        return await call_next(request)

    # Account linking is a state-changing browser action, even though
    # its OAuth initiation endpoint uses GET.
    if path.startswith("/auth/oauth/") and path.endswith("/link"):
        origin = request.headers.get("origin", "")
        referer = request.headers.get("referer", "")
        if origin != FRONTEND_ORIGIN and not referer.startswith(
            FRONTEND_ORIGIN + "/"
        ):
            return Response(
                content='{"detail":"Invalid account-linking origin"}',
                status_code=403,
                media_type="application/json",
            )

    session_token = request.cookies.get("sre_session", "")
    claims = None

    if session_token:
        claims = get_session_claims(session_token)
        if not claims:
            return Response(
                content='{"detail":"Session expired or invalid"}',
                status_code=401,
                media_type="application/json",
            )

        csrf_hash = claims.pop("_csrf_token_hash", None)

        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            csrf_cookie = request.cookies.get("sre_csrf", "")
            csrf_header = request.headers.get("x-csrf-token", "")

            valid_csrf = (
                bool(csrf_cookie)
                and bool(csrf_header)
                and hmac.compare_digest(csrf_cookie, csrf_header)
                and bool(csrf_hash)
                and hmac.compare_digest(sha256(csrf_cookie), csrf_hash)
            )
            if not valid_csrf:
                return Response(
                    content='{"detail":"CSRF validation failed"}',
                    status_code=403,
                    media_type="application/json",
                )
    else:
        authorization = request.headers.get("authorization", "")
        token = (
            authorization[7:]
            if authorization.lower().startswith("bearer ")
            else ""
        )
        claims = _decode_token(token) if token else None

    if not claims:
        return Response(
            content='{"detail":"Authentication required"}',
            status_code=401,
            media_type="application/json",
            headers={"WWW-Authenticate": "Bearer"},
        )

    request.state.user = claims

    return await call_next(request)


def current_user(request: Request) -> dict[str, Any]:
    user = getattr(request.state, "user", None)
    if not user: raise HTTPException(status_code=401, detail="Authentication required")
    return user


def require_role(user: dict[str, Any], *roles: str) -> None:
    """Global user roles are legacy metadata; workspace ownership authorizes access."""
    return None


@app.middleware("http")
async def monitor_requests(request: Request, call_next):
    REQUEST_COUNT.labels(method=request.method, endpoint=request.url.path).inc()
    try:
        response = await call_next(request)
        if response.status_code >= 500:
            ERROR_COUNT.inc()
        return response
    except Exception:
        ERROR_COUNT.inc()
        raise


@app.get("/health")
def health():
    return {"status": "healthy", "service": "api"}


@app.get("/health/ready")
def readiness():
    try:
        with psycopg.connect(DATABASE_URL, connect_timeout=3) as connection:
            connection.execute("SELECT 1")
            return {"status": "ready", "database": "connected", "task_queue": "postgresql"}
    except Exception as error:
        logger.exception("Readiness check failed")
        raise HTTPException(status_code=503, detail="Dependency connection failed") from error


def enqueue_task(cursor, task_id: UUID) -> None:
    """Insert durable delivery intent in the same transaction as its task."""
    cursor.execute(
        """
        INSERT INTO task_outbox (task_id, status, available_at)
        VALUES (%s, 'pending', NOW())
        ON CONFLICT (task_id) DO NOTHING
        """,
        (task_id,),
    )



def _insert_investigation_task(cursor, incident_id: UUID, workspace_id: UUID) -> UUID:
    """Create an investigation task and preserve an explicitly selected repo.

    A repository may be supplied in incident.details.repository. The internal
    discovery endpoint independently checks that it is registered to this
    workspace. If omitted, auto-selection is allowed only for one registered repo.
    """
    task_id = uuid4()
    incident_row = cursor.execute(
        "SELECT details FROM incidents WHERE id=%s AND workspace_id=%s",
        (incident_id, workspace_id),
    ).fetchone()
    details = incident_row[0] if incident_row and isinstance(incident_row[0], dict) else {}
    selected_repository = details.get("repository") if isinstance(details, dict) else None
    payload = {"incident_id": str(incident_id)}
    if isinstance(selected_repository, str) and selected_repository.strip():
        payload["repository"] = selected_repository.strip()
    cursor.execute(
        """
        INSERT INTO tasks (id, workspace_id, task_type, payload, status)
        VALUES (%s, %s, 'investigate_incident', %s, 'pending')
        """,
        (task_id, workspace_id, Jsonb(payload)),
    )
    enqueue_task(cursor, task_id)
    return task_id



@app.post("/tasks", status_code=202)
def create_task(task: TaskCreate, request: Request):
    user = current_user(request)
    task_id = uuid4()
    with psycopg.connect(DATABASE_URL) as connection:
        with connection.cursor() as cursor:
            workspace_id = workspace_id_for_user(connection, user["sub"])
            cursor.execute(
                """
                INSERT INTO tasks (id, workspace_id, task_type, payload, status)
                VALUES (%s, %s, %s, %s, 'pending')
                """,
                (task_id, workspace_id, task.task_type, Jsonb(task.payload)),
            )
            enqueue_task(cursor, task_id)
    return {"id": str(task_id), "task_type": task.task_type, "status": "pending"}



@app.get("/tasks")
def list_tasks(
    request: Request,
    limit: int = 50,
    offset: int = 0,
    status: str | None = None,
):
    """List only the authenticated owner's workspace tasks."""
    if limit < 1 or limit > 100:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 100")
    if offset < 0:
        raise HTTPException(status_code=422, detail="offset must be non-negative")
    allowed_statuses = {"pending", "processing", "completed", "failed"}
    if status is not None and status not in allowed_statuses:
        raise HTTPException(status_code=422, detail="Unsupported task status")

    user = current_user(request)
    with psycopg.connect(DATABASE_URL) as connection:
        workspace_id = workspace_id_for_user(connection, user["sub"])
        rows = connection.execute(
            """
            SELECT id, task_type, status, error, created_at, updated_at,
                   attempt_count, completed_at
            FROM tasks
            WHERE workspace_id = %s AND (%s IS NULL OR status = %s)
            ORDER BY created_at DESC
            LIMIT %s OFFSET %s
            """,
            (workspace_id, status, status, limit, offset),
        ).fetchall()
        total = connection.execute(
            """
            SELECT COUNT(*) FROM tasks
            WHERE workspace_id = %s AND (%s IS NULL OR status = %s)
            """,
            (workspace_id, status, status),
        ).fetchone()[0]
    return {
        "items": [
            {
                "id": str(row[0]),
                "task_type": row[1],
                "status": row[2],
                "error": row[3],
                "created_at": row[4],
                "updated_at": row[5],
                "attempt_count": row[6],
                "completed_at": row[7],
            }
            for row in rows
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@app.get("/tasks/{task_id}")
def get_task(task_id: UUID, request: Request):
    user = current_user(request)
    with psycopg.connect(DATABASE_URL) as connection:
        workspace_id = workspace_id_for_user(connection, user["sub"])
        row = connection.execute(
            """
            SELECT id, task_type, payload, status, result, error, created_at, updated_at,
                   attempt_count, available_at, completed_at
            FROM tasks WHERE id = %s AND workspace_id = %s
            """,
            (task_id, workspace_id),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Task not found")
    return {
        "id": str(row[0]), "task_type": row[1], "payload": row[2],
        "status": row[3], "result": row[4], "error": row[5],
        "created_at": row[6], "updated_at": row[7],
        "attempt_count": row[8], "available_at": row[9], "completed_at": row[10],
    }


@app.post("/incidents/events", status_code=200)
def ingest_incident_event(event: IncidentEventCreate, request: Request):
    """Accept authenticated detector events and preserve active/recovery state."""
    try:
        workspace_id = UUID(DETECTOR_WORKSPACE_ID)
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=503,
            detail="Detector workspace is not configured",
        )

    event_id = request.headers.get("x-detector-event-id", "").strip()
    if not event_id or len(event_id) > 128:
        raise HTTPException(
            status_code=400,
            detail="A valid detector event ID is required",
        )

    with psycopg.connect(DATABASE_URL) as connection:
        with connection.cursor() as cursor:
            exists = cursor.execute(
                "SELECT 1 FROM workspaces WHERE id = %s",
                (workspace_id,),
            ).fetchone()
            if not exists:
                raise HTTPException(
                    status_code=503,
                    detail="Configured detector workspace does not exist",
                )

            if event.state == "active":
                detected_at = event.detected_at
                cursor.execute(
                    """
                    INSERT INTO incidents (
                        id, workspace_id, incident_type, service,
                        endpoint, status_code, details, status,
                        fingerprint, severity, occurrence_count,
                        detected_at, first_seen_at, last_seen_at
                    )
                    VALUES (
                        %s, %s, %s, %s, %s, %s, %s, 'open',
                        %s, %s, 1,
                        COALESCE(to_timestamp(%s), NOW()),
                        COALESCE(to_timestamp(%s), NOW()),
                        COALESCE(to_timestamp(%s), NOW())
                    )
                    ON CONFLICT (workspace_id, fingerprint)
                    WHERE fingerprint IS NOT NULL
                    DO NOTHING
                    """,
                    (
                        uuid4(), workspace_id,
                        event.incident_type or "unknown",
                        event.service, event.endpoint,
                        event.status_code, Jsonb(event.details),
                        event.fingerprint, event.severity,
                        detected_at, detected_at, detected_at,
                    ),
                )
                created = cursor.rowcount == 1

                incident = cursor.execute(
                    """
                    SELECT id, status
                    FROM incidents
                    WHERE workspace_id = %s AND fingerprint = %s
                    FOR UPDATE
                    """,
                    (workspace_id, event.fingerprint),
                ).fetchone()
                if incident is None:
                    raise HTTPException(
                        status_code=500,
                        detail="Could not create or retrieve incident",
                    )
                incident_id, previous_status = incident

                duplicate = cursor.execute(
                    """
                    SELECT 1
                    FROM incident_events
                    WHERE incident_id = %s
                      AND details->>'detector_event_id' = %s
                    LIMIT 1
                    """,
                    (incident_id, event_id),
                ).fetchone()
                if duplicate:
                    return {
                        "accepted": True,
                        "id": str(incident_id),
                        "duplicate": True,
                    }

                if not created:
                    cursor.execute(
                        """
                        UPDATE incidents
                        SET incident_type = %s,
                            service = %s,
                            endpoint = %s,
                            status_code = %s,
                            details = details || %s,
                            severity = %s,
                            status = 'open',
                            occurrence_count = occurrence_count + 1,
                            last_seen_at = COALESCE(to_timestamp(%s), NOW()),
                            resolved_at = NULL,
                            updated_at = NOW()
                        WHERE id = %s AND workspace_id = %s
                        """,
                        (
                            event.incident_type or "unknown",
                            event.service, event.endpoint,
                            event.status_code, Jsonb(event.details),
                            event.severity, detected_at,
                            incident_id, workspace_id,
                        ),
                    )

                event_type, should_investigate = active_event_transition(created, previous_status)
                cursor.execute(
                    """
                    INSERT INTO incident_events (incident_id, event_type, details)
                    VALUES (%s, %s, %s)
                    """,
                    (
                        incident_id,
                        event_type,
                        Jsonb({
                            **event.details,
                            "detector_event_id": event_id,
                            "state": "active",
                            "severity": event.severity,
                        }),
                    ),
                )
                if should_investigate:
                    _insert_investigation_task(cursor, incident_id, workspace_id)

                return {
                    "accepted": True,
                    "id": str(incident_id),
                    "event_type": event_type,
                    "investigation_queued": should_investigate,
                }

            # Resolved events must never be interpreted as active updates.
            incident = cursor.execute(
                """
                SELECT id
                FROM incidents
                WHERE workspace_id = %s AND fingerprint = %s
                FOR UPDATE
                """,
                (workspace_id, event.fingerprint),
            ).fetchone()
            if incident is None:
                return {"accepted": True, "id": None, "ignored": True}
            incident_id = incident[0]

            duplicate = cursor.execute(
                """
                SELECT 1
                FROM incident_events
                WHERE incident_id = %s
                  AND details->>'detector_event_id' = %s
                LIMIT 1
                """,
                (incident_id, event_id),
            ).fetchone()
            if duplicate:
                return {
                    "accepted": True,
                    "id": str(incident_id),
                    "duplicate": True,
                }

            cursor.execute(
                """
                UPDATE incidents
                SET status = 'resolved',
                    details = details || %s,
                    resolved_at = COALESCE(to_timestamp(%s), NOW()),
                    updated_at = NOW()
                WHERE id = %s AND workspace_id = %s
                """,
                (
                    Jsonb(event.details),
                    event.resolved_at,
                    incident_id,
                    workspace_id,
                ),
            )
            cursor.execute(
                """
                INSERT INTO incident_events (incident_id, event_type, details)
                VALUES (%s, 'resolved', %s)
                """,
                (
                    incident_id,
                    Jsonb({
                        **event.details,
                        "detector_event_id": event_id,
                        "state": "resolved",
                    }),
                ),
            )
            return {
                "accepted": True,
                "id": str(incident_id),
                "event_type": "resolved",
            }



@app.post("/incidents", status_code=201)
def create_incident(incident: IncidentCreate, request: Request):
    user = current_user(request)
    incident_id, task_id = uuid4(), uuid4()

    payload = {"incident_id": str(incident_id)}

    with psycopg.connect(DATABASE_URL) as connection:
        with connection.cursor() as cursor:
            workspace_id = workspace_id_for_user(
                connection, user["sub"]
            )

            # 1. Create incident
            cursor.execute(
                """
                INSERT INTO incidents (
                    id, workspace_id, incident_type, service, endpoint,
                    status_code, details, status
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, 'open')
                """,
                (
                    incident_id,
                    workspace_id,
                    incident.incident_type,
                    incident.service,
                    incident.endpoint,
                    incident.status_code,
                    Jsonb(incident.details),
                ),
            )

            # 2. Record the initial incident event
            event_details = {
                "source": "api",
                "incident_type": incident.incident_type,
                "service": incident.service,
                "endpoint": incident.endpoint,
                "status_code": incident.status_code,
                "details": incident.details,
            }

            cursor.execute(
                """
                INSERT INTO incident_events (
                    incident_id,
                    event_type,
                    details
                )
                VALUES (%s, %s, %s)
                """,
                (
                    incident_id,
                    "detected",
                    Jsonb(event_details),
                ),
            )

            # 3. Create investigation task
            cursor.execute(
                """
                INSERT INTO tasks (
                    id, workspace_id, task_type, payload, status
                )
                VALUES (%s, %s, 'investigate_incident', %s, 'pending')
                """,
                (
                    task_id,
                    workspace_id,
                    Jsonb(payload),
                ),
            )

            # 4. Enqueue task
            enqueue_task(cursor, task_id)

    logger.info(
        "Incident queued: incident=%s task=%s",
        incident_id,
        task_id,
    )

    return {
        "id": str(incident_id),
        "incident_type": incident.incident_type,
        "service": incident.service,
        "endpoint": incident.endpoint,
        "status_code": incident.status_code,
        "details": incident.details,
        "status": "open",
        "investigation_task_id": str(task_id),
        "investigation_status": "pending",
    }



@app.get("/incidents")
def list_incidents(request: Request):
    user = current_user(request)
    with psycopg.connect(DATABASE_URL) as connection:
        workspace_id = workspace_id_for_user(connection, user["sub"])
        rows = connection.execute(
            """
            SELECT i.id, i.incident_type, i.service, i.endpoint, i.status_code,
                   i.details, i.status, i.detected_at, i.updated_at,
                   t.status AS task_status, i.severity, i.occurrence_count,
                   i.first_seen_at, i.last_seen_at, i.resolved_at, i.fingerprint
            FROM incidents i
            LEFT JOIN tasks t
              ON t.workspace_id = i.workspace_id
             AND t.payload->>'incident_id' = i.id::text
             AND t.task_type = 'investigate_incident'
            WHERE i.workspace_id = %s
            ORDER BY i.detected_at DESC
            LIMIT 200
            """,
            (workspace_id,),
        ).fetchall()
    return [
        {
            "id": str(r[0]), "incident_type": r[1], "service": r[2],
            "endpoint": r[3], "status_code": r[4], "details": r[5],
            "status": r[6], "detected_at": r[7], "updated_at": r[8],
            "investigation_task_status": r[9], "severity": r[10],
            "occurrence_count": r[11], "first_seen_at": r[12],
            "last_seen_at": r[13], "resolved_at": r[14], "fingerprint": r[15],
        }
        for r in rows
    ]



@app.get("/incidents/{incident_id}/events")
def list_incident_events(incident_id: UUID, request: Request):
    user = current_user(request)
    with psycopg.connect(DATABASE_URL) as connection:
        workspace_id = workspace_id_for_user(connection, user["sub"])
        if not connection.execute(
            "SELECT 1 FROM incidents WHERE id=%s AND workspace_id=%s",
            (incident_id, workspace_id),
        ).fetchone():
            raise HTTPException(status_code=404, detail="Incident not found")
        rows = connection.execute(
            """
            SELECT event_type, details, created_at
            FROM incident_events WHERE incident_id=%s
            ORDER BY created_at ASC
            """,
            (incident_id,),
        ).fetchall()
    return [{"event_type": r[0], "details": r[1], "created_at": r[2]} for r in rows]



@app.get("/incidents/{incident_id}/investigation")
def get_investigation(incident_id: UUID, request: Request):
    user = current_user(request)
    with psycopg.connect(DATABASE_URL) as connection:
        workspace_id = workspace_id_for_user(connection, user["sub"])
        row = connection.execute(
            """
            SELECT i.status, inv.provider, inv.model, inv.analysis, inv.created_at,
                   t.status, t.error, t.id
            FROM incidents i
            LEFT JOIN investigations inv ON inv.incident_id = i.id
            LEFT JOIN tasks t
              ON t.workspace_id = i.workspace_id
             AND t.payload->>'incident_id' = i.id::text
             AND t.task_type = 'investigate_incident'
            WHERE i.id = %s AND i.workspace_id = %s
            """,
            (incident_id, workspace_id),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return {
        "incident_id": str(incident_id),
        "incident_status": row[0],
        "investigation_status": "completed" if row[3] is not None else (row[5] or "not_queued"),
        "investigation_task_id": str(row[7]) if row[7] else None,
        "investigation_error": row[6],
        "investigation": None if row[3] is None else {
            "provider": row[1], "model": row[2], "analysis": row[3], "created_at": row[4],
        },
    }


@app.post("/incidents/{incident_id}/investigate", status_code=202)
def request_incident_investigation(incident_id: UUID, request: Request):
    user = current_user(request)

    with psycopg.connect(DATABASE_URL) as connection:
        with connection.cursor() as cursor:
            workspace_id = workspace_id_for_user(
                connection, user["sub"]
            )

            # Lock the incident to prevent concurrent duplicate requests.
            incident = cursor.execute(
                """
                SELECT id
                FROM incidents
                WHERE id = %s AND workspace_id = %s
                FOR UPDATE
                """,
                (incident_id, workspace_id),
            ).fetchone()

            if incident is None:
                raise HTTPException(
                    status_code=404,
                    detail="Incident not found",
                )

            # Reuse an investigation that is already running or queued.
            existing_task = cursor.execute(
                """
                SELECT id, status
                FROM tasks
                WHERE workspace_id = %s
                AND task_type = 'investigate_incident'
                AND payload->>'incident_id' = %s
                AND status IN ('pending', 'processing')
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (workspace_id, str(incident_id)),
            ).fetchone()

            if existing_task:
                return {
                    "incident_id": str(incident_id),
                    "task_id": str(existing_task[0]),
                    "status": existing_task[1],
                    "reused_existing_task": True,
                }

            # Create a fresh investigation using the registered repository.
            task_id = _insert_investigation_task(
                cursor,
                incident_id,
                workspace_id,
            )

            logger.info(
                "Incident re-investigation queued: incident=%s task=%s",
                incident_id,
                task_id,
            )

            return {
                "incident_id": str(incident_id),
                "task_id": str(task_id),
                "status": "pending",
                "reused_existing_task": False,
            }



@app.get("/evaluation/summary")
def evaluation_summary(request: Request):
    user = current_user(request)
    with psycopg.connect(DATABASE_URL) as connection:
        workspace_id = workspace_id_for_user(connection, user["sub"])
        total_incidents = connection.execute(
            "SELECT COUNT(*) FROM incidents WHERE workspace_id=%s", (workspace_id,)
        ).fetchone()[0]
        investigated = connection.execute(
            """
            SELECT COUNT(*) FROM investigations inv
            JOIN incidents i ON i.id=inv.incident_id
            WHERE i.workspace_id=%s
            """,
            (workspace_id,),
        ).fetchone()[0]
        reproduced, verified_patches, pull_requests = connection.execute(
            """
            SELECT
              COUNT(*) FILTER (WHERE inv.analysis->'sandbox_verification'->>'status'='reproduced'),
              COUNT(*) FILTER (WHERE inv.analysis->'patch_workflow'->>'status'='verified'),
              COUNT(*) FILTER (WHERE inv.analysis->'patch_workflow'->'github'->>'status'='pull_request_created')
            FROM investigations inv
            JOIN incidents i ON i.id=inv.incident_id
            WHERE i.workspace_id=%s
            """,
            (workspace_id,),
        ).fetchone()
        completed_tasks, failed_tasks = connection.execute(
            """
            SELECT COUNT(*) FILTER (WHERE status='completed'),
                   COUNT(*) FILTER (WHERE status='failed')
            FROM tasks WHERE workspace_id=%s
            """,
            (workspace_id,),
        ).fetchone()
    return {
        "incidents_total": total_incidents,
        "investigations_completed": investigated,
        "reproduction_tests_passed": reproduced,
        "patches_verified": verified_patches,
        "github_pull_requests_created": pull_requests,
        "tasks_completed": completed_tasks,
        "tasks_failed": failed_tasks,
        "root_cause_accuracy": "Requires human-labelled ground truth; not inferred automatically",
    }



class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=256)

class ApprovalRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    comment: str | None = Field(default=None, max_length=2000)

@app.post("/auth/login")
def login(body: LoginRequest, request: Request, response: Response):
    with psycopg.connect(DATABASE_URL) as connection:
        row = connection.execute(
            "SELECT id,email,password_hash,role,active FROM users WHERE email=%s",
            (body.email.strip().lower(),),
        ).fetchone()

    if not row or not row[4] or not _password_matches(body.password, row[2]):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    user_id = str(row[0])
    token = _token_for(user_id, row[1], "owner")

    # New browser clients use the revocable HttpOnly session cookie.
    # Keep the JWT response temporarily for existing API clients.
    set_session_cookies(response, request, user_id)

    audit(
        row[0],
        "auth.login",
        "user",
        row[0],
        {},
        request.client.host if request.client else None,
    )

    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": TOKEN_TTL_SECONDS,
        "user": {"id": user_id, "email": row[1], "role": "owner"},
    }


def _workspace_for_user(connection, user_id: str):
    """A user has exactly one personal workspace and owns it."""
    return connection.execute(
        """
        SELECT w.id, w.name, w.slug, w.onboarding_completed, 'owner'
        FROM workspaces w
        WHERE w.owner_id = %s
        LIMIT 1
        """,
        (user_id,),
    ).fetchone()



@app.get("/auth/me")
def me(request: Request):
    claims = current_user(request)
    with psycopg.connect(DATABASE_URL) as connection:
        row = connection.execute(
            "SELECT id,email,role,active FROM users WHERE id=%s",
            (claims["sub"],),
        ).fetchone()
        if not row or not row[3]:
            raise HTTPException(status_code=401, detail="User is inactive")
        workspace = _workspace_for_user(connection, str(row[0]))

    if workspace is None:
        raise HTTPException(
            status_code=409,
            detail="No workspace is assigned to this account. Contact an administrator.",
        )

    return {
        "id": str(row[0]),
        "email": row[1],
        "role": "owner",
        "workspace": {
            "id": str(workspace[0]),
            "name": workspace[1],
            "slug": workspace[2],
            "onboarding_completed": workspace[3],
            "role": workspace[4],
        },
    }


@app.get("/workspaces")
def list_workspaces(request: Request):
    user = current_user(request)
    with psycopg.connect(DATABASE_URL) as connection:
        rows = connection.execute(
            """
            SELECT w.id, w.name, w.slug, w.onboarding_completed,
                   w.owner_id, u.email, w.created_at
            FROM workspaces w
            JOIN users u ON u.id = w.owner_id
            WHERE w.owner_id = %s
            ORDER BY w.created_at
            """,
            (user["sub"],),
        ).fetchall()
    return [
        {
            "id": str(r[0]), "name": r[1], "slug": r[2],
            "onboarding_completed": r[3], "owner_id": str(r[4]),
            "owner_email": r[5], "created_at": r[6],
        }
        for r in rows
    ]



@app.post("/workspaces/{workspace_id}/onboarding/complete")
def complete_workspace_onboarding(workspace_id: UUID, request: Request):
    user = current_user(request)
    with psycopg.connect(DATABASE_URL) as connection:
        require_workspace_owner(connection, workspace_id, user["sub"])
        updated = connection.execute(
            """
            UPDATE workspaces
            SET onboarding_completed = TRUE, updated_at = NOW()
            WHERE id = %s AND owner_id = %s
            RETURNING id, name, slug, onboarding_completed
            """,
            (workspace_id, user["sub"]),
        ).fetchone()
        if not updated:
            raise HTTPException(status_code=404, detail="Workspace not found")
    audit(user["sub"], "workspace.onboarding.completed", "workspace",
          workspace_id, {}, request.client.host if request.client else None)
    return {"id": str(updated[0]), "name": updated[1],
            "slug": updated[2], "onboarding_completed": updated[3]}


@app.get("/users")
def list_users(request: Request):
    user = current_user(request)
    with psycopg.connect(DATABASE_URL) as connection:
        row = connection.execute(
            "SELECT id,email,role,active,created_at FROM users WHERE id=%s",
            (user["sub"],),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="User not found")
    return [{"id": str(row[0]), "email": row[1], "role": "owner",
             "active": row[3], "created_at": row[4]}]


class UserCreate(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=12, max_length=256)
    role: Literal["admin", "operator", "viewer"] = "viewer"

@app.post("/users")
def create_user(body: UserCreate, request: Request):
    raise HTTPException(
        status_code=403,
        detail="Each account is self-managed. Register a separate account to create another workspace.",
    )


@app.get("/pull-requests")
def list_pull_requests(request: Request):
    user = current_user(request)
    with psycopg.connect(DATABASE_URL) as connection:
        workspace_id = workspace_id_for_user(connection, user["sub"])
        rows = connection.execute(
            """
            SELECT id,repository,number,title,url,state,head_sha,head_branch,base_branch,
                   github_author,github_approved,github_approvers,last_synced_at,github_approved_sha
            FROM pull_requests WHERE workspace_id=%s ORDER BY last_synced_at DESC
            """,
            (workspace_id,),
        ).fetchall()
        result = []
        for r in rows:
            approvals = connection.execute(
                """
                SELECT u.email,a.decision,a.comment,a.created_at
                FROM dashboard_approvals a JOIN users u ON u.id=a.user_id
                WHERE a.pull_request_id=%s
                  AND a.head_sha=(SELECT head_sha FROM pull_requests WHERE id=%s AND workspace_id=%s)
                ORDER BY a.created_at DESC
                """,
                (r[0], r[0], workspace_id),
            ).fetchall()
            result.append({
                "id": r[0], "repository": r[1], "number": r[2], "title": r[3],
                "url": r[4], "state": r[5], "head_sha": r[6], "head_branch": r[7],
                "base_branch": r[8], "github_author": r[9], "github_approved": r[10],
                "github_approvers": r[11], "last_synced_at": r[12],
                "github_approved_sha": r[13],
                "dashboard_approvals": [
                    {"email": a[0], "decision": a[1], "comment": a[2], "created_at": a[3]}
                    for a in approvals
                ],
            })
    return result



def evaluate_approval_gate(
    pr_state: str,
    stored_sha: str,
    current_sha: str,
    github_approvers: list[str],
    dashboard_decisions: list[str],
    approval_mode: str = "dual",
) -> tuple[bool, str]:
    """Enforce solo-owner or dual approval for the current open PR head."""
    mode = (approval_mode or "dual").strip().lower()

    if mode not in {"solo", "dual"}:
        return False, "Invalid approval mode; configure solo or dual"

    if pr_state != "open":
        return False, "Only open pull requests can be deployed"

    if stored_sha != current_sha:
        return False, "PR head changed. Dashboard approval must be renewed for the latest commit."

    dashboard_ok = (
        "approved" in dashboard_decisions
        and "rejected" not in dashboard_decisions
    )

    if not dashboard_ok:
        return False, "Dashboard approval for the current commit is required"

    if mode == "solo":
        return True, (
            "Solo-mode dashboard confirmation recorded for the current commit; "
            "no independent GitHub review is claimed"
        )

    if not github_approvers:
        return False, "Independent GitHub approval for the current commit is required in dual mode"

    return True, "Approvals verified for current commit"

def _github_paginated(token: str, path: str) -> list[dict[str, Any]]:
    """Fetch bounded GitHub pages; fail closed if the result exceeds the cap."""
    result: list[dict[str, Any]] = []
    for page in range(1, 21):
        separator = "&" if "?" in path else "?"
        chunk = github_get(token, f"{path}{separator}per_page=100&page={page}")
        if not isinstance(chunk, list):
            raise HTTPException(502, "GitHub returned an invalid paginated response")
        result.extend(chunk)
        if len(chunk) < 100:
            return result
    raise HTTPException(409, "GitHub file list exceeds the staging verification limit")


@app.post("/internal/staging/source")
def internal_staging_source(body: StagingSourceRequest):
    """Revalidate approval and return the one permitted staging source file."""
    configured_mode = os.getenv("APPROVAL_MODE", "dual").strip().lower()
    if body.approval_mode != configured_mode:
        raise HTTPException(
            status_code=409,
            detail="Staging approval mode differs from the API's configured approval mode.",
        )

    if body.repository not in registered_workspace_repositories(body.workspace_id):
        raise HTTPException(
            status_code=404,
            detail="Repository is not registered in the requested workspace.",
        )

    token = workspace_github_token(body.workspace_id, body.repository)
    try:
        pull, current_sha, approvers, changes_requested = github_pull_and_approvals(
            token,
            body.repository,
            body.pull_request_number,
        )
        repository_path = urllib.parse.quote(body.repository, safe="/")
        repository_info = github_get(token, f"/repos/{repository_path}")
        files = _github_paginated(
            token,
            f"/repos/{repository_path}/pulls/{body.pull_request_number}/files",
        )
        shape_error = staging_pr_shape_error(
            pull,
            repository_info,
            body.repository,
            body.head_sha,
            files,
        )
        if shape_error:
            status_code, detail = shape_error
            raise HTTPException(status_code=status_code, detail=detail)
        if current_sha != body.head_sha:
            raise HTTPException(
                status_code=409,
                detail="Pull request head changed; staging must use the exact approved commit.",
            )

        with psycopg.connect(DATABASE_URL) as connection:
            row = connection.execute(
                """
                SELECT id, head_sha
                FROM pull_requests
                WHERE workspace_id=%s AND repository=%s AND number=%s
                """,
                (body.workspace_id, body.repository, body.pull_request_number),
            ).fetchone()
            if not row:
                raise HTTPException(
                    status_code=404,
                    detail="Pull request is not synchronized into this workspace.",
                )
            decisions = connection.execute(
                """
                SELECT decision
                FROM dashboard_approvals
                WHERE pull_request_id=%s AND head_sha=%s
                """,
                (row[0], current_sha),
            ).fetchall()

        allowed, reason = evaluate_approval_gate(
            "open",
            row[1],
            current_sha,
            [] if changes_requested else approvers,
            [decision[0] for decision in decisions],
            configured_mode,
        )
        if not allowed:
            raise HTTPException(status_code=409, detail=reason)

        source_data = github_get(
            token,
            (
                f"/repos/{repository_path}/contents/apps/demo/main.py"
                f"?ref={urllib.parse.quote(current_sha)}"
            ),
        )
        if source_data.get("encoding") != "base64" or not source_data.get("content"):
            raise HTTPException(
                status_code=502,
                detail="GitHub did not return the verified staging source as base64.",
            )
        try:
            source_bytes = base64.b64decode(source_data["content"], validate=False)
            source_text = source_bytes.decode("utf-8")
            compile(source_text, "apps/demo/main.py", "exec")
        except (ValueError, UnicodeDecodeError, SyntaxError):
            raise HTTPException(
                status_code=422,
                detail="Staging source is not valid UTF-8 Python.",
            )
        if not source_bytes or len(source_bytes) > 100 * 1024:
            raise HTTPException(
                status_code=413,
                detail="Staging source is empty or exceeds 100 KB.",
            )

        return {
            "repository": body.repository,
            "pull_request_number": body.pull_request_number,
            "head_sha": current_sha,
            "source_base64": base64.b64encode(source_bytes).decode("ascii"),
        }
    finally:
        token = ""








@app.post("/pull-requests/sync")
def sync_pull_requests(request: Request):
    user = current_user(request)
    synced = []

    with psycopg.connect(DATABASE_URL) as connection:
        workspace_id = workspace_id_for_user(connection, user["sub"])

    repositories = registered_workspace_repositories(workspace_id)

    if not repositories:
        raise HTTPException(
            status_code=409,
            detail="No GitHub repositories are registered in this workspace.",
        )

    for repository in repositories:
        token = workspace_github_token(workspace_id, repository)

        try:
            repo = urllib.parse.quote(repository, safe="/")
            pulls = github_get(
                token,
                f"/repos/{repo}/pulls?state=all&per_page=100",
            )

            for listed in pulls:
                pull, head_sha, approvers, changes_requested = github_pull_and_approvals(
                    token,
                    repository,
                    int(listed["number"]),
                )

                approved = bool(approvers) and not changes_requested

                with psycopg.connect(DATABASE_URL) as connection:
                    row = connection.execute(
                        """
                        INSERT INTO pull_requests
                            (workspace_id, repository, number, title, url,
                            state, head_sha, head_branch, base_branch,
                            github_author, github_approved, github_approvers,
                            github_approved_sha, last_synced_at)
                        VALUES
                            (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,NOW())
                        ON CONFLICT (workspace_id, repository, number)
                        DO UPDATE SET
                            title=EXCLUDED.title,
                            url=EXCLUDED.url,
                            state=EXCLUDED.state,
                            head_sha=EXCLUDED.head_sha,
                            head_branch=EXCLUDED.head_branch,
                            base_branch=EXCLUDED.base_branch,
                            github_author=EXCLUDED.github_author,
                            github_approved=EXCLUDED.github_approved,
                            github_approvers=EXCLUDED.github_approvers,
                            github_approved_sha=EXCLUDED.github_approved_sha,
                            last_synced_at=NOW()
                        RETURNING id
                        """,
                        (
                            workspace_id,
                            repository,
                            pull["number"],
                            pull["title"],
                            pull["html_url"],
                            pull["state"],
                            head_sha,
                            pull["head"]["ref"],
                            pull["base"]["ref"],
                            pull.get("user", {}).get("login"),
                            approved,
                            Jsonb(approvers),
                            head_sha if approved else None,
                        ),
                    ).fetchone()

                synced.append({
                    "id": row[0],
                    "repository": repository,
                    "number": pull["number"],
                    "head_sha": head_sha,
                    "github_approved": approved,
                    "approvers": approvers,
                    "changes_requested": changes_requested,
                })
        finally:
                # Do not retain a decrypted credential after this repository.
            del token

    audit(
        user["sub"],
        "github.pull_requests.sync",
        "pull_requests",
        None,
        {"count": len(synced), "repositories": len(repositories)},
        request.client.host if request.client else None,
    )

    return {
        "synced": len(synced),
        "repositories": repositories,
        "pull_requests": synced,
    }

@app.post("/pull-requests/{pull_request_id}/approval")
def decide_pull_request(pull_request_id: int, body: ApprovalRequest, request: Request):
    user = current_user(request)
    with psycopg.connect(DATABASE_URL) as connection:
        with connection.cursor() as cursor:
            workspace_id = workspace_id_for_user(connection, user["sub"])
            cursor.execute(
                """
                SELECT id,github_author,head_sha,state FROM pull_requests
                WHERE id=%s AND workspace_id=%s FOR UPDATE
                """,
                (pull_request_id, workspace_id),
            )
            pr = cursor.fetchone()
            if not pr:
                raise HTTPException(status_code=404, detail="Pull request not found")
            if pr[3] != "open":
                raise HTTPException(status_code=409, detail="Only open pull requests can receive dashboard approval")
            cursor.execute("SELECT email FROM users WHERE id=%s AND active=TRUE", (user["sub"],))
            user_row = cursor.fetchone()
            if not user_row:
                raise HTTPException(status_code=401, detail="User is inactive")
            cursor.execute(
                """
                INSERT INTO dashboard_approvals(id,pull_request_id,user_id,decision,comment,head_sha)
                VALUES (%s,%s,%s,%s,%s,%s)
                ON CONFLICT(pull_request_id,user_id)
                DO UPDATE SET decision=EXCLUDED.decision,comment=EXCLUDED.comment,
                              head_sha=EXCLUDED.head_sha,created_at=NOW()
                """,
                (uuid4(), pull_request_id, user["sub"], body.decision, body.comment, pr[2]),
            )
    audit(user["sub"], f"pull_request.{body.decision}", "pull_request", pull_request_id,
          {"comment": body.comment, "head_sha": pr[2]},
          request.client.host if request.client else None)
    return {"pull_request_id": pull_request_id, "decision": body.decision,
            "reviewer": user_row[0], "head_sha": pr[2]}


def _staging_controller_post(path: str, payload: dict[str, Any]) -> dict[str, Any]:
    if not STAGING_CONTROLLER_URL or not STAGING_CONTROLLER_TOKEN:
        raise HTTPException(status_code=503, detail="Local staging controller is not configured")
    request = urllib.request.Request(
        STAGING_CONTROLLER_URL + path,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {STAGING_CONTROLLER_TOKEN}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=600) as response:
            return json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        try:
            detail = json.loads(exc.read().decode()).get("detail", "Staging controller rejected request")
        except Exception:
            detail = "Staging controller rejected request"
        raise HTTPException(
            status_code=exc.code if 400 <= exc.code < 600 else 502,
            detail=str(detail),
        ) from exc
    except urllib.error.URLError as exc:
        raise HTTPException(status_code=502, detail="Local staging controller is unavailable") from exc


@app.post("/pull-requests/{pull_request_id}/deploy")
def request_deployment(pull_request_id: int, request: Request):
    user = current_user(request)
    with psycopg.connect(DATABASE_URL) as connection:
        workspace_id = workspace_id_for_user(connection, user["sub"])
        pr0 = connection.execute(
            "SELECT repository,number FROM pull_requests WHERE id=%s AND workspace_id=%s",
            (pull_request_id, workspace_id),
        ).fetchone()
    if not pr0:
        raise HTTPException(status_code=404, detail="Pull request not found")
    repository = pr0[0]
    github_token = workspace_github_token(workspace_id, repository)
    try:
        pull, current_sha, current_approvers, changes_requested = github_pull_and_approvals(
            github_token,
            repository,
            int(pr0[1]),
        )
    finally:
        github_token = ""
    if pull.get("state") != "open":
        raise HTTPException(status_code=409, detail="Only open pull requests can be deployed")
    github_ok = bool(current_approvers) and not changes_requested
    gate_error = None
    deployment_id = None
    already_healthy = None
    with psycopg.connect(DATABASE_URL) as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT repository,number,state,head_sha FROM pull_requests WHERE id=%s AND workspace_id=%s FOR UPDATE",
                (pull_request_id, workspace_id),
            )
            pr = cursor.fetchone()
            if not pr:
                raise HTTPException(status_code=404, detail="Pull request not found")
            if pr[2] != "open":
                raise HTTPException(status_code=409, detail="Only open pull requests can be deployed")
            cursor.execute(
                """UPDATE pull_requests SET head_sha=%s,github_approved=%s,
                   github_approvers=%s,github_approved_sha=%s,last_synced_at=NOW() WHERE id=%s AND workspace_id=%s""",
                (current_sha, github_ok, Jsonb(current_approvers),
                 current_sha if github_ok else None, pull_request_id, workspace_id),
            )
            cursor.execute(
                """SELECT a.decision FROM dashboard_approvals a
                   JOIN pull_requests p ON p.id=a.pull_request_id
                   WHERE a.pull_request_id=%s AND a.head_sha=%s AND p.workspace_id=%s""",
                (pull_request_id, current_sha, workspace_id),
            )
            decisions = [row[0] for row in cursor.fetchall()]
            approval_mode = os.getenv("APPROVAL_MODE", "dual").strip().lower()
            allowed, reason = evaluate_approval_gate(
                pr[2], pr[3], current_sha,
                ([] if changes_requested else current_approvers),
                decisions, approval_mode,
            )
            if not allowed:
                gate_error = {
                    "message": reason, "github_approved": github_ok,
                    "dashboard_approved": ("approved" in decisions and "rejected" not in decisions),
                    "head_sha": current_sha,
                }
            else:
                cursor.execute(
                    """SELECT id,status,staging_url,health_status FROM deployments
                       WHERE pull_request_id=%s AND head_sha=%s
                       AND status IN ('deploying','healthy') ORDER BY created_at DESC LIMIT 1""",
                    (pull_request_id, current_sha),
                )
                existing = cursor.fetchone()
                if existing and existing[1] == "healthy":
                    deployment_id = existing[0]
                    already_healthy = {
                        "deployment_id": str(existing[0]), "status": "healthy",
                        "deployed": True, "staging_url": existing[2],
                        "health_status": existing[3], "idempotent": True,
                    }
                elif existing:
                    deployment_id = existing[0]
                else:
                    deployment_id = uuid4()
                    cursor.execute(
                        """INSERT INTO deployments
                           (id,pull_request_id,requested_by,status,head_sha,details)
                           VALUES (%s,%s,%s,'deploying',%s,%s)""",
                        (deployment_id, pull_request_id, user["sub"], current_sha,
                         Jsonb({
                            "repository": pr[0],
                            "number": pr[1],
                            "head_sha": current_sha,
                            "approval_mode": approval_mode,
                            "solo_owner_confirmation": approval_mode == "solo",
                        })),
                    )
                if not already_healthy:
                    cursor.execute(
                        "UPDATE deployments SET status='deploying',updated_at=NOW() WHERE id=%s",
                        (deployment_id,),
                    )

    if gate_error:
        raise HTTPException(status_code=409, detail=gate_error)
    if already_healthy:
        return already_healthy

    audit(user["sub"], "deployment.started", "deployment", deployment_id,
          {"pull_request_id": pull_request_id, "head_sha": current_sha},
          request.client.host if request.client else None)
    try:
        result = _staging_controller_post("/deploy", {
            "deployment_id": str(deployment_id),
            "workspace_id": str(workspace_id),
            "repository": repository,
            "pull_request_number": int(pr0[1]),
            "head_sha": current_sha,
            "approval_mode": approval_mode,
        })
        if result.get("status") != "healthy" or result.get("deployed_sha") != current_sha:
            raise HTTPException(status_code=502, detail="Staging controller did not verify the requested commit")
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                """UPDATE deployments SET status='healthy',staging_url=%s,deployed_sha=%s,
                   health_status=%s,details=%s,updated_at=NOW() WHERE id=%s""",
                (result["staging_url"], result["deployed_sha"],
                 result.get("health_status", "healthy"),
                 Jsonb({
                    "container_id": result.get("container_id"),
                    "note": "Isolated staging container passed /health and /demo/ok.",
                    "idempotent": result.get("idempotent", False),
                    "approval_mode": approval_mode,
                    "solo_owner_confirmation": approval_mode == "solo",
                }),
                deployment_id),
            )
        audit(user["sub"], "deployment.healthy", "deployment", deployment_id,
              {"staging_url": result["staging_url"], "head_sha": current_sha},
              request.client.host if request.client else None)
        return {"deployment_id": str(deployment_id), "status": "healthy", "deployed": True,
                "staging_url": result["staging_url"], "deployed_sha": current_sha,
                "health_status": result.get("health_status", "healthy")}
    except Exception as exc:
        message = exc.detail if isinstance(exc, HTTPException) else str(exc)
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                "UPDATE deployments SET status='failed',health_status='failed',details=%s,updated_at=NOW() WHERE id=%s",
                (Jsonb({"error": str(message)[:1000], "head_sha": current_sha, "approval_mode": approval_mode, "solo_owner_confirmation": approval_mode == "solo"}), deployment_id),
            )
        audit(user["sub"], "deployment.failed", "deployment", deployment_id,
              {"error": str(message)[:500]}, request.client.host if request.client else None)
        if isinstance(exc, HTTPException):
            raise
        raise HTTPException(status_code=502, detail="Staging deployment failed") from exc


@app.post("/deployments/{deployment_id}/rollback")
def rollback_deployment(deployment_id: UUID, request: Request):
    user = current_user(request)
    with psycopg.connect(DATABASE_URL) as connection:
        workspace_id = workspace_id_for_user(connection, user["sub"])
        target = connection.execute(
            """
            SELECT d.pull_request_id,d.head_sha,d.staging_url,d.status,p.number
            FROM deployments d
            JOIN pull_requests p ON p.id=d.pull_request_id
            WHERE d.id=%s AND p.workspace_id=%s
            """,
            (deployment_id, workspace_id),
        ).fetchone()
        if not target or target[3] not in {"healthy", "rolled_back"}:
            raise HTTPException(status_code=404, detail="Previously verified staging revision not found")
    result = _staging_controller_post(f"/rollback/{deployment_id}", {})
    if result.get("status") != "healthy" or result.get("deployed_sha") != target[1]:
        raise HTTPException(status_code=502, detail="Staging rollback target failed verification")
    with psycopg.connect(DATABASE_URL) as connection:
        connection.execute(
            """
            UPDATE deployments SET status='rolled_back',updated_at=NOW()
            WHERE pull_request_id=%s AND status='healthy' AND id<>%s
              AND EXISTS (SELECT 1 FROM pull_requests p
                          WHERE p.id=deployments.pull_request_id AND p.workspace_id=%s)
            """,
            (target[0], deployment_id, workspace_id),
        )
        connection.execute(
            """
            UPDATE deployments SET status='healthy',staging_url=%s,health_status=%s,updated_at=NOW()
            WHERE id=%s AND EXISTS (SELECT 1 FROM pull_requests p
                                    WHERE p.id=deployments.pull_request_id AND p.workspace_id=%s)
            """,
            (result["staging_url"], result.get("health_status", "rollback_target_verified"),
             deployment_id, workspace_id),
        )
    audit(user["sub"], "deployment.rollback", "deployment", deployment_id,
          {"restored_sha": target[1]}, request.client.host if request.client else None)
    return {"deployment_id": str(deployment_id), "status": "rolled_back",
            "staging_url": result["staging_url"], "deployed_sha": target[1],
            "message": "Previous healthy staging revision is active."}


@app.get("/deployments")
def list_deployments(request: Request):
    user = current_user(request)
    with psycopg.connect(DATABASE_URL) as connection:
        workspace_id = workspace_id_for_user(connection, user["sub"])
        rows = connection.execute(
            """
            SELECT d.id,d.pull_request_id,d.requested_by,d.status,d.staging_url,
                   d.deployed_sha,d.health_status,d.details,d.created_at,d.updated_at
            FROM deployments d
            JOIN pull_requests p ON p.id=d.pull_request_id
            WHERE p.workspace_id=%s
            ORDER BY d.created_at DESC LIMIT 100
            """,
            (workspace_id,),
        ).fetchall()
    return [
        {"id": str(r[0]), "pull_request_id": r[1],
         "requested_by": str(r[2]), "status": r[3], "staging_url": r[4],
         "deployed_sha": r[5], "health_status": r[6], "details": r[7],
         "created_at": r[8], "updated_at": r[9]}
        for r in rows
    ]


@app.get("/audit-logs")
def get_audit_logs(request: Request):
    user = current_user(request)
    with psycopg.connect(DATABASE_URL) as connection:
        workspace_id = workspace_id_for_user(connection, user["sub"])
        rows = connection.execute(
            """
            SELECT a.id,a.action,a.resource_type,a.resource_id,a.details,a.ip_address,
                   a.created_at,u.email
            FROM audit_logs a
            LEFT JOIN users u ON u.id=a.actor_id
            WHERE a.workspace_id=%s
            ORDER BY a.created_at DESC LIMIT 300
            """,
            (workspace_id,),
        ).fetchall()
    return [
        {"id": r[0], "action": r[1], "resource_type": r[2], "resource_id": r[3],
         "details": r[4], "ip_address": str(r[5]) if r[5] else None,
         "created_at": r[6], "actor": r[7] or "system"}
        for r in rows
    ]


@app.get("/metrics")
def metrics():
    return Response(generate_latest(), media_type="text/plain")

# Workspace-scoped GitHub integration routes.
from github_routes import router as github_integrations_router

app.include_router(github_integrations_router)

from monitoring_routes import router as monitoring_router

app.include_router(monitoring_router)

from github_patch_routes import router as github_patch_router
app.include_router(github_patch_router)
