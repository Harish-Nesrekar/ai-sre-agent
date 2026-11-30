"""Google/GitHub OAuth and revocable session management."""

from __future__ import annotations

import hashlib
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import httpx
import psycopg
from authlib.integrations.starlette_client import OAuth
from authlib.integrations.base_client.errors import OAuthError
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse

DATABASE_URL = os.environ["DATABASE_URL"]
FRONTEND_ORIGIN = os.getenv("FRONTEND_ORIGIN", "http://localhost:3000").rstrip("/")
API_PUBLIC_URL = os.getenv("API_PUBLIC_URL", "http://localhost:8000").rstrip("/")

SESSION_TTL_SECONDS = int(os.getenv("SESSION_TTL_SECONDS", "28800"))
SESSION_COOKIE_SECURE = os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true"

SESSION_COOKIE = "sre_session"
CSRF_COOKIE = "sre_csrf"

router = APIRouter()
oauth = OAuth()


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def configure_oauth() -> None:
    google_id = os.getenv("GOOGLE_CLIENT_ID", "").strip()
    google_secret = os.getenv("GOOGLE_CLIENT_SECRET", "").strip()

    github_id = os.getenv("GITHUB_CLIENT_ID", "").strip()
    github_secret = os.getenv("GITHUB_CLIENT_SECRET", "").strip()

    if google_id and google_secret:
        oauth.register(
            name="google",
            client_id=google_id,
            client_secret=google_secret,
            server_metadata_url=(
                "https://accounts.google.com/.well-known/openid-configuration"
            ),
            client_kwargs={
                "scope": "openid email profile",
                "code_challenge_method": "S256",
            },
        )

    if github_id and github_secret:
        oauth.register(
            name="github",
            client_id=github_id,
            client_secret=github_secret,
            authorize_url="https://github.com/login/oauth/authorize",
            access_token_url="https://github.com/login/oauth/access_token",
            api_base_url="https://api.github.com/",
            client_kwargs={
                "scope": "read:user user:email",
                "code_challenge_method": "S256",
            },
        )


configure_oauth()


def get_provider(provider: str):
    if provider not in {"google", "github"}:
        raise HTTPException(status_code=404, detail="Unsupported OAuth provider")

    client = oauth.create_client(provider)
    if client is None:
        raise HTTPException(
            status_code=503,
            detail=f"{provider.title()} OAuth is not configured",
        )
    return client


def set_session_cookies(response, request: Request, user_id: str):
    session_token = secrets.token_urlsafe(48)
    csrf_token = secrets.token_urlsafe(32)
    expires_at = datetime.now(timezone.utc) + timedelta(
        seconds=SESSION_TTL_SECONDS
    )

    with psycopg.connect(DATABASE_URL) as connection:
        connection.execute(
            """
            INSERT INTO auth_sessions (
                id, user_id, token_hash, csrf_token_hash,
                expires_at, user_agent, ip_address
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (
                uuid4(),
                user_id,
                sha256(session_token),
                sha256(csrf_token),
                expires_at,
                request.headers.get("user-agent", "")[:1000],
                request.client.host if request.client else None,
            ),
        )

        response.set_cookie(
            SESSION_COOKIE, session_token,
            max_age=SESSION_TTL_SECONDS,
            httponly=True,
            secure=SESSION_COOKIE_SECURE,
            samesite="lax",
            path="/",
        )
        response.set_cookie(
            CSRF_COOKIE, csrf_token,
            max_age=SESSION_TTL_SECONDS,
            httponly=False,
            secure=SESSION_COOKIE_SECURE,
            samesite="lax",
            path="/",
        )
        return response


def get_session_claims(token: str):
    if not token:
        return None

    with psycopg.connect(DATABASE_URL) as connection:
        row = connection.execute(
            """
            SELECT u.id, u.email, u.role, s.csrf_token_hash
            FROM auth_sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = %s
            AND s.revoked_at IS NULL
            AND s.expires_at > NOW()
            AND u.active = TRUE
            """,
            (sha256(token),),
        ).fetchone()

        if not row:
            return None

        return {
            "sub": str(row[0]),
            "email": row[1],
            "role": row[2],
            "_csrf_token_hash": row[3],
        }


def create_session(request: Request, user_id: str) -> RedirectResponse:
    response = RedirectResponse(
        url=f"{FRONTEND_ORIGIN}/?auth=success",
        status_code=303,
    )
    return set_session_cookies(response, request, user_id)


def authenticated_link_user(request: Request) -> str:
    token = request.cookies.get(SESSION_COOKIE, "")
    if not token:
        raise HTTPException(401, "Sign in before linking an account")

    with psycopg.connect(DATABASE_URL) as connection:
        row = connection.execute(
            """
            SELECT s.user_id
            FROM auth_sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = %s
            AND s.revoked_at IS NULL
            AND s.expires_at > NOW()
            AND u.active = TRUE
            """,
            (sha256(token),),
        ).fetchone()

        if not row:
            raise HTTPException(401, "A valid signed-in session is required")

        return str(row[0])


async def fetch_identity(provider: str, client, token: dict):
    if provider == "google":
        # Authlib validates Google's ID token and exposes its claims here.
        userinfo = token.get("userinfo")
        if not userinfo:
            raise HTTPException(
                403, "Google did not provide a validated OpenID identity"
            )

        if (
            userinfo.get("iss") not in {
                "https://accounts.google.com",
                "accounts.google.com",
            }
            or not userinfo.get("sub")
            or not userinfo.get("email")
            or userinfo.get("email_verified") is not True
        ):
            raise HTTPException(
                403, "Google did not provide a verified account identity"
            )

        return {
            "provider_user_id": str(userinfo["sub"]),
            "email": userinfo["email"].strip().lower(),
            "email_verified": True,
        }

    response = await client.get("user", token=token)
    response.raise_for_status()
    profile = response.json()

    if not profile.get("id"):
        raise HTTPException(403, "GitHub account identity is unavailable")

    emails_response = await client.get("user/emails", token=token)
    emails_response.raise_for_status()
    emails = emails_response.json()

    verified_primary = next(
        (
            item for item in emails
            if item.get("primary") is True
            and item.get("verified") is True
            and item.get("email")
        ),
        None,
    )

    if not verified_primary:
        raise HTTPException(
            403, "A verified primary GitHub email is required"
        )

    return {
        "provider_user_id": str(profile["id"]),
        "email": verified_primary["email"].strip().lower(),
        "email_verified": True,
    }


def create_personal_workspace(connection, user_id, email: str) -> None:
    """Create a private default workspace for a newly registered account."""
    local_part = email.split("@", 1)[0].strip() or "Personal"
    slug_base = re.sub(r"[^a-z0-9]+", "-", local_part.lower()).strip("-")
    slug = f"{slug_base or 'workspace'}-{str(user_id)[:8]}"
    workspace_id = uuid4()

    connection.execute(
        """
        INSERT INTO workspaces (id, name, slug, owner_id)
        VALUES (%s, %s, %s, %s)
        """,
        (workspace_id, f"{local_part}'s Workspace", slug, user_id),
    )
    connection.execute(
        """
        INSERT INTO workspace_members (workspace_id, user_id, role)
        VALUES (%s, %s, 'owner')
        """,
        (workspace_id, user_id),
    )


def connect_identity(
    provider: str,
    identity: dict,
    link_user_id: str | None,
) -> str:
    provider_user_id = identity["provider_user_id"]
    email = identity["email"]
    if identity.get("email_verified")is not True:
        raise HTTPException(
            403,
            "A verified provider email is required to link this sign-in method",
        )

    with psycopg.connect(DATABASE_URL) as connection:
        existing = connection.execute(
            """
            SELECT oa.user_id, u.active
            FROM oauth_accounts oa
            JOIN users u ON u.id = oa.user_id
            WHERE oa.provider = %s
            AND oa.provider_user_id = %s
            """,
            (provider, provider_user_id),
        ).fetchone()

        if existing:
            existing_user_id = str(existing[0])

            if not existing[1]:
                raise HTTPException(403, "This account is inactive")

            if link_user_id:
                if existing_user_id != link_user_id:
                    raise HTTPException(
                        409,
                        "This provider account is already linked to another user",
                    )
                return existing_user_id

            return existing_user_id

        if link_user_id:
            user = connection.execute(
                "SELECT id FROM users WHERE id = %s AND active = TRUE",
                (link_user_id,),
            ).fetchone()

            if not user:
                raise HTTPException(401, "Account is inactive")

            linked = connection.execute(
                """
                SELECT 1 FROM oauth_accounts
                WHERE user_id = %s AND provider = %s
                """,
                (link_user_id, provider),
            ).fetchone()

            if linked:
                raise HTTPException(
                    409, f"A {provider.title()} account is already linked"
                )

            connection.execute(
                """
                INSERT INTO oauth_accounts (
                    id, user_id, provider, provider_user_id,
                    provider_email, email_verified
                )
                VALUES (%s, %s, %s, %s, %s, TRUE)
                """,
                (
                    uuid4(),
                    link_user_id,
                    provider,
                    provider_user_id,
                    email,
                ),
            )
            return link_user_id

        # Provider identity has already been verified in fetch_identity().
        # Attach this provider to an existing account only when the provider
        # has asserted that this exact email address is verified.

        existing_email = connection.execute(
            "SELECT id, active FROM users WHERE email = %s FOR UPDATE",
            (email,),
        ).fetchone()

        if existing_email:
            existing_user_id = str(existing_email[0])
            if not existing_email[1]:
                raise HTTPException(403, "This account is inactive")

            provider_already_linked = connection.execute(
                """
                SELECT provider_user_id
                FROM oauth_accounts
                WHERE user_id = %s AND provider = %s
                """,
                (existing_user_id, provider),
            ).fetchone()

            if provider_already_linked:
                if str(provider_already_linked[0]) != provider_user_id:
                    raise HTTPException(
                        409,
                        f"A different {provider.title()} account is already linked to this user",
                    )
                return existing_user_id

            connection.execute(
                """
                INSERT INTO oauth_accounts (
                    id, user_id, provider, provider_user_id,
                    provider_email, email_verified
                )
                VALUES (%s, %s, %s, %s, %s, TRUE)
                """,
                (uuid4(), existing_user_id, provider, provider_user_id, email),
            )
            return existing_user_id

        user_id = uuid4()

        connection.execute(
            """
            INSERT INTO users (id, email, password_hash, role, active)
            VALUES (%s, %s, NULL, 'operator', TRUE)
            """,
            (user_id, email),
        )

        # User and workspace are committed atomically by this connection.
        create_personal_workspace(connection, user_id, email)

        connection.execute(
            """
            INSERT INTO oauth_accounts (
                id, user_id, provider, provider_user_id,
                provider_email, email_verified
            )
            VALUES (%s, %s, %s, %s, %s, TRUE)
            """,
            (
                uuid4(),
                user_id,
                provider,
                provider_user_id,
                email,
            ),
        )

        return str(user_id)


@router.get("/auth/oauth/{provider}/login")
async def oauth_login(provider: str, request: Request):
    client = get_provider(provider)
    callback = f"{API_PUBLIC_URL}/auth/oauth/{provider}/callback"

    return await client.authorize_redirect(
        request,
        callback,
    )


@router.get("/auth/oauth/{provider}/link")
async def oauth_link(provider: str, request: Request):
    client = get_provider(provider)
    user_id = authenticated_link_user(request)

    request.session["oauth_link_user_id"] = user_id
    callback = f"{API_PUBLIC_URL}/auth/oauth/{provider}/callback"

    return await client.authorize_redirect(
        request,
        callback,
    )


@router.get("/auth/oauth/{provider}/callback")
async def oauth_callback(provider: str, request: Request):
    client = get_provider(provider)

    try:
        token = await client.authorize_access_token(request)
        identity = await fetch_identity(provider, client, token)

        link_user_id = request.session.pop("oauth_link_user_id", None)

        if link_user_id:
            actual_user_id = authenticated_link_user(request)
            if actual_user_id != link_user_id:
                raise HTTPException(403, "Account-linking session changed")

        # Normal sign-in: find the existing verified-email account and attach
        # the provider, or create a new user + personal workspace.
        # Explicit linking: attach only to the already authenticated user.
        user_id = connect_identity(provider, identity, link_user_id)

        with psycopg.connect(DATABASE_URL) as connection:
            user = connection.execute(
                """
                SELECT id, active
                FROM users
                WHERE id = %s
                """,
                (user_id,),
            ).fetchone()

        if not user or not user[1]:
            raise HTTPException(403, "This account is inactive")

        request.session.clear()
        return create_session(request, str(user[0]))

    except HTTPException:
        request.session.clear()
        raise
    except (httpx.HTTPError, OAuthError, ValueError, KeyError) as exc:
        request.session.clear()
        raise HTTPException(
            401, "OAuth authentication could not be completed"
        ) from exc


@router.post("/auth/logout")
def logout(request: Request):
    token = request.cookies.get(SESSION_COOKIE, "")

    if token:
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                """
                UPDATE auth_sessions
                SET revoked_at = NOW()
                WHERE token_hash = %s AND revoked_at IS NULL
                """,
                (sha256(token),),
            )

            response = JSONResponse({"ok": True})
            response.delete_cookie(SESSION_COOKIE, path="/")
            response.delete_cookie(CSRF_COOKIE, path="/")
            return response
