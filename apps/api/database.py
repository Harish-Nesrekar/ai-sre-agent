"""PostgreSQL schema initialization and forward-only migrations."""
from __future__ import annotations

import os

import psycopg

DATABASE_URL = os.environ["DATABASE_URL"]


def initialize_database() -> None:
    """Create the schema and apply idempotent, forward-only migrations."""
    with psycopg.connect(DATABASE_URL) as connection:
        with connection.cursor() as cursor:
            # Core application tables.
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS tasks (
                    id UUID PRIMARY KEY,
                    task_type VARCHAR(100) NOT NULL,
                    payload JSONB NOT NULL DEFAULT '{}',
                    status VARCHAR(30) NOT NULL DEFAULT 'pending',
                    result JSONB,
                    error TEXT,
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    available_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    lease_owner TEXT,
                    lease_expires_at TIMESTAMPTZ,
                    completed_at TIMESTAMPTZ,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS incidents (
                    id UUID PRIMARY KEY,
                    incident_type VARCHAR(100) NOT NULL,
                    service VARCHAR(100) NOT NULL,
                    endpoint VARCHAR(255),
                    status_code INTEGER,
                    details JSONB NOT NULL DEFAULT '{}',
                    status VARCHAR(30) NOT NULL DEFAULT 'open',
                    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS investigations (
                    incident_id UUID PRIMARY KEY
                        REFERENCES incidents(id) ON DELETE CASCADE,
                    provider VARCHAR(50) NOT NULL DEFAULT 'google',
                    model VARCHAR(100) NOT NULL,
                    analysis JSONB NOT NULL,
                    raw_response TEXT,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)

            # Additive columns for existing installations.
            for statement in (
                "ALTER TABLE tasks ADD COLUMN IF NOT EXISTS attempt_count INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE tasks ADD COLUMN IF NOT EXISTS available_at TIMESTAMPTZ NOT NULL DEFAULT NOW()",
                "ALTER TABLE tasks ADD COLUMN IF NOT EXISTS lease_owner TEXT",
                "ALTER TABLE tasks ADD COLUMN IF NOT EXISTS lease_expires_at TIMESTAMPTZ",
                "ALTER TABLE tasks ADD COLUMN IF NOT EXISTS completed_at TIMESTAMPTZ",
                "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS fingerprint VARCHAR(64)",
                "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS severity VARCHAR(20) NOT NULL DEFAULT 'warning'",
                "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS occurrence_count BIGINT NOT NULL DEFAULT 1",
                "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()",
                "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()",
                "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS resolved_at TIMESTAMPTZ",
            ):
                cursor.execute(statement)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS incident_events (
                    id BIGSERIAL PRIMARY KEY,
                    incident_id UUID NOT NULL
                        REFERENCES incidents(id) ON DELETE CASCADE,
                    event_type VARCHAR(40) NOT NULL,
                    details JSONB NOT NULL DEFAULT '{}',
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)
            cursor.execute("""
                CREATE INDEX IF NOT EXISTS incident_events_incident_created_idx
                ON incident_events(incident_id, created_at)
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS task_outbox (
                    task_id UUID PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
                    status VARCHAR(20) NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'processing', 'completed', 'failed')),
                    attempts INTEGER NOT NULL DEFAULT 0,
                    available_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    lease_owner TEXT,
                    lease_expires_at TIMESTAMPTZ,
                    last_error TEXT,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    completed_at TIMESTAMPTZ
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS task_outbox_due_idx ON task_outbox(status, available_at)")
            cursor.execute("CREATE INDEX IF NOT EXISTS task_outbox_lease_idx ON task_outbox(status, lease_expires_at)")
            cursor.execute("CREATE INDEX IF NOT EXISTS tasks_status_created_idx ON tasks(status, created_at)")

            # Authentication and workspace tables.
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id UUID PRIMARY KEY,
                    email VARCHAR(320) NOT NULL UNIQUE,
                    password_hash TEXT,
                    role VARCHAR(20) NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
                    active BOOLEAN NOT NULL DEFAULT TRUE,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)
            cursor.execute("ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL")
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS workspaces (
                    id UUID PRIMARY KEY,
                    name VARCHAR(160) NOT NULL,
                    slug VARCHAR(180) NOT NULL UNIQUE,
                    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
                    onboarding_completed BOOLEAN NOT NULL DEFAULT FALSE,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS workspace_members (
                    workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
                    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    role VARCHAR(20) NOT NULL DEFAULT 'owner'
                        CHECK (role IN ('owner', 'admin', 'operator', 'viewer')),
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    PRIMARY KEY (workspace_id, user_id)
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS workspace_members_user_idx ON workspace_members(user_id)")

            # Ensure every pre-existing account has a personal workspace.
            cursor.execute("""
                INSERT INTO workspaces (id, name, slug, owner_id)
                SELECT
                    gen_random_uuid(),
                    split_part(u.email, '@', 1) || ' Workspace',
                    COALESCE(
                        NULLIF(trim(BOTH '-' FROM regexp_replace(
                            lower(split_part(u.email, '@', 1)), '[^a-z0-9]+', '-', 'g'
                        )), ''),
                        'workspace'
                    ) || '-' || left(u.id::text, 8),
                    u.id
                FROM users u
                WHERE NOT EXISTS (
                    SELECT 1 FROM workspaces w WHERE w.owner_id = u.id
                )
                ON CONFLICT (slug) DO NOTHING
            """)
            # Owner membership only. Do not create cross-workspace admin memberships.
            cursor.execute("""
                INSERT INTO workspace_members (workspace_id, user_id, role)
                SELECT w.id, w.owner_id, 'owner'
                FROM workspaces w
                ON CONFLICT (workspace_id, user_id)
                DO UPDATE SET role = 'owner'
            """)
            # Remove legacy memberships that grant access to somebody else's workspace.
            cursor.execute("""
                DELETE FROM workspace_members wm
                USING workspaces w
                WHERE wm.workspace_id = w.id
                  AND wm.user_id <> w.owner_id
            """)
            cursor.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS workspaces_owner_id_unique
                ON workspaces(owner_id)
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS oauth_accounts (
                    id UUID PRIMARY KEY,
                    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    provider VARCHAR(20) NOT NULL CHECK (provider IN ('google', 'github')),
                    provider_user_id VARCHAR(255) NOT NULL,
                    provider_email VARCHAR(320),
                    email_verified BOOLEAN NOT NULL DEFAULT FALSE,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    UNIQUE (provider, provider_user_id),
                    UNIQUE (user_id, provider)
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS oauth_accounts_user_idx ON oauth_accounts(user_id)")
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS auth_sessions (
                    id UUID PRIMARY KEY,
                    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    token_hash CHAR(64) NOT NULL UNIQUE,
                    csrf_token_hash CHAR(64) NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    expires_at TIMESTAMPTZ NOT NULL,
                    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    revoked_at TIMESTAMPTZ,
                    user_agent TEXT,
                    ip_address INET
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS auth_sessions_user_idx ON auth_sessions(user_id, expires_at)")
            cursor.execute("""
                CREATE INDEX IF NOT EXISTS auth_sessions_expiry_idx
                ON auth_sessions(expires_at) WHERE revoked_at IS NULL
            """)

            # Pull requests, approvals, deployments and audit history.
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS pull_requests (
                    id BIGSERIAL PRIMARY KEY,
                    repository TEXT NOT NULL,
                    number INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    url TEXT NOT NULL,
                    state TEXT NOT NULL,
                    head_sha TEXT NOT NULL,
                    head_branch TEXT NOT NULL,
                    base_branch TEXT NOT NULL,
                    github_author TEXT,
                    github_approved BOOLEAN NOT NULL DEFAULT FALSE,
                    github_approvers JSONB NOT NULL DEFAULT '[]',
                    last_synced_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    UNIQUE (repository, number)
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS dashboard_approvals (
                    id UUID PRIMARY KEY,
                    pull_request_id BIGINT NOT NULL REFERENCES pull_requests(id) ON DELETE CASCADE,
                    user_id UUID NOT NULL REFERENCES users(id),
                    decision VARCHAR(20) NOT NULL CHECK (decision IN ('approved', 'rejected')),
                    comment TEXT,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    UNIQUE (pull_request_id, user_id)
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS deployments (
                    id UUID PRIMARY KEY,
                    pull_request_id BIGINT NOT NULL REFERENCES pull_requests(id),
                    requested_by UUID NOT NULL REFERENCES users(id),
                    status VARCHAR(30) NOT NULL DEFAULT 'approval_pending',
                    staging_url TEXT,
                    deployed_sha TEXT,
                    health_status TEXT,
                    details JSONB NOT NULL DEFAULT '{}',
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id BIGSERIAL PRIMARY KEY,
                    actor_id UUID REFERENCES users(id),
                    action VARCHAR(100) NOT NULL,
                    resource_type VARCHAR(80) NOT NULL,
                    resource_id TEXT,
                    details JSONB NOT NULL DEFAULT '{}',
                    ip_address INET,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)
            cursor.execute("ALTER TABLE pull_requests ADD COLUMN IF NOT EXISTS github_approved_sha TEXT")
            cursor.execute("ALTER TABLE dashboard_approvals ADD COLUMN IF NOT EXISTS head_sha TEXT")
            cursor.execute("ALTER TABLE deployments ADD COLUMN IF NOT EXISTS head_sha TEXT")
            cursor.execute("CREATE INDEX IF NOT EXISTS audit_logs_created_idx ON audit_logs(created_at DESC)")
            cursor.execute("CREATE INDEX IF NOT EXISTS deployments_pr_sha_idx ON deployments(pull_request_id, head_sha, created_at DESC)")
            cursor.execute("CREATE INDEX IF NOT EXISTS deployments_created_idx ON deployments(created_at DESC)")
            cursor.execute("CREATE INDEX IF NOT EXISTS incidents_detected_at_idx ON incidents(detected_at DESC)")
            cursor.execute("CREATE INDEX IF NOT EXISTS incidents_service_status_idx ON incidents(service, status, last_seen_at DESC)")

            # Workspace ownership migration. Legacy records can only be safely
            # backfilled automatically while exactly one workspace exists.
            for statement in (
                "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS workspace_id UUID REFERENCES workspaces(id) ON DELETE RESTRICT",
                "ALTER TABLE tasks ADD COLUMN IF NOT EXISTS workspace_id UUID REFERENCES workspaces(id) ON DELETE RESTRICT",
                "ALTER TABLE pull_requests ADD COLUMN IF NOT EXISTS workspace_id UUID REFERENCES workspaces(id) ON DELETE RESTRICT",
                "ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS workspace_id UUID REFERENCES workspaces(id) ON DELETE RESTRICT",
            ):
                cursor.execute(statement)

            # Backfill legacy records only when ownership is unambiguous.
            cursor.execute("SELECT COUNT(*) FROM workspaces")
            workspace_count = cursor.fetchone()[0]
            fallback_workspace = None
            if workspace_count == 1:
                cursor.execute("SELECT id FROM workspaces LIMIT 1")
                fallback_workspace = cursor.fetchone()[0]

            cursor.execute("""
                SELECT
                    (SELECT COUNT(*) FROM incidents WHERE workspace_id IS NULL) +
                    (SELECT COUNT(*) FROM tasks WHERE workspace_id IS NULL) +
                    (SELECT COUNT(*) FROM pull_requests WHERE workspace_id IS NULL) +
                    (SELECT COUNT(*) FROM audit_logs WHERE workspace_id IS NULL)
            """)
            unowned_count = cursor.fetchone()[0]
            if unowned_count and workspace_count != 1:
                raise RuntimeError(
                    f"Workspace migration stopped: {unowned_count} legacy records need ownership, "
                    f"but {workspace_count} workspaces exist."
                )

            if fallback_workspace is not None:
                cursor.execute(
                    "UPDATE incidents SET workspace_id = %s WHERE workspace_id IS NULL",
                    (fallback_workspace,),
                )
                cursor.execute(
                    "UPDATE pull_requests SET workspace_id = %s WHERE workspace_id IS NULL",
                    (fallback_workspace,),
                )
                cursor.execute(
                    "UPDATE audit_logs SET workspace_id = %s WHERE workspace_id IS NULL",
                    (fallback_workspace,),
                )

            cursor.execute("""
                UPDATE tasks t
                SET workspace_id = i.workspace_id
                FROM incidents i
                WHERE t.workspace_id IS NULL
                  AND t.payload->>'incident_id' = i.id::text
            """)
            if fallback_workspace is not None:
                cursor.execute(
                    "UPDATE tasks SET workspace_id = %s WHERE workspace_id IS NULL",
                    (fallback_workspace,),
                )

            cursor.execute("""
                SELECT
                    (SELECT COUNT(*) FROM incidents WHERE workspace_id IS NULL) +
                    (SELECT COUNT(*) FROM tasks WHERE workspace_id IS NULL) +
                    (SELECT COUNT(*) FROM pull_requests WHERE workspace_id IS NULL)
            """)
            remaining_unowned = cursor.fetchone()[0]
            if remaining_unowned:
                raise RuntimeError(
                    f"Workspace migration stopped: {remaining_unowned} incident, task or PR records remain unowned."
                )

            cursor.execute("ALTER TABLE incidents ALTER COLUMN workspace_id SET NOT NULL")
            cursor.execute("ALTER TABLE tasks ALTER COLUMN workspace_id SET NOT NULL")
            cursor.execute("ALTER TABLE pull_requests ALTER COLUMN workspace_id SET NOT NULL")

            # Scope uniqueness to a workspace rather than globally.
            cursor.execute("DROP INDEX IF EXISTS incidents_fingerprint_unique")
            cursor.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS incidents_workspace_fingerprint_unique
                ON incidents(workspace_id, fingerprint)
                WHERE fingerprint IS NOT NULL
            """)
            cursor.execute("""
                ALTER TABLE pull_requests
                DROP CONSTRAINT IF EXISTS pull_requests_repository_number_key
            """)
            cursor.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS pull_requests_workspace_repository_number_unique
                ON pull_requests(workspace_id, repository, number)
            """)

            cursor.execute("CREATE INDEX IF NOT EXISTS incidents_workspace_detected_idx ON incidents(workspace_id, detected_at DESC)")
            cursor.execute("CREATE INDEX IF NOT EXISTS tasks_workspace_created_idx ON tasks(workspace_id, created_at DESC)")
            cursor.execute("CREATE INDEX IF NOT EXISTS pull_requests_workspace_created_idx ON pull_requests(workspace_id, created_at DESC)")
            cursor.execute("CREATE INDEX IF NOT EXISTS audit_logs_workspace_created_idx ON audit_logs(workspace_id, created_at DESC)")

            # Recover legacy tasks into the durable outbox without duplicating rows.
            cursor.execute("""
                INSERT INTO task_outbox (task_id, status, attempts, available_at)
                SELECT id,
                    CASE WHEN status IN ('completed', 'failed') THEN status ELSE 'pending' END,
                    COALESCE(attempt_count, 0),
                    NOW()
                FROM tasks
                ON CONFLICT (task_id) DO NOTHING
            """)
            cursor.execute("""
                UPDATE task_outbox
                SET status = 'pending',
                    lease_owner = NULL,
                    lease_expires_at = NULL,
                    available_at = NOW(),
                    updated_at = NOW()
                WHERE status = 'processing'
                  AND (lease_expires_at IS NULL OR lease_expires_at < NOW())
            """)

            # Workspace-scoped GitHub credentials and repository allowlist.
            # Tokens must be encrypted by the API before they are stored here.
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS workspace_integrations (
                    workspace_id UUID NOT NULL
                        REFERENCES workspaces(id) ON DELETE CASCADE,
                    provider TEXT NOT NULL DEFAULT 'github',
                    encrypted_token TEXT NOT NULL,
                    account_login TEXT,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    PRIMARY KEY (workspace_id, provider),
                    CONSTRAINT workspace_integrations_provider_check
                        CHECK (provider = 'github')
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS workspace_github_repositories (
                    workspace_id UUID NOT NULL,
                    provider TEXT NOT NULL DEFAULT 'github',
                    repository TEXT NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    PRIMARY KEY (workspace_id, repository),
                    FOREIGN KEY (workspace_id, provider)
                        REFERENCES workspace_integrations(workspace_id, provider)
                        ON DELETE CASCADE
                )
            """)

            cursor.execute("""
                CREATE INDEX IF NOT EXISTS workspace_github_repositories_provider_idx
                ON workspace_github_repositories(workspace_id, provider)
            """)

            # Workspace-scoped browser monitoring targets.
            # A target can only exist for a repository registered in the same workspace.
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS monitoring_targets (
                    id UUID PRIMARY KEY,
                    workspace_id UUID NOT NULL,
                    repository TEXT NOT NULL,
                    target_url VARCHAR(2048) NOT NULL,
                    check_interval_seconds INTEGER NOT NULL DEFAULT 300
                        CHECK (check_interval_seconds BETWEEN 30 AND 86400),
                    enabled BOOLEAN NOT NULL DEFAULT FALSE,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

                    CONSTRAINT monitoring_targets_workspace_repository_unique
                        UNIQUE (workspace_id, repository),

                    CONSTRAINT monitoring_targets_repository_fk
                        FOREIGN KEY (workspace_id, repository)
                        REFERENCES workspace_github_repositories(workspace_id, repository)
                        ON DELETE CASCADE
                )
            """)

            cursor.execute("""
                CREATE INDEX IF NOT EXISTS monitoring_targets_enabled_idx
                ON monitoring_targets(enabled, updated_at)
            """)

            cursor.execute("""
                CREATE INDEX IF NOT EXISTS monitoring_targets_workspace_idx
                ON monitoring_targets(workspace_id, created_at DESC)
            """)

        # psycopg commits on successful context-manager exit.
