# AI SRE Agent

An AI-assisted Site Reliability Engineering workflow for detecting application and browser incidents, investigating root causes with Google Gemini, validating candidate repairs in isolated sandboxes, and opening GitHub pull requests for human review.

**The agent never merges a pull request or deploys to production.** After the configured approval gate passes, it can deploy the supported demo-service PR to an isolated local staging container and restore a previously verified staging revision.

## Phase 3 capabilities

- FastAPI API with PostgreSQL persistence, a durable PostgreSQL task outbox, task leases and workspace isolation.
- Metrics-based detector for the demo service.
- Playwright browser monitor with durable SQLite incident/outbox state, target-specific polling intervals and consecutive-healthy-poll recovery.
- Browser monitor network isolation with HTTPS-only Squid egress proxy and private/reserved destination blocking.
- Gemini investigation using incident metrics/logs and workspace-registered GitHub source snapshots.
- Immutable GitHub source discovery bound to the default-branch commit SHA and per-file SHA-256, with high-confidence credential material excluded from AI source context.
- Exact browser stack-to-source path correlation before browser-code repair is eligible.
- Python, JavaScript and TypeScript regression-test execution in disposable, network-disabled Docker sandboxes.
- GitHub patch submission only after sandbox success, with live task-lease, repository-registration, base-SHA and source-digest revalidation.
- GitHub PR synchronization and approval tied to the exact current PR head SHA.
- Configurable `APPROVAL_MODE=dual|solo`; dashboard approval is required in both modes. Dual additionally requires an independent GitHub approval and blocks current-commit change requests.
- Local staging deployment and rollback for the narrowly supported demo-service PR shape.
- Audit history and deployment status in the dashboard.

## Explicit support boundaries

- Automatic browser repair supports `.js`, `.mjs`, `.cjs`, `.ts`, `.mts` and `.cts` files only when the browser stack/message identifies an exact file in the registered repository snapshot.
- Automatic HTTP repair is limited to the supported demo success endpoint and its maintained regression contract.
- JSX/TSX, arbitrary npm dependencies, arbitrary project build systems, infrastructure-only failures and uncorrelated browser events are not automatically patched.
- The local staging controller currently accepts exactly one modified file: `apps/demo/main.py`. JavaScript/TypeScript browser-repair PRs can be proposed and reviewed, but are not deployable through this demo-only staging controller.
- Sandbox and staging containers are local verification environments, not hardened hostile multi-tenant execution infrastructure.

## Requirements

- Docker Desktop with Docker Compose v2.33.1 or newer.
- Google Gemini API key.
- GitHub OAuth app if using GitHub sign-in; a workspace GitHub integration with permission to read repository content and create branches/pull requests if using automated PR creation.
- Google OAuth app if using Google sign-in.

## 1. Configure environment

Create `.env` once:

```bash
cp .env.example .env
```

If a working `.env` already exists, do not overwrite it. Add only the missing settings.

Generate separate high-entropy values for `POSTGRES_PASSWORD`, `JWT_SECRET`, `SESSION_SIGNING_SECRET`, `WORKER_API_TOKEN`, `SANDBOX_RUNNER_TOKEN`, `DETECTOR_INGEST_TOKEN`, `BROWSER_MONITOR_TOKEN` and `STAGING_CONTROLLER_TOKEN` (for example, `openssl rand -hex 32`). The `local_dev_password` fallback is retained only for an existing local demo volume; never use it outside local development. Generate `GITHUB_ENCRYPTION_KEY` as a Fernet key with `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`. Do not reuse one secret across services.

Set at least:

```env
GEMINI_API_KEY=your_real_gemini_key
GEMINI_MODEL=gemini-3.5-flash-lite
APPROVAL_MODE=dual
```

Configure Google/GitHub OAuth callback URLs using `API_PUBLIC_URL`, then connect GitHub and register the target repository in the dashboard. The application uses encrypted workspace-scoped GitHub credentials; do not add a global GitHub PAT to `.env`.

Set `DETECTOR_WORKSPACE_ID` to the UUID of the workspace that owns the enabled browser-monitor targets and registered repository. Keep browser targets disabled until the proxy/network checks in `docs/PHASE3_RUNBOOK.md` pass.

## 2. Start and verify the stack

From the repository root:

```bash
docker compose config -q
docker compose build
docker compose up -d
docker compose ps
```

Readiness checks:

```bash
curl http://localhost:8000/health/ready
curl http://localhost:8001/health
curl http://localhost:8000/evaluation/summary
```

The API is exposed on port 8000, the demo service on port 8001, and the web dashboard on port 3000. The sandbox runner and staging controller are internal-only services; do not publish their ports.

## 3. Trigger and investigate a demo incident

```bash
curl http://localhost:8001/demo/ok
curl -i http://localhost:8001/demo/crash
docker compose logs -f detector worker
```

Inspect incidents and investigation results in the dashboard or API. Repeated active detector events update an open incident; they do not resolve it. A resolved event closes the incident, and a reopened incident queues a new investigation.

## 4. Browser monitoring

1. Connect GitHub and register the repository in the workspace.
2. Create an HTTPS monitoring target for a public site you control.
3. Keep the target disabled while validating proxy ACLs and Docker network isolation.
4. Enable the target only after the checks in `docs/PHASE3_RUNBOOK.md` pass.

The monitor records page errors, console errors and navigation failures separately. Automatic repair is blocked unless the browser stack/message maps to an exact JavaScript/TypeScript path and executable line/column in a SHA-256-verified registered-repository snapshot. Explicit intentional bug/failure/simulation comments override an AI claim of a genuine defect.

## 5. GitHub repair workflow

A verified repair follows this sequence:

1. Worker claims a workspace-scoped task lease.
2. API discovers eligible source files from the registered repository's default-branch commit.
3. Gemini proposes a patch and a language-matched regression test.
4. The sandbox runs the test with no network and bounded resources.
5. API rechecks the live task lease, repository registration, default-branch SHA and original source digest.
6. API creates or reuses a GitHub branch and opens a PR.

The agent never approves or merges PRs. Review the diff and CI results before taking any human approval action.

## 6. Approval modes and local staging

Set one mode in `.env`:

```env
APPROVAL_MODE=dual
```

- `dual` (default): exact current PR head SHA, independent GitHub approval from someone other than the PR author, and dashboard approval are required. A current-commit change request blocks deployment.
- `solo`: exact current PR head SHA and explicit dashboard owner confirmation are required. The system records that independent GitHub review did not occur.

After approval, use the dashboard's Request staging action. The staging controller independently rechecks the PR head and GitHub review before and after container startup. It builds the source with a fixed Dockerfile, starts a non-root, network-isolated container, and verifies `/health` plus `/demo/ok`. Only the supported single-file `apps/demo/main.py` PR shape is accepted.

The dashboard's rollback action restores a previously verified healthy staging revision. This is local staging recovery, not production rollback.

## 7. Tests and documentation

```bash
python -m compileall -q apps tests staging_controller sandbox
python -m pytest -q
docker compose config -q
```

See:
- `docs/PHASE3_RUNBOOK.md` — deployment and live acceptance checklist.
- `docs/PHASE3_IMPLEMENTATION_STATUS.md` — implementation and validation status.
- `docs/PROJECT_SPEC.md` — system scope and architecture.

## Security boundaries

- GitHub credentials are decrypted and used only by the API process. The worker receives immutable source snapshots; the Docker-socket-enabled staging controller receives only the bounded staging source through an authenticated API callback, never a GitHub token.
- Repository discovery and patch submission are workspace-scoped and SHA-bound.
- Sandbox jobs run in disposable, non-root containers with no network, dropped capabilities and resource limits.
- The sandbox runner and staging controller mount the Docker socket. Docker socket access is effectively host-level control. Keep both services private to the Compose network and never expose their ports publicly. The staging controller authenticates to the API with `STAGING_CONTROLLER_TOKEN`; it does not receive workspace GitHub credentials.
- Browser monitoring has no direct public network route; Chromium uses the dedicated egress proxy. Verify the proxy ACLs in the deployed environment before enabling targets.
- No automatic merge or production deployment is performed.
