# AI SRE Agent — Frontend

A complete, route-based Next.js frontend for the existing AI SRE Agent API. This folder is designed to replace the repository's current `apps/web` directory.

## Stack

- Next.js 15 App Router
- React 19 + TypeScript (strict)
- Tailwind CSS 3 (base utilities and custom design system)
- Lucide icons
- Cookie-based API sessions with CSRF header forwarding

## Routes

| Route | Purpose |
|---|---|
| `/` | Redirects to `/dashboard` |
| `/login` | Email/password sign-in and Google/GitHub OAuth entry |
| `/onboarding` | Completes the user's personal workspace onboarding |
| `/dashboard` | Operational summary, recent incidents, workflow counters, PR activity |
| `/services` | Service inventory derived from observed incident events |
| `/incidents` | Searchable/filterable incident list |
| `/incidents/[id]` | Incident details, associated events and persisted investigation |
| `/investigations` | Persisted AI investigation records |
| `/pull-requests` | GitHub sync, dashboard approval/rejection and staging request |
| `/deployments` | Deployment history and guarded rollback request |
| `/tasks` | Real task lookup by task ID |
| `/activity` | Audit log |
| `/settings` | Account, workspace and server-managed capability information |
| `not-found` | Branded 404 |
| `error` | Root and workspace route error boundaries |

## Install and run locally

Use the package manager already used by your repository:

```bash
cd apps/web
pnpm install --frozen-lockfile
cp .env.example .env.local
# Edit NEXT_PUBLIC_API_URL so the browser can reach the FastAPI API.
pnpm dev
```

For a production build:

```bash
pnpm typecheck
pnpm build
pnpm start
```

The Dockerfile uses a multi-stage Next.js standalone build. `NEXT_PUBLIC_API_URL` is a browser-visible API origin and must be reachable from the user's browser. Do not set it to `http://api:8000` for browser-side requests: that Docker service name is only resolvable inside the Compose network.

## Existing API contract used

- `GET /auth/me`
- `POST /auth/login`
- `POST /auth/logout`
- `GET /auth/oauth/google/login`
- `GET /auth/oauth/github/login`
- `POST /workspaces/{workspace_id}/onboarding/complete`
- `GET /incidents`
- `GET /incidents/{incident_id}/events`
- `GET /incidents/{incident_id}/investigation`
- `GET /evaluation/summary`
- `GET /pull-requests`
- `POST /pull-requests/sync`
- `POST /pull-requests/{pull_request_id}/approval`
- `POST /pull-requests/{pull_request_id}/deploy`
- `GET /deployments`
- `POST /deployments/{deployment_id}/rollback`
- `GET /audit-logs`
- `GET /tasks/{task_id}`

Mutating requests forward the `sre_csrf` cookie as `X-CSRF-Token` when that cookie exists. All API requests include browser credentials.

## Honest API-boundary notes

The supplied frontend archive only contained the web application. The existing backend contract described by the project currently does **not** expose application/service CRUD, monitoring-target configuration, a task-list endpoint, notification preferences/delivery, registration/password reset, or workspace-specific integration credential management. The UI does not invent these endpoints or render fake working controls:

- Services are derived from actual incident data, not presented as a configurable application inventory or synthetic uptime monitor.
- Tasks are looked up by an actual task ID because the API exposes lookup by ID but no task list.
- Settings are read-only for values currently returned by the session API.
- Login is implemented against the existing `/auth/login`; registration and password reset are not shown because no matching API routes were present in the supplied frontend contract.
- OAuth links are shown, but provider availability and callback correctness depend on server-side OAuth configuration.

The backend remains authoritative for workspace authorization, CSRF validation, approval gates, deployment safety and rollback eligibility. Hiding or disabling a frontend control is never treated as a security boundary.

## Integration

- Preserve the existing `apps/web` path in Docker Compose.
- Set `NEXT_PUBLIC_API_URL` to the URL the browser uses to reach FastAPI.
- Keep API cookies configured for the frontend's origin/domain and HTTPS deployment topology.
- Do not commit `.env.local` or provider secrets.
