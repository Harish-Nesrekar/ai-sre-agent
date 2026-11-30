# Solo and dual approval modes

The approval policy is already integrated into the API and staging controller. This folder contains the policy tests and a small `.env` configuration helper; it does not patch application source files.

## Modes

- `APPROVAL_MODE=dual` (default): requires explicit dashboard approval for the exact current PR head SHA and an independent GitHub approval on that same SHA. A current-commit change request blocks staging.
- `APPROVAL_MODE=solo`: requires explicit dashboard owner confirmation for the exact current PR head SHA. It does not claim independent GitHub review.

Both modes reject closed PRs, stale dashboard approvals, invalid modes and dashboard rejection. Staging rechecks the PR head before and after container startup.

## Configure

From the repository root, after creating `.env`:

```bash
python ai-sre-solo-dual/scripts/enable-solo-dual-approval.py solo
```

Or:

```bash
python ai-sre-solo-dual/scripts/enable-solo-dual-approval.py dual
```

Then rebuild/restart the API:

```bash
docker compose up -d --build api staging-controller
```

## Tests

```bash
python -m pytest -q tests/test_approval_gate.py tests/test_phase3_staging_controller.py
```
