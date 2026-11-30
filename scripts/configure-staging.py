#!/usr/bin/env python3
"""Create the private API-to-staging-controller bearer token without displaying it."""
from pathlib import Path
import secrets

root = Path(__file__).resolve().parents[1]
env_file = root / ".env"
if not env_file.exists():
    raise SystemExit(".env is missing; configure the dashboard first")
lines = env_file.read_text().splitlines()
values = {}
for line in lines:
    if line.strip() and not line.lstrip().startswith("#") and "=" in line:
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
if values.get("STAGING_CONTROLLER_TOKEN") and not values["STAGING_CONTROLLER_TOKEN"].startswith(("replace_", "your_")):
    print("STAGING_CONTROLLER_TOKEN is already configured; leaving it unchanged.")
else:
    token = secrets.token_urlsafe(48)
    for i, line in enumerate(lines):
        if line.startswith("STAGING_CONTROLLER_TOKEN="):
            lines[i] = "STAGING_CONTROLLER_TOKEN=" + token
            break
    else:
        lines.append("STAGING_CONTROLLER_TOKEN=" + token)
    env_file.write_text("\n".join(lines).rstrip() + "\n")
    try:
        env_file.chmod(0o600)
    except OSError:
        pass
    print("STAGING_CONTROLLER_TOKEN generated in .env. The secret was not displayed.")
