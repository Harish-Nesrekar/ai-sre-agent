#!/usr/bin/env python3
"""Safely add dashboard secrets and first-admin credentials to .env."""
from __future__ import annotations
import getpass, secrets
from pathlib import Path

root = Path(__file__).resolve().parents[1]
env_file = root / ".env"
example = root / ".env.example"
if not env_file.exists():
    if not example.exists():
        raise SystemExit(".env.example is missing")
    env_file.write_text(example.read_text())
lines = env_file.read_text().splitlines()
values = {}
for line in lines:
    if line.strip() and not line.lstrip().startswith("#") and "=" in line:
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()

def is_placeholder(value: str) -> bool:
    return not value or value.startswith("replace_") or value.startswith("your_")

updates = {}
if is_placeholder(values.get("JWT_SECRET", "")):
    updates["JWT_SECRET"] = secrets.token_hex(32)
if is_placeholder(values.get("DETECTOR_INGEST_TOKEN", "")):
    updates["DETECTOR_INGEST_TOKEN"] = secrets.token_urlsafe(36)
if is_placeholder(values.get("STAGING_CONTROLLER_TOKEN", "")):
    updates["STAGING_CONTROLLER_TOKEN"] = secrets.token_urlsafe(48)
email = input("Initial administrator email: ").strip().lower()
if "@" not in email or len(email) > 320:
    raise SystemExit("Enter a valid email address")
password = getpass.getpass("Create administrator password (12+ characters): ")
if len(password) < 12:
    raise SystemExit("Password must be at least 12 characters")
confirm = getpass.getpass("Confirm administrator password: ")
if password != confirm:
    raise SystemExit("Passwords do not match")
updates["ADMIN_EMAIL"] = email
updates["ADMIN_PASSWORD"] = password
for key, value in updates.items():
    replaced = False
    for index, line in enumerate(lines):
        if line.startswith(key + "="):
            lines[index] = f"{key}={value}"
            replaced = True
            break
    if not replaced:
        lines.append(f"{key}={value}")
env_file.write_text("\n".join(lines).rstrip() + "\n")
try:
    env_file.chmod(0o600)
except OSError:
    pass
print("Dashboard secrets and initial administrator configured in .env")
print("Keep .env private. Do not commit or upload it.")
