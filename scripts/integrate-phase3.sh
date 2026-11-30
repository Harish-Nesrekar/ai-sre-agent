#!/usr/bin/env bash
set -euo pipefail

SOURCE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_INPUT="${1:-$PWD}"

if [[ ! -d "$TARGET_INPUT" ]]; then
  echo "Target project directory does not exist: $TARGET_INPUT" >&2
  exit 2
fi

TARGET_ROOT="$(cd "$TARGET_INPUT" && pwd)"

if [[ "$SOURCE_ROOT" == "$TARGET_ROOT" ]]; then
  echo "Run this script from the extracted update package, not from the target project." >&2
  exit 2
fi

if [[ ! -f "$TARGET_ROOT/docker-compose.yml" || ! -f "$TARGET_ROOT/apps/api/main.py" ]]; then
  echo "Target does not look like the AI SRE Agent project root." >&2
  exit 2
fi

if ! command -v rsync >/dev/null 2>&1; then
  echo "rsync is required. macOS normally includes it." >&2
  exit 2
fi

TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_ROOT="$(dirname "$TARGET_ROOT")/$(basename "$TARGET_ROOT").backup-phase3-$TIMESTAMP"

mkdir -p "$BACKUP_ROOT"

# Back up source/configuration files, but avoid duplicating Git history and
# large generated dependency/runtime directories.
rsync -a \
  --exclude='.git/' \
  --exclude='.venv/' \
  --exclude='venv/' \
  --exclude='node_modules/' \
  --exclude='.next/' \
  --exclude='__pycache__/' \
  --exclude='.pytest_cache/' \
  --exclude='dist/' \
  --exclude='build/' \
  --exclude='coverage/' \
  --exclude='*.pyc' \
  --exclude='*.sqlite3' \
  --exclude='*.db' \
  --exclude='*.log' \
  --exclude='*.tsbuildinfo' \
  --exclude='.DS_Store' \
  "$TARGET_ROOT/" "$BACKUP_ROOT/"

# Preserve local environment files separately; they are never replaced.
for env_file in "$TARGET_ROOT"/.env "$TARGET_ROOT"/.env.*; do
  if [[ -f "$env_file" ]]; then
    cp -p "$env_file" "$BACKUP_ROOT/"
  fi
done

# Merge the updated source tree. No --delete is used, so unrelated local files
# are preserved. Git history, secrets and local runtime directories are skipped.
rsync -a \
  --exclude='.git/' \
  --exclude='.env' \
  --exclude='.env.*' \
  --exclude='.venv/' \
  --exclude='venv/' \
  --exclude='node_modules/' \
  --exclude='.next/' \
  --exclude='__pycache__/' \
  --exclude='.pytest_cache/' \
  --exclude='dist/' \
  --exclude='build/' \
  --exclude='coverage/' \
  --exclude='*.pyc' \
  --exclude='*.sqlite3' \
  --exclude='*.db' \
  --exclude='*.log' \
  --exclude='*.tsbuildinfo' \
  --exclude='.DS_Store' \
  "$SOURCE_ROOT/" "$TARGET_ROOT/"

# The safe template is intentionally refreshed, while the real .env is kept.
if [[ -f "$SOURCE_ROOT/.env.example" ]]; then
  cp -f "$SOURCE_ROOT/.env.example" "$TARGET_ROOT/.env.example"
fi

echo
echo "Phase 3 source update integrated."
echo "Project: $TARGET_ROOT"
echo "Backup:  $BACKUP_ROOT"
echo "Preserved: .git, .env files, virtual environments, node_modules and local state."
echo "No Docker services were stopped or restarted."
