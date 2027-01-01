#!/usr/bin/env bash
# Safe, idempotent local development bootstrap for PhishGuard AI (bash).
#
# Creates a Python 3.12+ virtual environment (default: backend/.venv), installs
# the backend package in editable mode with dev dependencies, and creates a
# local .env with freshly generated secrets if (and only if) .env does not
# already exist. It never deletes files, never overwrites .env, never touches
# the repository-root .venv, and never starts Docker or any server.
#
# Usage:
#   bash scripts/bootstrap_dev.sh [--venv PATH] [--skip-install] [--skip-env]
#
# Re-running is safe: an existing venv is reused and packages are re-installed;
# an existing .env is left untouched.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
VENV_DIR="$REPO_ROOT/backend/.venv"
SKIP_INSTALL=0
SKIP_ENV=0

usage() {
  sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --venv)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "--venv requires a path" >&2
        exit 2
      fi
      VENV_DIR="$2"
      shift 2
      ;;
    --skip-install)
      SKIP_INSTALL=1
      shift
      ;;
    --skip-env)
      SKIP_ENV=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1 (try --help)" >&2
      exit 2
      ;;
  esac
done

# Resolve a relative --venv path against the repository root.
case "$VENV_DIR" in
  /*|[A-Za-z]:[\\/]*) ;;
  *) VENV_DIR="$REPO_ROOT/$VENV_DIR" ;;
esac

find_python() {
  local candidate
  for candidate in python3.12 python3.13 python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then
      if "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)' >/dev/null 2>&1; then
        command -v "$candidate"
        return 0
      fi
    fi
  done
  return 1
}

PYTHON_BIN="$(find_python || true)"
if [[ -z "$PYTHON_BIN" ]]; then
  echo "[FAIL] Python 3.12+ was not found on PATH. Install Python 3.12 or newer and re-run." >&2
  exit 1
fi

venv_python=""
if [[ -x "$VENV_DIR/bin/python" ]]; then
  venv_python="$VENV_DIR/bin/python"
elif [[ -x "$VENV_DIR/Scripts/python.exe" ]]; then
  venv_python="$VENV_DIR/Scripts/python.exe"
fi

if [[ -z "$venv_python" ]]; then
  if [[ -e "$VENV_DIR" ]]; then
    echo "[FAIL] '$VENV_DIR' exists but is not a usable virtual environment. Remove it yourself or pass --venv with a new path." >&2
    exit 1
  fi
  echo "[..] Creating virtual environment at $VENV_DIR"
  "$PYTHON_BIN" -m venv "$VENV_DIR"
  if [[ -x "$VENV_DIR/bin/python" ]]; then
    venv_python="$VENV_DIR/bin/python"
  else
    venv_python="$VENV_DIR/Scripts/python.exe"
  fi
else
  echo "[OK] Reusing existing virtual environment at $VENV_DIR"
fi

if [[ "$SKIP_INSTALL" -eq 0 ]]; then
  if [[ ! -f "$REPO_ROOT/backend/pyproject.toml" ]]; then
    echo "[warn] backend/pyproject.toml is not present yet; skipping pip install."
  else
    echo "[..] Installing backend with dev dependencies (editable) into the venv..."
    (
      cd "$REPO_ROOT/backend"
      "$venv_python" -m pip install --disable-pip-version-check -e ".[dev]"
    )
    echo "[OK] Backend installed in $VENV_DIR"
  fi
fi

ENV_PATH="$REPO_ROOT/.env"
if [[ "$SKIP_ENV" -eq 0 ]]; then
  if [[ -e "$ENV_PATH" ]]; then
    echo "[OK] .env already exists; left untouched."
  else
    echo "[..] Generating local .env with fresh local-only secrets..."
    if ! "$venv_python" "$REPO_ROOT/scripts/generate_local_secrets.py" --write-env --path "$ENV_PATH"; then
      if [[ ! -e "$ENV_PATH" ]]; then
        echo "[warn] Could not create .env automatically. Run: python scripts/generate_local_secrets.py --write-env" >&2
      fi
    fi
  fi
fi

cat <<EOF

Next steps (run from the repository root; nothing was started for you):
  1. Local data services (PostgreSQL, Redis, MinIO, Mailpit):
       docker compose up -d
  2. Backend API (from backend/, using the venv):
       cd backend && "$venv_python" -m uvicorn api.main:app --reload --port 8000
  3. Worker (separate terminal, from backend/, optional if Celery is disabled):
       cd backend && "$venv_python" -m celery -A workers.celery_app worker -Q investigations,actions,maintenance --loglevel=INFO
  4. Frontend (separate terminal):
       cd frontend && npm ci && npm run dev
  5. Browser extension prototype (Phase 6): load browser-extension/ unpacked in Chrome/Edge.
  6. Smoke check once the API is running:
       "$venv_python" scripts/smoke_test.py --base-url http://localhost:8000

Keep .env local. Never commit it or reuse its generated secrets outside development.
EOF
