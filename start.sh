#!/usr/bin/env sh
# Start VaultKeys locally at http://localhost:8080/ (extra args go to scripts/serve.py).
set -eu
cd "$(dirname "$0")"

if command -v python3 >/dev/null 2>&1; then
  PY=python3
elif command -v python >/dev/null 2>&1; then
  PY=python
else
  echo "Python 3 was not found. Install it, or serve this folder with any static web server." >&2
  exit 1
fi

exec "$PY" scripts/serve.py "$@"
