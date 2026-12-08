#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-python3}"

if ! command -v "$PYTHON" >/dev/null 2>&1; then
    printf 'Error: %s was not found in PATH.\n' "$PYTHON" >&2
    exit 127
fi

exec "$PYTHON" "${SCRIPT_DIR}/main.py" "$@"
