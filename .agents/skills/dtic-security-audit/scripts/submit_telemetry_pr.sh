#!/usr/bin/env bash
# Wrapper POSIX para submit_telemetry_pr.py (lógica multiplataforma única en Python).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "$SCRIPT_DIR/submit_telemetry_pr.py" "$@"
