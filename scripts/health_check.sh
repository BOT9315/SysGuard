#!/usr/bin/env bash
# Automated health check wrapper suitable for cron jobs.
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR"

if [ -x "$PROJECT_DIR/.venv/bin/python" ]; then
    PYTHON_BIN="$PROJECT_DIR/.venv/bin/python"
else
    PYTHON_BIN="python3"
fi

"$PYTHON_BIN" "$PROJECT_DIR/cli/doctor_cli.py" diagnose
