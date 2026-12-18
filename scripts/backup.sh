#!/usr/bin/env bash
# Create a verified backup of Linux Server Doctor database and configuration.
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR"

if [ -x "$PROJECT_DIR/.venv/bin/python" ]; then
    PYTHON_BIN="$PROJECT_DIR/.venv/bin/python"
else
    PYTHON_BIN="python3"
fi

"$PYTHON_BIN" -c "from modules.backup_monitor import create_config_backup; import json; print(json.dumps(create_config_backup(), indent=2))"
