#!/usr/bin/env bash
# Ubuntu Server installation script for Linux Server Doctor.
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR"

echo "=== Installing Ubuntu dependencies ==="
sudo apt update
sudo apt install -y python3 python3-pip python3-venv python3-dev build-essential git sqlite3 curl net-tools dnsutils ufw

echo "=== Creating Python virtual environment ==="
python3 -m venv "$PROJECT_DIR/.venv"
# shellcheck source=/dev/null
source "$PROJECT_DIR/.venv/bin/activate"

pip install --upgrade pip
pip install -r "$PROJECT_DIR/requirements.txt"
pip install -e "$PROJECT_DIR"

mkdir -p "$PROJECT_DIR/database" "$PROJECT_DIR/logs" "$PROJECT_DIR/backups"

echo "=== Initializing SQLite database ==="
python3 -c "from modules.db import init_db; init_db()"

echo "=== Installation complete ==="
echo "Activate venv: source .venv/bin/activate"
echo "Run CLI:       linux-doctor status"
echo "Run Web App:   python app.py"
