# Linux Server Doctor — Complete Step-by-Step Guide (Phases 1–14)

This guide explains how every module works, how to set up the project on Ubuntu Server, how to test each piece, and how to deploy safely.

---

## Phase 1: Linux Environment Setup
Run on Ubuntu Server (22.04 / 24.04 LTS):
```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y python3 python3-pip python3-venv python3-dev build-essential git sqlite3 curl net-tools dnsutils ufw
sudo ufw allow OpenSSH
sudo ufw status
```
Verify prerequisites:
```bash
chmod +x scripts/*.sh
./scripts/check_env.sh
```

## Phase 2: Python Environment & Project Structure
Create an isolated virtual environment so system Python stays clean:
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
pip install -e .
```
Initialize SQLite (`database/doctor.db`):
```bash
python3 -c "from modules.db import init_db; init_db()"
```

## Phase 3: System Health Monitoring (`modules/system_monitor.py`)
Collects CPU %, per-core usage, RAM, swap, root/partition disk usage, load average (`1m`, `5m`, `15m`), uptime, and top processes.
Test directly:
```bash
python3 -c "from modules.system_monitor import collect_system_metrics; import pprint; pprint.pprint(collect_system_metrics())"
```

## Phase 4: Flask Web Dashboard (`app.py`, `templates/`, `static/`)
Uses Flask sessions + Werkzeug password hashing + RBAC (`admin` and `viewer` roles).
```bash
export LSD_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export LSD_ADMIN_PASSWORD="YourStrongPassword!"
python app.py
```
Open `http://127.0.0.1:5000` (or SSH tunnel `ssh -L 5000:127.0.0.1:5000 user@server`).

## Phase 5: Service Monitor (`modules/service_monitor.py`)
Uses `subprocess.run(["systemctl", "show", ...], shell=False)` to safely inspect `nginx`, `mysql`, `ssh`, `docker`, and `apache2`.

## Phase 6: Log Analyzer (`modules/log_analyzer.py`)
Reads `/var/log/syslog`, `/var/log/auth.log`, Nginx logs, and `journalctl -p err`. Redacts `password=`, `token=`, and `Bearer` secrets before returning output.
On Ubuntu, add your service user to the `adm` group to read `/var/log/syslog` and `/var/log/auth.log` without running Flask as root:
```bash
sudo usermod -aG adm $USER
```

## Phase 7: Network Monitor (`modules/network_monitor.py`)
Inspects interfaces, IPs, traffic bytes, listening ports, DNS resolution (`socket.getaddrinfo`), and HTTP endpoint health.

## Phase 8: Security & SSL Monitor (`modules/security_monitor.py`, `modules/ssl_monitor.py`)
- Counts failed SSH attempts per IP from `auth.log` or `journalctl -u ssh`.
- Checks UFW status and external established connections.
- **Never** automatically blocks IPs; recommends `sudo ufw deny from <ip>` for administrator review.
- Set `export LSD_SSL_HOST="yourdomain.com"` to enable SSL certificate expiration monitoring.

## Phase 9: Smart Diagnosis Engine (`modules/diagnosis_engine.py`)
Compares live metrics against `config.THRESHOLDS`, identifies causes, suggests safe CLI commands, and persists findings to `diagnosis_records`.

## Phase 10: Controlled Repair Assistant (`modules/repair_assistant.py`)
- Only allowlisted `action_id` operations (`restart_service`, `validate_nginx`, `check_disk_space`, `verify_permissions`, `check_network`, `diagnose_app_errors`) can run.
- Requires `admin` role + `approved=True`.
- Logs every run to `repair_history` with post-repair verification and rollback instructions.
- Never executes arbitrary shell strings or deletes files.

## Phase 11: Alerts & Reports (`modules/alert_manager.py`, `modules/backup_monitor.py`)
- Stores alerts in `alerts` table.
- Optional SMTP email: set `LSD_SMTP_ENABLED=true`, `LSD_SMTP_HOST`, `LSD_SMTP_PORT`, `LSD_SMTP_USER`, `LSD_SMTP_PASS`, `LSD_SMTP_TO`.
- Run `./scripts/backup.sh` to create SHA-256 verified backups in `backups/`.

## Phase 12: CLI Application (`cli/doctor_cli.py`)
Available commands after `pip install -e .`:
- `linux-doctor status`
- `linux-doctor cpu`
- `linux-doctor memory`
- `linux-doctor disk`
- `linux-doctor services`
- `linux-doctor network`
- `linux-doctor security`
- `linux-doctor diagnose`
- `linux-doctor report [--json]`
- `linux-doctor version`

## Phase 13: Testing (`tests/`)
Run automated unit and integration tests:
```bash
pytest -v
```

## Phase 14: Production Deployment on Ubuntu Server
1. Run behind **Gunicorn** + **Nginx** reverse proxy with HTTPS (Let's Encrypt / Certbot).
2. Create a dedicated systemd service `/etc/systemd/system/linux-doctor.service` bound to `127.0.0.1:5000`.
3. Never use default passwords; inject `LSD_SECRET_KEY` and `LSD_ADMIN_PASSWORD` via `/etc/linux-doctor.env` with `chmod 600`.
4. Schedule `./scripts/health_check.sh` and `./scripts/backup.sh` via `cron` or systemd timers.
5. Configure UFW (`sudo ufw allow OpenSSH`, `sudo ufw allow 'Nginx Full'`, `sudo ufw enable`).
