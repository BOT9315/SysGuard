# Linux Server Doctor

Intelligent Linux Server Monitoring, Diagnosis, and Controlled Repair System for Ubuntu Server.

## Features
- **System Health Monitor** (`modules/system_monitor.py`): Real-time CPU, RAM, swap, disk, uptime, load average, and top processes via `psutil`.
- **Service Monitor** (`modules/service_monitor.py`): Checks `nginx`, `mysql`, `ssh`, `docker`, and `apache2` via `systemctl`.
- **Log Analyzer** (`modules/log_analyzer.py`): Parses `/var/log/syslog`, `/var/log/auth.log`, Nginx logs, and `journalctl` with credential redaction.
- **Network Monitor** (`modules/network_monitor.py`): Interfaces, traffic counters, listening ports, DNS resolution, and HTTP reachability.
- **Security Monitor** (`modules/security_monitor.py`): Detects repeated failed SSH logins, inspects UFW status and established connections (never auto-blocks without admin approval).
- **SSL Certificate Monitor** (`modules/ssl_monitor.py`): Checks HTTPS certificate validity and expiry countdown.
- **Backup Monitor** (`modules/backup_monitor.py`): Creates and SHA-256 verifies configuration/database archives.
- **Smart Diagnosis Engine** (`modules/diagnosis_engine.py`): Rule-based threshold evaluation, root-cause explanations, and recommended commands persisted to SQLite.
- **Controlled Repair Assistant** (`modules/repair_assistant.py`): Strictly allowlisted, admin-approved operations with audit logging, post-repair verification, and rollback guidance.
- **Alert Manager** (`modules/alert_manager.py`): Critical/warning alert tracking with optional SMTP email notifications.
- **Web Dashboard** (`app.py`, `templates/`): Bootstrap + Chart.js interface with login authentication and `admin`/`viewer` RBAC.
- **Terminal CLI** (`cli/doctor_cli.py`): `linux-doctor` command with `status`, `cpu`, `memory`, `disk`, `services`, `network`, `security`, `diagnose`, `report`, and `version`.

## Quick Start (Ubuntu Server)
```bash
git clone <your-repo-url> linux-server-doctor
cd linux-server-doctor
chmod +x scripts/*.sh
./scripts/install.sh
source .venv/bin/activate
```

Set strong credentials and secret key before running:
```bash
export LSD_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export LSD_ADMIN_USER="admin"
export LSD_ADMIN_PASSWORD="StrongPasswordHere!"
```

Start the dashboard:
```bash
python app.py
```

Run the CLI:
```bash
linux-doctor status
linux-doctor diagnose
```

Run tests:
```bash
pytest -v
```

See [INSTRUCTIONS.md](INSTRUCTIONS.md) for the complete step-by-step beginner guide across all 14 development phases.
