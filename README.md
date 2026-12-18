<div align="center">

# 🩺 Linux Server Doctor

**Intelligent monitoring, diagnosis, and *controlled* repair for Ubuntu Server.**

Watch your server's health, explain what's wrong in plain language, and fix problems through an admin-approved allowlist — never through free-form shell commands.

![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/web-Flask%203-000000?logo=flask&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Ubuntu%20Server-E95420?logo=ubuntu&logoColor=white)
![Tests](https://img.shields.io/badge/tests-11%20passing-2ea44f)

[Quick Start](#-quick-start) · [Features](#-features) · [CLI](#-terminal-cli) · [Web Dashboard](#-web-dashboard) · [API](#-rest-api) · [Configuration](#%EF%B8%8F-configuration) · [Security](#-security) · [Guide](INSTRUCTIONS.md)

</div>

---

## ✨ Why Linux Server Doctor?

Most monitoring tools show you graphs and leave you to guess. Linux Server Doctor goes one step further:

- **It looks** at CPU, memory, disk, services, logs, network, SSH logins, SSL certificates, and backups.
- **It diagnoses** what it sees with transparent, rule-based thresholds, explains the likely cause, and suggests the exact commands to investigate.
- **It repairs** only what you explicitly allow. Six pre-approved actions, admin approval required, every run audited, and rollback guidance included.
- **It never guesses.** It never auto-blocks IPs, never runs arbitrary shell strings, and never deletes files.

## 🧭 How it fits together

```mermaid
flowchart LR
    subgraph Collect["📡 Collectors"]
        SM[System Monitor]
        SVC[Service Monitor]
        LOG[Log Analyzer]
        NET[Network Monitor]
        SEC[Security Monitor]
        SSL[SSL Monitor]
        BKP[Backup Monitor]
    end

    DIAG{{"🧠 Diagnosis Engine<br/>rule-based thresholds"}}
    REP["🛠️ Repair Assistant<br/>allowlist + admin approval"]
    ALERT[("🔔 Alerts<br/>+ optional SMTP")]
    DB[(SQLite<br/>database/doctor.db)]

    SM & SVC & LOG & NET & SEC & SSL & BKP --> DIAG
    DIAG --> ALERT
    DIAG --> DB
    REP --> DB
    DIAG -. recommends .-> REP

    WEB["🌐 Flask Dashboard"] --- DIAG
    CLI["⌨️ linux-doctor CLI"] --- DIAG
    API["🔌 REST API"] --- DIAG
```

## 🚀 Features

| Module | What it watches | File |
|---|---|---|
| **System Health** | CPU (overall and per core), RAM, swap, disks, uptime, load average, top processes | `modules/system_monitor.py` |
| **Services** | `nginx`, `mysql`, `ssh`, `docker`, `apache2` via `systemctl` | `modules/service_monitor.py` |
| **Logs** | `syslog`, `auth.log`, Nginx access/error logs, `journalctl -p err`, with secret redaction | `modules/log_analyzer.py` |
| **Network** | Interfaces, traffic counters, listening ports, DNS resolution, HTTP reachability | `modules/network_monitor.py` |
| **Security** | Repeated failed SSH logins, UFW status, established external connections | `modules/security_monitor.py` |
| **SSL / TLS** | Certificate validity and days until expiry | `modules/ssl_monitor.py` |
| **Backups** | Config and database archives with SHA-256 verification and freshness checks | `modules/backup_monitor.py` |
| **Diagnosis** | Threshold evaluation, root-cause explanations, recommended commands, saved to SQLite | `modules/diagnosis_engine.py` |
| **Repair** | Six allowlisted, admin-approved actions with audit log and verification | `modules/repair_assistant.py` |
| **Alerts** | Critical and warning tracking, acknowledgement, optional email | `modules/alert_manager.py` |

### 🛠️ Repair actions (allowlist)

Only these action IDs can run. Each one takes a fixed argument list (`shell=False`), requires the `admin` role, and requires `approved: true`.

| Action ID | Risk | What it does |
|---|:---:|---|
| `restart_service` | 🟠 medium | Restarts one monitored service (`nginx`, `mysql`, `ssh`, `docker`, `apache2`) |
| `validate_nginx` | 🟢 low | Runs `nginx -t` to check configuration syntax |
| `check_disk_space` | 🟢 low | Reports disk usage |
| `verify_permissions` | 🟢 low | Checks permissions on critical config, database, and script files |
| `check_network` | 🟢 low | Checks active interface addresses |
| `diagnose_app_errors` | 🟢 low | Reads the latest 25 error-priority lines from the systemd journal |

Every run is written to `repair_history` with the user, outcome, post-repair verification, and rollback instructions.

## ⚡ Quick Start

**Requirements:** Ubuntu Server 22.04 or 24.04 LTS, Python 3.10+, and `sudo` access.

```bash
git clone <your-repo-url> linux-server-doctor
cd linux-server-doctor
chmod +x scripts/*.sh
./scripts/install.sh          # installs apt packages, creates .venv, initialises the DB
source .venv/bin/activate
```

Not sure your server is ready? Run the prerequisite check first:

```bash
./scripts/check_env.sh
```

### 1. Set real credentials (required)

The defaults in `config.py` are for local testing only. Set your own before starting:

```bash
export LSD_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export LSD_ADMIN_USER="admin"
export LSD_ADMIN_PASSWORD="use-a-long-unique-passphrase"
export LSD_VIEWER_PASSWORD="another-long-unique-passphrase"
```

### 2. Start the dashboard

```bash
python app.py
```

Open **http://127.0.0.1:5000**. The server binds to localhost only, so from your laptop use an SSH tunnel:

```bash
ssh -L 5000:127.0.0.1:5000 user@your-server
```

### 3. Try the CLI

```bash
linux-doctor status
linux-doctor diagnose
```

## ⌨️ Terminal CLI

The `linux-doctor` command is installed by `pip install -e .`.

| Command | Purpose |
|---|---|
| `linux-doctor status` | One-screen overview: host, uptime, CPU, RAM, disk, service summary |
| `linux-doctor cpu` | CPU usage, load averages, and the top 5 processes |
| `linux-doctor memory` | RAM and swap usage |
| `linux-doctor disk` | Usage for every mounted partition |
| `linux-doctor services` | State and recommendation for each monitored service |
| `linux-doctor network` | Interfaces, traffic, DNS and internet check, recommendations |
| `linux-doctor security` | Failed SSH attempts, UFW status, suspicious IPs |
| `linux-doctor diagnose` | Full diagnosis; saves findings; exits `1` if any critical issue exists |
| `linux-doctor report [--json]` | Summary report, or the full report as JSON |
| `linux-doctor version` | Installed version |

**Example output** *(illustrative; your findings will differ)*

```text
$ linux-doctor diagnose
=== Smart Diagnosis (Overall: WARNING) ===
1. [WARNING] Disk usage high on /
   Explanation: Root filesystem is at 84%, above the 80% warning threshold.
   Commands:    df -h, du -xh / --max-depth=2 | sort -h | tail
```

> 💡 Because `diagnose` exits with code `1` on critical findings, it drops straight into cron or a systemd timer. `scripts/health_check.sh` wraps it for exactly that.

## 🌐 Web Dashboard

Log in with the `admin` or `viewer` account. Both roles can view everything; only admins can change anything.

| Page | Shows |
|---|---|
| **Dashboard** | Overall health, server counts, recent alerts, live metrics |
| **Monitoring** | CPU, RAM, disk history, and network status |
| **Services** | Status of every monitored service, with recovery hints and history |
| **Security** | Failed SSH attempts, UFW, established connections, and security log lines |
| **Diagnosis** | Findings with explanations and commands, plus the repair panel and its history |
| **Reports** | Metrics history, certificates, backups, and alerts in one place |

The dashboard uses Bootstrap 5 and Chart.js from a CDN, so the browser needs internet access to load them.

## 🔌 REST API

All endpoints require a logged-in session, except `/api/health`. Admin-only endpoints return `403` for viewers.

| Method | Endpoint | Access | Description |
|---|---|---|---|
| `GET` | `/api/health` | public | Liveness check and version |
| `GET` | `/api/system` | user | Current metrics and recent history |
| `GET` | `/api/services` | user | Service status (also records history) |
| `GET` | `/api/logs` | user | Analyzed log summary with redaction |
| `GET` | `/api/network` | user | Network status, including external checks |
| `GET` | `/api/security` | user | Security status |
| `GET` | `/api/ssl` | user | Certificate status |
| `GET` | `/api/backups` | user | Backup status and integrity |
| `POST` | `/api/backups/create` | **admin** | Create a verified config and database backup |
| `POST` | `/api/diagnose` | **admin** | Run a full diagnosis, save it, and generate alerts |
| `POST` | `/api/repair` | **admin** | Run an allowlisted repair. Body: `{"action_id", "target", "approved"}` |
| `GET` | `/api/alerts` | user | List alerts |
| `POST` | `/api/alerts/<id>/ack` | **admin** | Acknowledge an alert |
| `GET` | `/api/report` | user | Full JSON report |

<details>
<summary><b>Example: run a service repair</b></summary>

```bash
curl -s -c jar -b jar -X POST http://127.0.0.1:5000/login \
     -d "username=admin&password=$LSD_ADMIN_PASSWORD" -o /dev/null

curl -s -b jar -X POST http://127.0.0.1:5000/api/repair \
     -H "Content-Type: application/json" \
     -d '{"action_id": "restart_service", "target": "nginx", "approved": true}'
```

Without `"approved": true`, the request is refused.

</details>

## 🗂️ Project structure

```text
linux-server-doctor/
├── app.py                  # Flask app factory, pages, and REST API
├── config.py               # Thresholds, services, paths, and env-var settings
├── cli/doctor_cli.py       # linux-doctor command
├── modules/                # One collector or engine per concern
├── templates/  static/     # Dashboard UI (Jinja2, Bootstrap, Chart.js)
├── scripts/                # install, env check, health check, backup
├── tests/                  # pytest suite (11 tests)
├── database/  logs/        # SQLite database and application log
├── pyproject.toml          # Packaging and the linux-doctor entry point
└── INSTRUCTIONS.md         # Step-by-step guide for all 14 phases
```

## 🧪 Testing

```bash
pytest -v
```

The suite covers threshold diagnosis, repair safety controls, backup and alert flows, Flask RBAC and endpoints, CLI commands, log redaction, SSH brute-force detection, and metrics storage.

## ⚙️ Configuration

Every setting has a sensible default and can be overridden with an environment variable.

**Authentication and paths**

| Variable | Default | Purpose |
|---|---|---|
| `LSD_SECRET_KEY` | *(insecure placeholder)* | Session signing key. **Always set this.** |
| `LSD_ADMIN_USER` / `LSD_ADMIN_PASSWORD` | `admin` / *(placeholder)* | Admin account. Used only when the account is first created. |
| `LSD_VIEWER_USER` / `LSD_VIEWER_PASSWORD` | `viewer` / *(placeholder)* | Read-only account. Also used only at creation. |

> ⚠️ Accounts are seeded into `doctor.db` the first time it's initialised. Changing these variables later does **not** update an existing password. To change it, use a new database path or update the user in the database.
| `LSD_DB_PATH` | `database/doctor.db` | SQLite database location |
| `LSD_LOG_FILE` | `logs/doctor.log` | Application log location |
| `LSD_BACKUP_DIR` | `backups/` | Where backups are written |

**Thresholds**

| Variable | Default | Triggers when |
|---|---|---|
| `LSD_CPU_WARN` / `LSD_CPU_CRIT` | `75` / `90` | CPU % |
| `LSD_RAM_WARN` / `LSD_RAM_CRIT` | `80` / `92` | RAM % |
| `LSD_SWAP_WARN` | `60` | Swap % |
| `LSD_DISK_WARN` / `LSD_DISK_CRIT` | `80` / `90` | Disk % |
| `LSD_LOAD_MULT` | `1.5` | Load average exceeds cores × multiplier |
| `LSD_SSH_FAIL_THRESHOLD` | `5` | Failed SSH attempts from one IP |
| `LSD_SSL_WARN_DAYS` / `LSD_SSL_CRIT_DAYS` | `30` / `7` | Days until certificate expiry |
| `LSD_BACKUP_MAX_AGE_HOURS` | `24` | Backup considered stale after this long |

**Optional integrations**

| Variable | Purpose |
|---|---|
| `LSD_SSL_HOST` / `LSD_SSL_PORT` | Domain and port to monitor for certificate expiry (port defaults to `443`) |
| `LSD_CHECK_URL` | URL used for the HTTP reachability check (default `http://127.0.0.1:5000/api/health`) |
| `LSD_SMTP_ENABLED` | Set to `true` to send email alerts |
| `LSD_SMTP_HOST` / `LSD_SMTP_PORT` | SMTP server (defaults to `localhost` / `587`) |
| `LSD_SMTP_USER` / `LSD_SMTP_PASS` | SMTP credentials |
| `LSD_SMTP_FROM` / `LSD_SMTP_TO` | Sender and recipient addresses |
| `LSD_SMTP_TLS` | Use TLS (default `true`) |

## 🔒 Security

Linux Server Doctor is built to be safe to run on a production server, but it's only as safe as its configuration. Please read this section before deploying.

- **Change the default credentials.** `config.py` contains placeholder passwords for local testing. Set `LSD_ADMIN_PASSWORD`, `LSD_VIEWER_PASSWORD`, and `LSD_SECRET_KEY` before the first start.
- **Keep it private.** The app binds to `127.0.0.1` by default. Reach it through an SSH tunnel, or put it behind Nginx with HTTPS (see below).
- **No automatic blocking.** Suspicious IPs are reported with a recommendation such as `sudo ufw deny from <ip>`. A human makes that decision.
- **No arbitrary execution.** Repairs use a fixed allowlist, `shell=False`, and timeouts. Nothing accepts a raw command string.
- **Secrets stay out of logs.** Passwords, tokens, and `Bearer` values are redacted before log lines are returned.
- **Read-only by default.** Logs are read, never modified.
- **Least privilege.** Add the service user to the `adm` group so it can read `/var/log/auth.log` without running as root:
  ```bash
  sudo usermod -aG adm $USER
  ```

## 🏭 Production deployment

For a long-running server, follow Phase 14 in the [guide](INSTRUCTIONS.md#phase-14-production-deployment-on-ubuntu-server). In short:

1. Run the app under **Gunicorn** bound to `127.0.0.1:5000`, managed by a systemd unit.
2. Put **Nginx** in front of it and add HTTPS with Let's Encrypt (`certbot`).
3. Store secrets in `/etc/linux-doctor.env` with `chmod 600`, never in the repo.
4. Schedule `scripts/health_check.sh` and `scripts/backup.sh` with cron or a systemd timer.
5. Firewall the host:
   ```bash
   sudo ufw allow OpenSSH
   sudo ufw allow 'Nginx Full'
   sudo ufw enable
   ```

## 📚 Documentation

- **[INSTRUCTIONS.md](INSTRUCTIONS.md)**: a beginner-friendly, step-by-step guide covering all 14 phases, from preparing Ubuntu to production deployment.

## 🤝 Contributing

1. Fork the repository and create a feature branch.
2. Make your change, and add or update tests in `tests/`.
3. Run `pytest -v` and confirm everything passes.
4. Open a pull request describing what changed and why.

Please keep repair operations inside the allowlist. New actions need an explicit entry in `modules/repair_assistant.py`, a risk level, rollback instructions, and tests.

---

<div align="center">

Built for administrators who want answers, not just graphs. 🐧

</div>
