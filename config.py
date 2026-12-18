"""Configuration settings for Linux Server Doctor."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATABASE_DIR = BASE_DIR / "database"
DATABASE_PATH = Path(os.environ.get("LSD_DB_PATH", DATABASE_DIR / "doctor.db"))
LOG_DIR = BASE_DIR / "logs"
LOG_FILE = Path(os.environ.get("LSD_LOG_FILE", LOG_DIR / "doctor.log"))
BACKUP_DIR = Path(os.environ.get("LSD_BACKUP_DIR", BASE_DIR / "backups"))

# Flask & Auth Security
SECRET_KEY = os.environ.get("LSD_SECRET_KEY", "change-this-in-production-linux-server-doctor")
DEFAULT_ADMIN_USER = os.environ.get("LSD_ADMIN_USER", "admin")
DEFAULT_ADMIN_PASSWORD = os.environ.get("LSD_ADMIN_PASSWORD", "DoctorAdmin!2026")
DEFAULT_VIEWER_USER = os.environ.get("LSD_VIEWER_USER", "viewer")
DEFAULT_VIEWER_PASSWORD = os.environ.get("LSD_VIEWER_PASSWORD", "DoctorViewer!2026")

# Monitoring Thresholds
THRESHOLDS = {
    "cpu_warning": float(os.environ.get("LSD_CPU_WARN", 75.0)),
    "cpu_critical": float(os.environ.get("LSD_CPU_CRIT", 90.0)),
    "ram_warning": float(os.environ.get("LSD_RAM_WARN", 80.0)),
    "ram_critical": float(os.environ.get("LSD_RAM_CRIT", 92.0)),
    "disk_warning": float(os.environ.get("LSD_DISK_WARN", 80.0)),
    "disk_critical": float(os.environ.get("LSD_DISK_CRIT", 90.0)),
    "swap_warning": float(os.environ.get("LSD_SWAP_WARN", 60.0)),
    "load_warning_multiplier": float(os.environ.get("LSD_LOAD_MULT", 1.5)),
    "ssh_failed_threshold": int(os.environ.get("LSD_SSH_FAIL_THRESHOLD", 5)),
    "ssl_warning_days": int(os.environ.get("LSD_SSL_WARN_DAYS", 30)),
    "ssl_critical_days": int(os.environ.get("LSD_SSL_CRIT_DAYS", 7)),
    "backup_max_age_hours": int(os.environ.get("LSD_BACKUP_MAX_AGE_HOURS", 24)),
}

# Services to monitor (Ubuntu systemd unit names)
MONITORED_SERVICES = ["nginx", "mysql", "ssh", "docker", "apache2"]

# Log files to inspect (read-only)
LOG_PATHS = {
    "syslog": "/var/log/syslog",
    "auth": "/var/log/auth.log",
    "nginx_access": "/var/log/nginx/access.log",
    "nginx_error": "/var/log/nginx/error.log",
}

# Network & SSL targets
DNS_TEST_HOSTS = ["ubuntu.com", "github.com"]
WEBSITE_CHECK_URLS = [
    os.environ.get("LSD_CHECK_URL", "http://127.0.0.1:5000/api/health"),
]
SSL_CHECK_TARGETS = [
    # Format: (hostname, port)
    # Example: ("example.com", 443)
]
if os.environ.get("LSD_SSL_HOST"):
    SSL_CHECK_TARGETS.append(
        (os.environ["LSD_SSL_HOST"], int(os.environ.get("LSD_SSL_PORT", 443)))
    )

# Optional Email Alerts (SMTP)
SMTP_CONFIG = {
    "enabled": os.environ.get("LSD_SMTP_ENABLED", "false").lower() == "true",
    "host": os.environ.get("LSD_SMTP_HOST", "localhost"),
    "port": int(os.environ.get("LSD_SMTP_PORT", 587)),
    "username": os.environ.get("LSD_SMTP_USER", ""),
    "password": os.environ.get("LSD_SMTP_PASS", ""),
    "from_addr": os.environ.get("LSD_SMTP_FROM", "doctor@localhost"),
    "to_addr": os.environ.get("LSD_SMTP_TO", "admin@localhost"),
    "use_tls": os.environ.get("LSD_SMTP_TLS", "true").lower() == "true",
}

# Optional future AI diagnosis toggle (disabled by default; rule-based is primary)
AI_DIAGNOSIS_ENABLED = False

APP_VERSION = "1.0.0"
