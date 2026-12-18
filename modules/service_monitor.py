"""Module 2: Linux Service Monitor using systemctl."""
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

import config
from modules.db import db_session, rows_to_dicts, utc_now_iso

RECOVERY_HINTS = {
    "nginx": "Run 'sudo nginx -t' to verify configuration, then 'sudo systemctl restart nginx'.",
    "mysql": "Check logs with 'sudo journalctl -u mysql -n 50' and verify disk space before restarting.",
    "ssh": "Validate config with 'sudo sshd -t' before running 'sudo systemctl restart ssh'.",
    "docker": "Inspect daemon logs via 'sudo journalctl -u docker -n 50' and restart if needed.",
    "apache2": "Test config with 'sudo apache2ctl configtest' before restarting apache2.",
}


def _systemctl_available() -> bool:
    """Return True if systemd's systemctl binary is present."""
    return shutil.which("systemctl") is not None


def check_service(service_name: str) -> Dict[str, Any]:
    """Inspect a single systemd service and return structured health info."""
    if service_name not in config.MONITORED_SERVICES:
        raise ValueError(f"Unsupported service: {service_name}")

    if not _systemctl_available():
        return {
            "name": service_name,
            "status": "unavailable",
            "active_state": "unavailable",
            "healthy": False,
            "installed": False,
            "recommendation": "systemctl is only available on systemd-based Linux hosts (e.g., Ubuntu Server).",
            "details": "Non-systemd environment detected.",
        }

    try:
        load_res = subprocess.run(
            ["systemctl", "show", service_name, "--property=LoadState,ActiveState,SubState", "--no-pager"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        props: Dict[str, str] = {}
        for line in load_res.stdout.splitlines():
            if "=" in line:
                key, val = line.split("=", 1)
                props[key.strip()] = val.strip()

        load_state = props.get("LoadState", "not-found")
        active_state = props.get("ActiveState", "unknown")
        sub_state = props.get("SubState", "unknown")
        installed = load_state != "not-found"
        healthy = installed and active_state == "active"

        if not installed:
            status = "not-installed"
            recommendation = f"Service '{service_name}' is not installed on this server."
        elif healthy:
            status = "running"
            recommendation = "No action needed."
        else:
            status = "stopped" if active_state == "inactive" else active_state
            recommendation = RECOVERY_HINTS.get(
                service_name,
                f"Inspect logs with 'sudo journalctl -u {service_name} -n 50' and restart service.",
            )

        return {
            "name": service_name,
            "status": status,
            "active_state": f"{active_state} ({sub_state})",
            "healthy": healthy,
            "installed": installed,
            "recommendation": recommendation,
            "details": f"LoadState={load_state}, ActiveState={active_state}, SubState={sub_state}",
        }
    except (subprocess.SubprocessError, OSError) as exc:
        return {
            "name": service_name,
            "status": "error",
            "active_state": "error",
            "healthy": False,
            "installed": False,
            "recommendation": f"Unable to query service status: {exc}",
            "details": str(exc),
        }


def check_all_services(record_history: bool = False, db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Check all configured services and optionally log snapshots to SQLite."""
    results: List[Dict[str, Any]] = [check_service(svc) for svc in config.MONITORED_SERVICES]
    if record_history:
        now = utc_now_iso()
        with db_session(db_path) as conn:
            for svc in results:
                conn.execute(
                    """
                    INSERT INTO service_history (timestamp, service_name, status, active_state, details)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (now, svc["name"], svc["status"], svc["active_state"], svc["details"]),
                )

    stopped = [s for s in results if s["installed"] and not s["healthy"]]
    running = [s for s in results if s["healthy"]]
    return {
        "services": results,
        "summary": {
            "total": len(results),
            "running": len(running),
            "stopped_or_failed": len(stopped),
            "not_installed": sum(1 for s in results if not s["installed"]),
        },
    }


def get_service_history(limit: int = 25, db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Fetch recent service state history records."""
    with db_session(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM service_history ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return rows_to_dicts(rows)
