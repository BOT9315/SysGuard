
"""Module 9: Controlled Repair Assistant (strictly allowlisted & admin-approved)."""
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

import config
from modules import service_monitor
from modules.db import db_session, rows_to_dicts, utc_now_iso


def _run_safe_command(args: List[str], timeout: int = 15) -> Dict[str, Any]:
    """Execute a fixed argument list with shell=False; never accepts arbitrary strings."""
    exe = args[0]
    if shutil.which(exe) is None:
        return {
            "success": False,
            "returncode": -1,
            "output": f"Required system binary '{exe}' is not installed or unavailable on this OS.",
        }
    try:
        res = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
        combined = "\n".join(part for part in (res.stdout.strip(), res.stderr.strip()) if part)
        return {
            "success": res.returncode == 0,
            "returncode": res.returncode,
            "output": combined or "(command completed with no output)",
        }
    except (subprocess.SubprocessError, OSError) as exc:
        return {"success": False, "returncode": -1, "output": str(exc)}


def _exec_restart_service(target: Optional[str]) -> Dict[str, Any]:
    if target not in config.MONITORED_SERVICES:
        return {
            "success": False,
            "output": f"Target '{target}' is not in the allowlisted services: {config.MONITORED_SERVICES}",
            "verification": "Rejected before execution.",
        }
    res = _run_safe_command(["systemctl", "restart", target])
    status = service_monitor.check_service(target)
    verified = status["healthy"]
    return {
        "success": res["success"] and verified,
        "output": res["output"],
        "verification": f"Post-repair status: {status['status']} ({status['active_state']})",
    }


def _exec_validate_nginx(_: Optional[str]) -> Dict[str, Any]:
    res = _run_safe_command(["nginx", "-t"])
    return {
        "success": res["success"],
        "output": res["output"],
        "verification": "Nginx configuration syntax is valid." if res["success"] else "Nginx configuration check failed.",
    }


def _exec_check_disk_space(_: Optional[str]) -> Dict[str, Any]:
    if os.name == "nt":
        usage = shutil.disk_usage("C:\\")
        out = f"C:\\ total={usage.total // (1024**3)}GB free={usage.free // (1024**3)}GB"
        return {"success": True, "output": out, "verification": "Disk usage read safely without deleting files."}
    res = _run_safe_command(["df", "-h"])
    return {
        "success": res["success"],
        "output": res["output"],
        "verification": "Disk usage inspection completed (read-only).",
    }


def _exec_verify_permissions(_: Optional[str]) -> Dict[str, Any]:
    checks = []
    db_file = Path(config.DATABASE_PATH)
    for item in [config.BASE_DIR / "config.py", db_file, config.BASE_DIR / "scripts" / "install.sh"]:
        if item.exists():
            mode = oct(item.stat().st_mode & 0o777)
            checks.append(f"{item.name}: {mode}")
        else:
            checks.append(f"{item.name}: missing")
    return {
        "success": True,
        "output": "\n".join(checks),
        "verification": "File permissions inspected without modifying ownership or files.",
    }


def _exec_check_network(_: Optional[str]) -> Dict[str, Any]:
    if shutil.which("ip"):
        res = _run_safe_command(["ip", "-brief", "addr"])
    else:
        res = _run_safe_command(["python3", "-c", "import socket; print(socket.gethostname())"])
    return {
        "success": res["success"],
        "output": res["output"],
        "verification": "Network interface check completed.",
    }


def _exec_diagnose_app_errors(_: Optional[str]) -> Dict[str, Any]:
    res = _run_safe_command(["journalctl", "-p", "err", "-n", "25", "--no-pager"])
    return {
        "success": res["success"],
        "output": res["output"],
        "verification": "Collected recent high-priority system/application error logs.",
    }


ALLOWED_REPAIRS: Dict[str, Dict[str, Any]] = {
    "restart_service": {
        "label": "Restart Allowlisted Service",
        "description": "Safely restarts one of the monitored systemd services and verifies active state.",
        "requires_target": True,
        "allowed_targets": config.MONITORED_SERVICES,
        "risk_level": "medium",
        "rollback_instructions": "If the restarted service misbehaves, inspect 'sudo journalctl -u <service> -n 50', restore previous config backup, and reload.",
        "handler": _exec_restart_service,
    },
    "validate_nginx": {
        "label": "Validate Nginx Configuration",
        "description": "Runs 'nginx -t' to check configuration syntax before reloading.",
        "requires_target": False,
        "allowed_targets": [],
        "risk_level": "low",
        "rollback_instructions": "Read-only syntax test; no rollback required. If errors appear, revert recent edits in /etc/nginx/sites-available/.",
        "handler": _exec_validate_nginx,
    },
    "check_disk_space": {
        "label": "Inspect Disk Space",
        "description": "Runs read-only disk usage diagnostics without deleting any files.",
        "requires_target": False,
        "allowed_targets": [],
        "risk_level": "low",
        "rollback_instructions": "Read-only check; no system state changed.",
        "handler": _exec_check_disk_space,
    },
    "verify_permissions": {
        "label": "Verify Project File Permissions",
        "description": "Checks permissions on critical configuration, database, and script files.",
        "requires_target": False,
        "allowed_targets": [],
        "risk_level": "low",
        "rollback_instructions": "Read-only inspection; no files modified.",
        "handler": _exec_verify_permissions,
    },
    "check_network": {
        "label": "Inspect Network Interfaces",
        "description": "Checks active interface addresses safely.",
        "requires_target": False,
        "allowed_targets": [],
        "risk_level": "low",
        "rollback_instructions": "Read-only inspection; no network configuration changed.",
        "handler": _exec_check_network,
    },
    "diagnose_app_errors": {
        "label": "Collect Recent Application Errors",
        "description": "Queries systemd journal for the latest 25 error-priority log lines.",
        "requires_target": False,
        "allowed_targets": [],
        "risk_level": "low",
        "rollback_instructions": "Read-only log query; no rollback required.",
        "handler": _exec_diagnose_app_errors,
    },
}


def list_allowed_repairs() -> List[Dict[str, Any]]:
    """Return metadata for all allowlisted repair actions."""
    return [
        {
            "action_id": action_id,
            "label": meta["label"],
            "description": meta["description"],
            "requires_target": meta["requires_target"],
            "allowed_targets": meta["allowed_targets"],
            "risk_level": meta["risk_level"],
            "rollback_instructions": meta["rollback_instructions"],
        }
        for action_id, meta in ALLOWED_REPAIRS.items()
    ]


def execute_repair(
    action_id: str,
    executed_by: str,
    approved: bool = False,
    target: Optional[str] = None,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Execute an allowlisted repair only when explicitly approved by an admin."""
    if action_id not in ALLOWED_REPAIRS:
        raise ValueError(f"Repair action '{action_id}' is not allowlisted.")

    meta = ALLOWED_REPAIRS[action_id]
    if not approved:
        raise PermissionError("Administrator approval (approved=True) is required before executing any repair.")

    if meta["requires_target"] and target not in meta["allowed_targets"]:
        raise ValueError(f"Invalid target '{target}'. Allowed targets: {meta['allowed_targets']}")

    result = meta["handler"](target)
    rollback = meta["rollback_instructions"].replace("<service>", target or "service")

    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO repair_history (
                timestamp, action_id, target, executed_by, approved,
                success, output, verification_result, rollback_instructions
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                utc_now_iso(),
                action_id,
                target,
                executed_by,
                1,
                1 if result["success"] else 0,
                result["output"][:2000],
                result["verification"],
                rollback,
            ),
        )

    return {
        "action_id": action_id,
        "target": target,
        "executed_by": executed_by,
        "success": result["success"],
        "output": result["output"],
        "verification_result": result["verification"],
        "rollback_instructions": rollback,
    }


def get_repair_history(limit: int = 25, db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Return audit log of executed repair operations."""
    with db_session(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM repair_history ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return rows_to_dicts(rows)
