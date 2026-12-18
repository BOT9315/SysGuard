"""Module 5: Security Monitor (detection & reporting only; never auto-blocks IPs)."""
import re
import shutil
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

import psutil

import config

FAILED_SSH_RE = re.compile(
    r"(?:Failed password|Invalid user|authentication failure).*?(?:from\s+)(\d{1,3}(?:\.\d{1,3}){3})",
    re.IGNORECASE,
)


def _read_auth_lines(auth_log_path: str = None, max_lines: int = 500) -> List[str]:
    """Read recent lines from auth.log or journalctl -u ssh."""
    path = Path(auth_log_path or config.LOG_PATHS["auth"])
    if path.exists():
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                return handle.readlines()[-max_lines:]
        except (PermissionError, OSError):
            pass

    if shutil.which("journalctl"):
        try:
            res = subprocess.run(
                ["journalctl", "-u", "ssh", "-n", str(max_lines), "--no-pager"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if res.returncode == 0:
                return res.stdout.splitlines()
        except (subprocess.SubprocessError, OSError):
            pass
    return []


def check_ufw_status() -> Dict[str, Any]:
    """Check UFW firewall status safely (read-only)."""
    if shutil.which("ufw") is None:
        return {"available": False, "active": None, "summary": "UFW not installed or unavailable."}
    try:
        res = subprocess.run(["ufw", "status"], capture_output=True, text=True, timeout=5, check=False)
        out = (res.stdout or res.stderr).strip()
        active = "status: active" in out.lower()
        return {"available": True, "active": active, "summary": out or "Unable to read UFW status."}
    except (subprocess.SubprocessError, OSError) as exc:
        return {"available": False, "active": None, "summary": str(exc)}


def get_established_connections(limit: int = 20) -> List[Dict[str, Any]]:
    """Inspect active established network connections for unusual remote endpoints."""
    connections: List[Dict[str, Any]] = []
    try:
        raw = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError, OSError):
        return []

    for conn in raw:
        if conn.status != "ESTABLISHED" or not conn.raddr:
            continue
        remote_ip = conn.raddr.ip
        if remote_ip in ("127.0.0.1", "::1"):
            continue
        connections.append(
            {
                "local": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "-",
                "remote": f"{remote_ip}:{conn.raddr.port}",
                "pid": conn.pid,
            }
        )
    return connections[:limit]


def collect_security_status(auth_log_path: str = None) -> Dict[str, Any]:
    """Analyze failed SSH attempts, active connections, firewall state, and warnings."""
    lines = _read_auth_lines(auth_log_path=auth_log_path)
    ip_counter: Counter = Counter()
    total_failed_ssh = 0

    for line in lines:
        if "failed password" in line.lower() or "invalid user" in line.lower() or "authentication failure" in line.lower():
            total_failed_ssh += 1
        match = FAILED_SSH_RE.search(line)
        if match:
            ip_counter[match.group(1)] += 1

    threshold = config.THRESHOLDS["ssh_failed_threshold"]
    suspicious_ips = [
        {
            "ip": ip,
            "failed_attempts": count,
            "recommended_action": f"Review logs and if unauthorized, run with admin approval: sudo ufw deny from {ip}",
        }
        for ip, count in ip_counter.most_common(10)
        if count >= threshold
    ]

    ufw = check_ufw_status()
    established = get_established_connections()

    warnings: List[str] = []
    if suspicious_ips:
        warnings.append(
            f"{len(suspicious_ips)} IP address(es) exceeded {threshold} failed SSH login attempts. Automatic blocking is disabled; review before blocking."
        )
    if ufw["available"] and ufw["active"] is False:
        warnings.append("UFW firewall is inactive. Enable UFW after allowing OpenSSH.")

    return {
        "failed_ssh_attempts": total_failed_ssh,
        "suspicious_ips": suspicious_ips,
        "top_offending_ips": [{"ip": ip, "count": cnt} for ip, cnt in ip_counter.most_common(5)],
        "ufw": ufw,
        "established_connections": established,
        "warnings": warnings,
        "auto_block_enabled": False,
    }
