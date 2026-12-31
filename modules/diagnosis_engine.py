"""Module 8: Rule-Based Smart Diagnosis Engine."""
from pathlib import Path
from typing import Any, Dict, List, Optional

import config
from modules import (
    backup_monitor,
    db,
    network_monitor,
    security_monitor,
    service_monitor,
    ssl_monitor,
    system_monitor,
)

def _finding(
    category: str,
    severity: str,
    title: str,
    explanation: str,
    possible_causes: List[str],
    recommended_commands: List[str],
    repair_action_id: Optional[str] = None,
    repair_target: Optional[str] = None,
) -> Dict[str, Any]:
    """Construct a standardized diagnosis finding dictionary."""
    return {
        "category": category,
        "severity": severity,
        "title": title,
        "explanation": explanation,
        "possible_causes": possible_causes,
        "recommended_commands": recommended_commands,
        "repair_action_id": repair_action_id,
        "repair_target": repair_target,
    }


def evaluate_snapshot(
    sys_data: Dict[str, Any],
    svc_data: Dict[str, Any],
    sec_data: Dict[str, Any],
    net_data: Dict[str, Any],
    ssl_data: Dict[str, Any],
    bkp_data: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Run rule-based checks across collected server telemetry."""
    findings: List[Dict[str, Any]] = []
    t = config.THRESHOLDS

    # 1. CPU Usage
    cpu = sys_data.get("cpu_percent", 0.0)
    if cpu >= t["cpu_critical"]:
        findings.append(
            _finding(
                "system",
                "critical",
                f"Critical CPU utilization ({cpu}%)",
                f"CPU usage is at {cpu}%, exceeding critical threshold ({t['cpu_critical']}%).",
                ["Runaway application process or infinite loop", "Traffic spike or unindexed database query", "Insufficient CPU cores for workload"],
                ["top -o %CPU", "ps aux --sort=-%cpu | head -n 15", "uptime"],
                repair_action_id="diagnose_app_errors",
            )
        )
    elif cpu >= t["cpu_warning"]:
        findings.append(
            _finding(
                "system",
                "warning",
                f"Elevated CPU utilization ({cpu}%)",
                f"CPU usage is at {cpu}%, above warning threshold ({t['cpu_warning']}%).",
                ["Heavy background job or backup compression", "Increased web/API traffic"],
                ["ps aux --sort=-%cpu | head -n 10", "vmstat 1 5"],
            )
        )

    # 2. RAM & Swap Usage
    ram = sys_data.get("ram_percent", 0.0)
    if ram >= t["ram_critical"]:
        findings.append(
            _finding(
                "system",
                "critical",
                f"Critical memory pressure ({ram}%)",
                f"RAM usage reached {ram}% ({sys_data.get('ram_used_gb')} / {sys_data.get('ram_total_gb')} GB). OOM killer risk is high.",
                ["Memory leak in web/database worker", "Too many concurrent processes", "Unbounded application cache"],
                ["free -h", "ps aux --sort=-%mem | head -n 15", "dmesg -T | grep -i oom"],
                repair_action_id="diagnose_app_errors",
            )
        )
    elif ram >= t["ram_warning"]:
        findings.append(
            _finding(
                "system",
                "warning",
                f"High memory utilization ({ram}%)",
                f"RAM usage is {ram}%, exceeding warning threshold ({t['ram_warning']}%).",
                ["Growing application memory footprint", "Database buffer pool sizing"],
                ["free -h", "ps aux --sort=-%mem | head -n 10"],
            )
        )

    swap = sys_data.get("swap_percent", 0.0)
    if swap >= t["swap_warning"] and sys_data.get("swap_total_gb", 0) > 0:
        findings.append(
            _finding(
                "system",
                "warning",
                f"High swap usage ({swap}%)",
                f"Swap memory is {swap}% full, which can degrade disk I/O and server responsiveness.",
                ["Physical RAM exhaustion forcing pages to disk", "High vm.swappiness setting"],
                ["swapon --show", "free -h", "vmstat 1 5"],
            )
        )

    # 3. Disk Usage
    disk = sys_data.get("disk_percent", 0.0)
    if disk >= t["disk_critical"]:
        findings.append(
            _finding(
                "system",
                "critical",
                f"Critical disk space shortage ({disk}%)",
                f"Root filesystem is {disk}% full ({sys_data.get('disk_free_gb')} GB free). Services may fail to write logs or databases.",
                ["Unrotated log files in /var/log", "Old Docker images/containers", "Accumulated temporary or backup files"],
                ["df -h", "sudo du -sh /var/log/* | sort -h", "sudo journalctl --disk-usage"],
                repair_action_id="check_disk_space",
            )
        )
    elif disk >= t["disk_warning"]:
        findings.append(
            _finding(
                "system",
                "warning",
                f"Low disk space warning ({disk}%)",
                f"Root filesystem is {disk}% used, exceeding {t['disk_warning']}%.",
                ["Log growth", "Package cache or old backups"],
                ["df -h", "sudo du -h --max-depth=1 /var | sort -h"],
                repair_action_id="check_disk_space",
            )
        )

    # 4. System Load Average
    cores = max(1, sys_data.get("cpu_cores", 1))
    load_1m = sys_data.get("load_1m", 0.0)
    if load_1m > cores * t["load_warning_multiplier"]:
        findings.append(
            _finding(
                "system",
                "warning",
                f"High system load average ({load_1m} on {cores} cores)",
                f"1-minute load average ({load_1m}) exceeds {t['load_warning_multiplier']}x CPU core count.",
                ["CPU contention", "Blocked disk or network I/O wait"],
                ["uptime", "iostat -xz 1 3", "top"],
            )
        )

    # 5. Services
    for svc in svc_data.get("services", []):
        if svc.get("installed") and not svc.get("healthy"):
            repair_id = "validate_nginx" if svc["name"] == "nginx" else "restart_service"
            findings.append(
                _finding(
                    "service",
                    "critical",
                    f"Service '{svc['name']}' is {svc['status']}",
                    f"Installed service '{svc['name']}' is not active ({svc['active_state']}).",
                    ["Configuration syntax error", "Process crash or OOM termination", "Port conflict with another service"],
                    [f"sudo systemctl status {svc['name']}", f"sudo journalctl -u {svc['name']} -n 40 --no-pager"],
                    repair_action_id=repair_id,
                    repair_target=svc["name"],
                )
            )

    # 6. Security
    for offender in sec_data.get("suspicious_ips", []):
        findings.append(
            _finding(
                "security",
                "warning",
                f"Repeated failed SSH logins from {offender['ip']}",
                f"Detected {offender['failed_attempts']} failed SSH authentication attempts from {offender['ip']}.",
                ["Automated SSH brute-force scanner", "Misconfigured client SSH key"],
                [f"sudo grep {offender['ip']} /var/log/auth.log | tail -n 20", f"sudo ufw deny from {offender['ip']}"],
            )
        )
    ufw = sec_data.get("ufw", {})
    if ufw.get("available") and ufw.get("active") is False:
        findings.append(
            _finding(
                "security",
                "warning",
                "UFW firewall is inactive",
                "The Uncomplicated Firewall (UFW) is installed but currently disabled.",
                ["Firewall was never enabled after initial server setup"],
                ["sudo ufw allow OpenSSH", "sudo ufw enable", "sudo ufw status verbose"],
            )
        )

    # 7. Network
    for dns in net_data.get("dns_checks", []):
        if not dns.get("resolved"):
            findings.append(
                _finding(
                    "network",
                    "critical",
                    f"DNS resolution failure for {dns['host']}",
                    f"Failed to resolve {dns['host']}: {dns.get('error')}",
                    ["systemd-resolved stopped", "Invalid DNS nameserver in /etc/resolv.conf", "Upstream internet outage"],
                    ["resolvectl status", "cat /etc/resolv.conf", "ping -c 3 8.8.8.8"],
                    repair_action_id="check_network",
                )
            )

    # 8. SSL Certificates
    for cert in ssl_data.get("certificates", []):
        if cert.get("status") in ("expired", "critical", "warning", "unreachable"):
            sev = "critical" if cert["status"] in ("expired", "critical", "unreachable") else "warning"
            findings.append(
                _finding(
                    "ssl",
                    sev,
                    f"SSL issue on {cert['host']}:{cert['port']} ({cert['status']})",
                    cert.get("warning") or "SSL certificate check raised a warning.",
                    ["Certbot auto-renewal failed", "TLS port blocked or Nginx misconfigured"],
                    ["sudo certbot certificates", "sudo nginx -t", "sudo certbot renew --dry-run"],
                )
            )

    # 9. Backups
    if bkp_data.get("available_count", 0) == 0 or bkp_data.get("is_stale"):
        findings.append(
            _finding(
                "backup",
                "warning",
                "No recent verified backup found",
                "Backup archive is missing or older than the configured freshness threshold.",
                ["Backup cron job not scheduled or failed", "Backup directory changed"],
                ["ls -lh backups/", "./scripts/backup.sh"],
            )
        )

    return findings
    
def run_diagnosis(
    persist: bool = True,
    check_external_network: bool = True,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Collect full system snapshot, diagnose issues, and optionally persist to SQLite."""
    sys_data = system_monitor.collect_system_metrics()
    svc_data = service_monitor.check_all_services(record_history=False, db_path=db_path)
    sec_data = security_monitor.collect_security_status()
    net_data = network_monitor.collect_network_status(check_external=check_external_network)
    ssl_data = ssl_monitor.check_all_certificates()
    bkp_data = backup_monitor.collect_backup_status(db_path=db_path)

    findings = evaluate_snapshot(sys_data, svc_data, sec_data, net_data, ssl_data, bkp_data)

    if persist and findings:
        db.record_diagnosis(findings, db_path=db_path)

    critical_count = sum(1 for f in findings if f["severity"] == "critical")
    warning_count = sum(1 for f in findings if f["severity"] == "warning")
    overall_health = "healthy"
    if critical_count > 0:
        overall_health = "critical"
    elif warning_count > 0:
        overall_health = "warning"

    return {
        "overall_health": overall_health,
        "critical_count": critical_count,
        "warning_count": warning_count,
        "findings": findings,
        "ai_diagnosis_enabled": config.AI_DIAGNOSIS_ENABLED,
        "snapshot": {
            "system": sys_data,
            "services": svc_data,
            "security": sec_data,
            "network": net_data,
            "ssl": ssl_data,
            "backup": bkp_data,
        },
    }
