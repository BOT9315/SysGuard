"""Terminal CLI application: linux-doctor."""
import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

# Ensure project root is importable when invoked directly as `python cli/doctor_cli.py`
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import config
from modules import (
    db,
    diagnosis_engine,
    network_monitor,
    security_monitor,
    service_monitor,
    system_monitor,
)


def cmd_status() -> int:
    sys_data = system_monitor.collect_system_metrics()
    svc_data = service_monitor.check_all_services()
    print("=== Linux Server Doctor: Status ===")
    print(f"Host:     {sys_data['hostname']} ({sys_data['os']})")
    print(f"Uptime:   {sys_data['uptime_human']}")
    print(f"CPU:      {sys_data['cpu_percent']}% (Load 1m: {sys_data['load_1m']})")
    print(f"RAM:      {sys_data['ram_percent']}% ({sys_data['ram_used_gb']}/{sys_data['ram_total_gb']} GB)")
    print(f"Disk (/): {sys_data['disk_percent']}% ({sys_data['disk_free_gb']} GB free)")
    print(
        f"Services: {svc_data['summary']['running']} running / "
        f"{svc_data['summary']['stopped_or_failed']} stopped / "
        f"{svc_data['summary']['not_installed']} not installed"
    )
    return 0


def cmd_cpu() -> int:
    data = system_monitor.collect_system_metrics()
    print("=== CPU Diagnostics ===")
    print(f"Overall Usage: {data['cpu_percent']}% across {data['cpu_cores']} logical cores")
    print(f"Load Average:  1m={data['load_1m']}, 5m={data['load_5m']}, 15m={data['load_15m']}")
    print("Top Processes:")
    for proc in data["top_processes"][:5]:
        print(f"  PID {proc['pid']:<7} {proc['name']:<22} CPU {proc['cpu_percent']}%  MEM {proc['memory_percent']}%")
    return 0


def cmd_memory() -> int:
    data = system_monitor.collect_system_metrics()
    print("=== Memory Diagnostics ===")
    print(f"RAM:  {data['ram_percent']}% ({data['ram_used_gb']} / {data['ram_total_gb']} GB)")
    print(f"Swap: {data['swap_percent']}% ({data['swap_used_gb']} / {data['swap_total_gb']} GB)")
    return 0


def cmd_disk() -> int:
    data = system_monitor.collect_system_metrics()
    print("=== Disk Usage ===")
    for part in data["partitions"]:
        print(
            f"  {part['mountpoint']:<15} {part['percent']:>5}% used "
            f"({part['used_gb']}/{part['total_gb']} GB, {part['free_gb']} GB free)"
        )
    return 0


def cmd_services() -> int:
    data = service_monitor.check_all_services()
    print("=== Service Monitor ===")
    for svc in data["services"]:
        print(f"  {svc['name']:<10} [{svc['status']:<13}] {svc['recommendation']}")
    return 0


def cmd_network() -> int:
    data = network_monitor.collect_network_status(check_external=True)
    print("=== Network Monitor ===")
    print(f"Internet DNS OK: {data['internet_ok']}")
    print(
        f"Traffic:         sent={data['traffic']['bytes_sent'] // (1024*1024)} MB, "
        f"recv={data['traffic']['bytes_recv'] // (1024*1024)} MB"
    )
    for iface in data["interfaces"]:
        addrs = ", ".join(a["address"] for a in iface["addresses"]) or "none"
        print(f"  {iface['name']:<15} up={iface['is_up']}  addrs={addrs}")
    for rec in data["recommendations"]:
        print(f"  [Recommendation] {rec}")
    return 0


def cmd_security() -> int:
    data = security_monitor.collect_security_status()
    print("=== Security Monitor ===")
    print(f"Failed SSH Attempts: {data['failed_ssh_attempts']}")
    print(f"UFW Firewall:        {data['ufw']['summary'].splitlines()[0]}")
    print(f"Auto-Block Enabled:  {data['auto_block_enabled']} (admin approval required)")
    for offender in data["suspicious_ips"]:
        print(f"  [Suspicious] {offender['ip']} ({offender['failed_attempts']} attempts) -> {offender['recommended_action']}")
    for warn in data["warnings"]:
        print(f"  [Warning] {warn}")
    return 0


def cmd_diagnose() -> int:
    db.init_db()
    result = diagnosis_engine.run_diagnosis(persist=True, check_external_network=True)
    print(f"=== Smart Diagnosis (Overall: {result['overall_health'].upper()}) ===")
    if not result["findings"]:
        print("No problems detected.")
        return 0
    for idx, f in enumerate(result["findings"], start=1):
        print(f"{idx}. [{f['severity'].upper()}] {f['title']}")
        print(f"   Explanation: {f['explanation']}")
        print(f"   Commands:    {', '.join(f['recommended_commands'])}")
    return 1 if result["critical_count"] > 0 else 0


def cmd_report(as_json: bool = False) -> int:
    db.init_db()
    result = diagnosis_engine.run_diagnosis(persist=False, check_external_network=True)
    if as_json:
        print(json.dumps(result, indent=2, default=str))
        return 0
    print("=== Linux Server Doctor Report ===")
    print(f"Health: {result['overall_health'].upper()} | Critical: {result['critical_count']} | Warnings: {result['warning_count']}")
    sys_data = result["snapshot"]["system"]
    print(f"Host: {sys_data['hostname']} | CPU: {sys_data['cpu_percent']}% | RAM: {sys_data['ram_percent']}% | Disk: {sys_data['disk_percent']}%")
    return 0


def cmd_version() -> int:
    print(f"linux-doctor v{config.APP_VERSION}")
    return 0


COMMANDS = {
    "status": cmd_status,
    "cpu": cmd_cpu,
    "memory": cmd_memory,
    "disk": cmd_disk,
    "services": cmd_services,
    "network": cmd_network,
    "security": cmd_security,
    "diagnose": cmd_diagnose,
    "version": cmd_version,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="linux-doctor",
        description="Linux Server Doctor CLI - monitor, diagnose, and troubleshoot Ubuntu servers.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    for name in COMMANDS:
        sub.add_parser(name, help=f"Run {name} check")
    report_parser = sub.add_parser("report", help="Generate summary health report")
    report_parser.add_argument("--json", action="store_true", help="Output full report as JSON")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "report":
        return cmd_report(as_json=args.json)
    return COMMANDS[args.command]()


if __name__ == "__main__":
    raise SystemExit(main())
