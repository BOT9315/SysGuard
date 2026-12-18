"""Module 1: System Health Monitor using psutil."""
import os
import platform
import time
from typing import Any, Dict, List

import psutil


def _format_uptime(seconds: float) -> str:
    """Convert elapsed seconds into human-readable days/hours/minutes."""
    total_seconds = max(0, int(seconds))
    days, rem = divmod(total_seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, _ = divmod(rem, 60)
    return f"{days}d {hours}h {minutes}m"


def get_load_average() -> Dict[str, float]:
    """Return 1m, 5m, and 15m load averages with safe fallback on non-POSIX OS."""
    if hasattr(os, "getloadavg"):
        try:
            l1, l5, l15 = os.getloadavg()
            return {"1m": round(l1, 2), "5m": round(l5, 2), "15m": round(l15, 2)}
        except OSError:
            pass
    cpu_pct = psutil.cpu_percent(interval=0.1)
    est = round((cpu_pct / 100.0) * (psutil.cpu_count() or 1), 2)
    return {"1m": est, "5m": est, "15m": est}


def get_disk_partitions() -> List[Dict[str, Any]]:
    """Collect mounted filesystem usage metrics, skipping unreadable virtual mounts."""
    partitions: List[Dict[str, Any]] = []
    for part in psutil.disk_partitions(all=False):
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except (PermissionError, OSError):
            continue
        partitions.append(
            {
                "device": part.device,
                "mountpoint": part.mountpoint,
                "fstype": part.fstype,
                "total_gb": round(usage.total / (1024**3), 2),
                "used_gb": round(usage.used / (1024**3), 2),
                "free_gb": round(usage.free / (1024**3), 2),
                "percent": round(usage.percent, 1),
            }
        )
    return partitions


def get_top_processes(limit: int = 8) -> List[Dict[str, Any]]:
    """Return top running processes sorted by CPU and memory usage."""
    processes: List[Dict[str, Any]] = []
    for proc in psutil.process_iter(["pid", "name", "username", "cpu_percent", "memory_percent", "status"]):
        try:
            info = proc.info
            processes.append(
                {
                    "pid": info["pid"],
                    "name": info.get("name") or "unknown",
                    "username": info.get("username") or "unknown",
                    "cpu_percent": round(info.get("cpu_percent") or 0.0, 1),
                    "memory_percent": round(info.get("memory_percent") or 0.0, 1),
                    "status": info.get("status") or "unknown",
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    processes.sort(key=lambda item: (item["cpu_percent"], item["memory_percent"]), reverse=True)
    return processes[:limit]


def collect_system_metrics() -> Dict[str, Any]:
    """Collect real-time CPU, RAM, swap, disk, load, uptime, and process telemetry."""
    cpu_percent = round(psutil.cpu_percent(interval=0.2), 1)
    cpu_per_core = [round(c, 1) for c in psutil.cpu_percent(interval=0.0, percpu=True)]
    vm = psutil.virtual_memory()
    swap = psutil.swap_memory()
    root_path = "C:\\" if platform.system() == "Windows" else "/"
    disk = psutil.disk_usage(root_path)
    boot_time = psutil.boot_time()
    uptime_seconds = max(0.0, time.time() - boot_time)
    net_io = psutil.net_io_counters()
    load_avg = get_load_average()

    return {
        "hostname": platform.node(),
        "os": f"{platform.system()} {platform.release()}",
        "cpu_percent": cpu_percent,
        "cpu_cores": psutil.cpu_count(logical=True) or 1,
        "cpu_per_core": cpu_per_core,
        "ram_percent": round(vm.percent, 1),
        "ram_used_gb": round(vm.used / (1024**3), 2),
        "ram_total_gb": round(vm.total / (1024**3), 2),
        "swap_percent": round(swap.percent, 1),
        "swap_used_gb": round(swap.used / (1024**3), 2),
        "swap_total_gb": round(swap.total / (1024**3), 2),
        "disk_percent": round(disk.percent, 1),
        "disk_used_gb": round(disk.used / (1024**3), 2),
        "disk_total_gb": round(disk.total / (1024**3), 2),
        "disk_free_gb": round(disk.free / (1024**3), 2),
        "partitions": get_disk_partitions(),
        "load_1m": load_avg["1m"],
        "load_5m": load_avg["5m"],
        "load_15m": load_avg["15m"],
        "uptime_seconds": int(uptime_seconds),
        "uptime_human": _format_uptime(uptime_seconds),
        "process_count": len(psutil.pids()),
        "top_processes": get_top_processes(limit=8),
        "net_sent_bytes": int(net_io.bytes_sent) if net_io else 0,
        "net_recv_bytes": int(net_io.bytes_recv) if net_io else 0,
    }
