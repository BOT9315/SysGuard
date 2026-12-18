"""Module 4: Network Monitor for interfaces, traffic, ports, DNS, and HTTP availability."""
import socket
import urllib.error
import urllib.request
from typing import Any, Dict, List

import psutil

import config


def get_network_interfaces() -> List[Dict[str, Any]]:
    """List network interfaces, IPv4/IPv6 addresses, and link status."""
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    interfaces: List[Dict[str, Any]] = []
    for name, addr_list in addrs.items():
        ips = [
            {"family": str(a.family.name), "address": a.address, "netmask": a.netmask}
            for a in addr_list
            if a.family in (socket.AF_INET, socket.AF_INET6)
        ]
        st = stats.get(name)
        interfaces.append(
            {
                "name": name,
                "is_up": bool(st.isup) if st else False,
                "speed_mbps": st.speed if st else 0,
                "addresses": ips,
            }
        )
    return interfaces


def get_listening_ports(limit: int = 30) -> List[Dict[str, Any]]:
    """Return listening TCP/UDP sockets; degrades gracefully if unprivileged."""
    listening: List[Dict[str, Any]] = []
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError, OSError):
        return []

    seen = set()
    for conn in conns:
        if conn.status != "LISTEN":
            continue
        ip = conn.laddr.ip if conn.laddr else ""
        port = conn.laddr.port if conn.laddr else 0
        key = (ip, port, conn.pid)
        if key in seen:
            continue
        seen.add(key)
        listening.append({"ip": ip, "port": port, "pid": conn.pid})

    listening.sort(key=lambda item: item["port"])
    return listening[:limit]


def check_dns_resolution(hosts: List[str] = None) -> List[Dict[str, Any]]:
    """Test DNS resolution for configured hostnames."""
    results: List[Dict[str, Any]] = []
    for host in hosts or config.DNS_TEST_HOSTS:
        try:
            infos = socket.getaddrinfo(host, 80, proto=socket.IPPROTO_TCP)
            resolved_ips = sorted({info[4][0] for info in infos})
            results.append({"host": host, "resolved": True, "ips": resolved_ips[:4], "error": None})
        except socket.gaierror as exc:
            results.append({"host": host, "resolved": False, "ips": [], "error": str(exc)})
    return results


def check_website_availability(urls: List[str] = None, timeout: float = 3.0) -> List[Dict[str, Any]]:
    """Check HTTP/HTTPS endpoint reachability."""
    results: List[Dict[str, Any]] = []
    for url in urls or config.WEBSITE_CHECK_URLS:
        try:
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                results.append(
                    {"url": url, "reachable": resp.status < 500, "status_code": resp.status, "error": None}
                )
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            results.append({"url": url, "reachable": False, "status_code": None, "error": str(exc)})
    return results


def collect_network_status(check_external: bool = True) -> Dict[str, Any]:
    """Collect complete network health and troubleshooting suggestions."""
    io = psutil.net_io_counters()
    interfaces = get_network_interfaces()
    ports = get_listening_ports()
    dns = check_dns_resolution() if check_external else []
    websites = check_website_availability() if check_external else []

    recommendations: List[str] = []
    if dns and not all(item["resolved"] for item in dns):
        recommendations.append("DNS resolution failed for one or more hosts. Check /etc/resolv.conf or systemd-resolved.")
    if websites and not all(item["reachable"] for item in websites):
        recommendations.append("One or more monitored URLs failed health check. Verify reverse proxy and backend service status.")
    if not any(iface["is_up"] and iface["name"] != "lo" for iface in interfaces):
        recommendations.append("No active non-loopback network interface detected. Run 'ip addr' and check netplan configuration.")

    return {
        "traffic": {
            "bytes_sent": int(io.bytes_sent) if io else 0,
            "bytes_recv": int(io.bytes_recv) if io else 0,
            "packets_sent": int(io.packets_sent) if io else 0,
            "packets_recv": int(io.packets_recv) if io else 0,
            "errin": int(io.errin) if io else 0,
            "errout": int(io.errout) if io else 0,
        },
        "interfaces": interfaces,
        "listening_ports": ports,
        "dns_checks": dns,
        "website_checks": websites,
        "internet_ok": bool(dns and any(item["resolved"] for item in dns)),
        "recommendations": recommendations,
    }
