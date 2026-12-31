"""Module 6: SSL Certificate Monitor."""
import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

import config


def check_certificate(hostname: str, port: int = 443, timeout: float = 4.0) -> Dict[str, Any]:
    """Connect via TLS to inspect certificate validity and expiration date."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
        not_after_raw = cert.get("notAfter")
        if not not_after_raw:
            return {
                "host": hostname,
                "port": port,
                "valid": False,
                "days_remaining": None,
                "expires_at": None,
                "status": "unknown",
                "warning": "Certificate did not expose notAfter field.",
            }
        expires_dt = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days_remaining = (expires_dt - datetime.now(timezone.utc)).days

        if days_remaining < 0:
            status = "expired"
            warning = f"Certificate EXPIRED {abs(days_remaining)} day(s) ago! Renew immediately."
            valid = False
        elif days_remaining <= config.THRESHOLDS["ssl_critical_days"]:
            status = "critical"
            warning = f"Certificate expires in {days_remaining} day(s). Renew immediately."
            valid = True
        elif days_remaining <= config.THRESHOLDS["ssl_warning_days"]:
            status = "warning"
            warning = f"Certificate expires in {days_remaining} day(s). Schedule renewal."
            valid = True
        else:
            status = "valid"
            warning = None
            valid = True

        return {
            "host": hostname,
            "port": port,
            "valid": valid,
            "days_remaining": days_remaining,
            "expires_at": expires_dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "status": status,
            "warning": warning,
        }
    except (ssl.SSLError, socket.timeout, OSError, ValueError) as exc:
        return {
            "host": hostname,
            "port": port,
            "valid": False,
            "days_remaining": None,
            "expires_at": None,
            "status": "unreachable",
            "warning": f"HTTPS/TLS check failed: {exc}",
        }


def check_all_certificates(targets: List[Tuple[str, int]] = None) -> Dict[str, Any]:
    """Check all configured SSL endpoints."""
    target_list = targets if targets is not None else config.SSL_CHECK_TARGETS
    results = [check_certificate(host, port) for host, port in target_list]
    return {
        "configured": len(target_list) > 0,
        "certificates": results,
        "warnings": [r["warning"] for r in results if r.get("warning")],
    }
