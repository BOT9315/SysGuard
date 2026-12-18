"""Tests for Service Monitor and Log/Security redaction."""
from types import SimpleNamespace

import pytest

from modules import log_analyzer, security_monitor, service_monitor


def test_check_service_rejects_unknown_name():
    with pytest.raises(ValueError):
        service_monitor.check_service("arbitrary-service")


def test_check_service_parses_systemctl_output(monkeypatch):
    monkeypatch.setattr(service_monitor, "_systemctl_available", lambda: True)

    def fake_run(cmd, **_kwargs):
        svc = cmd[2]
        if svc == "nginx":
            out = "LoadState=loaded\nActiveState=active\nSubState=running\n"
        elif svc == "mysql":
            out = "LoadState=loaded\nActiveState=inactive\nSubState=dead\n"
        else:
            out = "LoadState=not-found\nActiveState=inactive\nSubState=dead\n"
        return SimpleNamespace(returncode=0, stdout=out, stderr="")

    monkeypatch.setattr(service_monitor.subprocess, "run", fake_run)

    nginx = service_monitor.check_service("nginx")
    mysql = service_monitor.check_service("mysql")
    docker = service_monitor.check_service("docker")

    assert nginx["healthy"] is True
    assert nginx["status"] == "running"
    assert mysql["healthy"] is False
    assert mysql["status"] == "stopped"
    assert docker["installed"] is False
    assert docker["status"] == "not-installed"


def test_log_sanitization_redacts_secrets():
    raw = "Error auth failed password=SuperSecret123 Authorization: Bearer my-jwt-token"
    sanitized = log_analyzer.sanitize_log_line(raw)
    assert "SuperSecret123" not in sanitized
    assert "my-jwt-token" not in sanitized
    assert "[REDACTED]" in sanitized


def test_security_monitor_detects_ssh_bruteforce(tmp_path):
    auth_log = tmp_path / "auth.log"
    lines = [
        "Dec 18 10:00:01 host sshd[101]: Failed password for invalid user admin from 203.0.113.50 port 4444 ssh2\n"
        for _ in range(6)
    ]
    auth_log.write_text("".join(lines), encoding="utf-8")

    sec = security_monitor.collect_security_status(auth_log_path=str(auth_log))
    assert sec["auto_block_enabled"] is False
    assert sec["failed_ssh_attempts"] == 6
    assert len(sec["suspicious_ips"]) == 1
    assert sec["suspicious_ips"][0]["ip"] == "203.0.113.50"
