"""Tests for Diagnosis Engine, Repair Assistant, Alerts, CLI, and Flask RBAC."""
import pytest

import app as app_module
import config
from cli import doctor_cli
from modules import alert_manager, backup_monitor, db, diagnosis_engine, repair_assistant


def test_diagnosis_detects_critical_thresholds():
    sys_data = {
        "cpu_percent": 95.0,
        "cpu_cores": 2,
        "ram_percent": 94.0,
        "ram_used_gb": 7.5,
        "ram_total_gb": 8.0,
        "swap_percent": 70.0,
        "swap_total_gb": 2.0,
        "disk_percent": 93.0,
        "disk_free_gb": 2.1,
        "load_1m": 4.5,
    }
    svc_data = {
        "services": [
            {"name": "nginx", "installed": True, "healthy": False, "status": "stopped", "active_state": "inactive (dead)"}
        ]
    }
    sec_data = {"suspicious_ips": [{"ip": "198.51.100.10", "failed_attempts": 12}], "ufw": {"available": True, "active": False}}
    net_data = {"dns_checks": [{"host": "ubuntu.com", "resolved": False, "error": "timeout"}]}
    ssl_data = {"certificates": [{"host": "example.com", "port": 443, "status": "expired", "warning": "Expired!"}]}
    bkp_data = {"available_count": 0, "is_stale": True}

    findings = diagnosis_engine.evaluate_snapshot(sys_data, svc_data, sec_data, net_data, ssl_data, bkp_data)
    categories = {f["category"] for f in findings}
    assert {"system", "service", "security", "network", "ssl", "backup"}.issubset(categories)


def test_repair_assistant_safety_controls(tmp_path):
    db_file = tmp_path / "doctor.db"
    db.init_db(db_path=db_file)

    with pytest.raises(ValueError):
        repair_assistant.execute_repair("rm_rf_root", executed_by="admin", approved=True, db_path=db_file)

    with pytest.raises(PermissionError):
        repair_assistant.execute_repair("check_disk_space", executed_by="admin", approved=False, db_path=db_file)

    with pytest.raises(ValueError):
        repair_assistant.execute_repair(
            "restart_service", executed_by="admin", approved=True, target="malicious_unit", db_path=db_file
        )

    res = repair_assistant.execute_repair(
        "verify_permissions", executed_by="admin", approved=True, db_path=db_file
    )
    assert res["success"] is True
    history = repair_assistant.get_repair_history(db_path=db_file)
    assert len(history) == 1
    assert history[0]["action_id"] == "verify_permissions"


def test_backup_and_alerts(tmp_path):
    db_file = tmp_path / "doctor.db"
    bkp_dir = tmp_path / "backups"
    db.init_db(db_path=db_file)

    record = backup_monitor.create_config_backup(backup_dir=bkp_dir, db_path=db_file)
    verify = backup_monitor.verify_backup_integrity(record["backup_path"], expected_checksum=record["checksum"])
    assert verify["valid"] is True

    alert = alert_manager.create_alert("critical", "system", "High CPU", "CPU at 98%", db_path=db_file)
    assert alert_manager.acknowledge_alert(alert["id"], db_path=db_file) is True


def test_flask_rbac_and_endpoints(tmp_path):
    db_file = tmp_path / "web_test.db"
    flask_app = app_module.create_app({"TESTING": True, "DATABASE_PATH": db_file})
    client = flask_app.test_client()

    # Health check is public
    assert client.get("/api/health").status_code == 200

    # Protected API rejects unauthenticated
    assert client.get("/api/system").status_code == 401

    # Login as viewer: can read dashboard/APIs, blocked from admin-only repair
    client.post("/login", data={"username": config.DEFAULT_VIEWER_USER, "password": config.DEFAULT_VIEWER_PASSWORD})
    assert client.get("/api/system").status_code == 200
    assert client.post("/api/repair", json={"action_id": "verify_permissions", "approved": True}).status_code == 403
    client.get("/logout")

    # Login as admin: can execute allowlisted approved repair
    client.post("/login", data={"username": config.DEFAULT_ADMIN_USER, "password": config.DEFAULT_ADMIN_PASSWORD})
    resp = client.post("/api/repair", json={"action_id": "verify_permissions", "approved": True})
    assert resp.status_code == 200
    assert resp.get_json()["success"] is True


def test_cli_version_and_status(capsys):
    rc = doctor_cli.main(["version"])
    assert rc == 0
    captured = capsys.readouterr()
    assert config.APP_VERSION in captured.out

    rc_status = doctor_cli.main(["status"])
    assert rc_status == 0
