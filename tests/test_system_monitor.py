"""Tests for System Health Monitor and SQLite metric history."""
from modules import db, system_monitor


def test_collect_system_metrics_shape():
    metrics = system_monitor.collect_system_metrics()
    expected_keys = {
        "hostname",
        "os",
        "cpu_percent",
        "cpu_cores",
        "ram_percent",
        "ram_used_gb",
        "ram_total_gb",
        "swap_percent",
        "disk_percent",
        "disk_free_gb",
        "load_1m",
        "uptime_seconds",
        "uptime_human",
        "process_count",
        "top_processes",
    }
    assert expected_keys.issubset(metrics.keys())
    assert 0.0 <= metrics["cpu_percent"] <= 100.0
    assert 0.0 <= metrics["ram_percent"] <= 100.0
    assert metrics["cpu_cores"] >= 1


def test_record_and_query_metrics(tmp_path):
    db_file = tmp_path / "doctor_test.db"
    db.init_db(db_path=db_file)
    metrics = system_monitor.collect_system_metrics()
    db.record_metrics(metrics, db_path=db_file)

    history = db.get_recent_metrics(limit=10, db_path=db_file)
    assert len(history) == 1
    assert history[0]["cpu_percent"] == float(metrics["cpu_percent"])
