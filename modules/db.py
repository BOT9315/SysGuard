"""SQLite database initialization and query helpers."""
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from werkzeug.security import generate_password_hash

import config


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def get_connection(db_path: Optional[Path] = None) -> sqlite3.Connection:
    """Open a SQLite connection with Row factory enabled."""
    target = Path(db_path or config.DATABASE_PATH)
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


@contextmanager
def db_session(db_path: Optional[Path] = None):
    """Context manager that commits on success and rolls back on error."""
    conn = get_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('admin', 'viewer')),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS metrics_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    cpu_percent REAL NOT NULL,
    ram_percent REAL NOT NULL,
    disk_percent REAL NOT NULL,
    swap_percent REAL NOT NULL,
    load_1m REAL NOT NULL,
    net_sent_bytes INTEGER NOT NULL,
    net_recv_bytes INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS service_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    service_name TEXT NOT NULL,
    status TEXT NOT NULL,
    active_state TEXT NOT NULL,
    details TEXT
);

CREATE TABLE IF NOT EXISTS diagnosis_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('info', 'warning', 'critical')),
    title TEXT NOT NULL,
    explanation TEXT NOT NULL,
    possible_causes TEXT NOT NULL,
    recommended_commands TEXT NOT NULL,
    repair_action_id TEXT,
    status TEXT NOT NULL DEFAULT 'open'
);

CREATE TABLE IF NOT EXISTS repair_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    action_id TEXT NOT NULL,
    target TEXT,
    executed_by TEXT NOT NULL,
    approved INTEGER NOT NULL CHECK(approved IN (0, 1)),
    success INTEGER NOT NULL CHECK(success IN (0, 1)),
    output TEXT NOT NULL,
    verification_result TEXT NOT NULL,
    rollback_instructions TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('info', 'warning', 'critical')),
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    email_sent INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS backup_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    backup_name TEXT NOT NULL,
    backup_path TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    checksum TEXT NOT NULL,
    status TEXT NOT NULL,
    details TEXT
);
"""


def init_db(db_path: Optional[Path] = None) -> None:
    """Create schema tables and seed default admin/viewer accounts if missing."""
    with db_session(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
        existing = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"]
        if existing == 0:
            now = utc_now_iso()
            conn.execute(
                "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                (
                    config.DEFAULT_ADMIN_USER,
                    generate_password_hash(config.DEFAULT_ADMIN_PASSWORD),
                    "admin",
                    now,
                ),
            )
            conn.execute(
                "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                (
                    config.DEFAULT_VIEWER_USER,
                    generate_password_hash(config.DEFAULT_VIEWER_PASSWORD),
                    "viewer",
                    now,
                ),
            )


def rows_to_dicts(rows: List[sqlite3.Row]) -> List[Dict[str, Any]]:
    """Convert SQLite rows into plain dictionaries."""
    return [dict(row) for row in rows]


def record_metrics(metrics: Dict[str, Any], db_path: Optional[Path] = None) -> None:
    """Persist a snapshot of CPU, RAM, disk, swap, load, and network bytes."""
    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO metrics_history (
                timestamp, cpu_percent, ram_percent, disk_percent,
                swap_percent, load_1m, net_sent_bytes, net_recv_bytes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                utc_now_iso(),
                float(metrics.get("cpu_percent", 0.0)),
                float(metrics.get("ram_percent", 0.0)),
                float(metrics.get("disk_percent", 0.0)),
                float(metrics.get("swap_percent", 0.0)),
                float(metrics.get("load_1m", 0.0)),
                int(metrics.get("net_sent_bytes", 0)),
                int(metrics.get("net_recv_bytes", 0)),
            ),
        )


def get_recent_metrics(limit: int = 30, db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Return recent metrics ordered chronologically."""
    with db_session(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM metrics_history ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return list(reversed(rows_to_dicts(rows)))


def record_diagnosis(findings: List[Dict[str, Any]], db_path: Optional[Path] = None) -> None:
    """Insert newly detected diagnosis findings."""
    if not findings:
        return
    now = utc_now_iso()
    with db_session(db_path) as conn:
        for item in findings:
            conn.execute(
                """
                INSERT INTO diagnosis_records (
                    timestamp, category, severity, title, explanation,
                    possible_causes, recommended_commands, repair_action_id, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open')
                """,
                (
                    now,
                    item["category"],
                    item["severity"],
                    item["title"],
                    item["explanation"],
                    json.dumps(item.get("possible_causes", [])),
                    json.dumps(item.get("recommended_commands", [])),
                    item.get("repair_action_id"),
                ),
            )
