"""Module 10: Alert and Notification Manager."""
import smtplib
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Dict, List, Optional

import config
from modules.db import db_session, rows_to_dicts, utc_now_iso


def send_email_alert(subject: str, body: str) -> bool:
    """Send an email notification if SMTP is enabled in configuration."""
    smtp_cfg = config.SMTP_CONFIG
    if not smtp_cfg["enabled"]:
        return False

    msg = EmailMessage()
    msg["Subject"] = f"[Linux Server Doctor] {subject}"
    msg["From"] = smtp_cfg["from_addr"]
    msg["To"] = smtp_cfg["to_addr"]
    msg.set_content(body)

    try:
        with smtplib.SMTP(smtp_cfg["host"], smtp_cfg["port"], timeout=10) as server:
            if smtp_cfg["use_tls"]:
                server.starttls()
            if smtp_cfg["username"]:
                server.login(smtp_cfg["username"], smtp_cfg["password"])
            server.send_message(msg)
        return True
    except (smtplib.SMTPException, OSError):
        return False


def create_alert(
    severity: str,
    category: str,
    title: str,
    message: str,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Store an alert in SQLite and optionally dispatch email notification."""
    if severity not in ("info", "warning", "critical"):
        severity = "warning"

    email_sent = False
    if severity in ("critical", "warning"):
        email_sent = send_email_alert(f"{severity.upper()}: {title}", message)

    now = utc_now_iso()
    with db_session(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO alerts (timestamp, severity, category, title, message, acknowledged, email_sent)
            VALUES (?, ?, ?, ?, ?, 0, ?)
            """,
            (now, severity, category, title, message, 1 if email_sent else 0),
        )
        alert_id = cursor.lastrowid

    return {
        "id": alert_id,
        "timestamp": now,
        "severity": severity,
        "category": category,
        "title": title,
        "message": message,
        "acknowledged": 0,
        "email_sent": 1 if email_sent else 0,
    }


def generate_alerts_from_findings(
    findings: List[Dict[str, Any]],
    db_path: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    """Create alerts for critical/warning diagnosis findings."""
    created: List[Dict[str, Any]] = []
    for item in findings:
        if item.get("severity") in ("critical", "warning"):
            created.append(
                create_alert(
                    severity=item["severity"],
                    category=item["category"],
                    title=item["title"],
                    message=item["explanation"],
                    db_path=db_path,
                )
            )
    return created


def list_alerts(limit: int = 50, unacknowledged_only: bool = False, db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Return recent alert history."""
    query = "SELECT * FROM alerts"
    if unacknowledged_only:
        query += " WHERE acknowledged = 0"
    query += " ORDER BY id DESC LIMIT ?"

    with db_session(db_path) as conn:
        rows = conn.execute(query, (limit,)).fetchall()
    return rows_to_dicts(rows)


def acknowledge_alert(alert_id: int, db_path: Optional[Path] = None) -> bool:
    """Mark an alert as acknowledged."""
    with db_session(db_path) as conn:
        cur = conn.execute("UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,))
        return cur.rowcount > 0
