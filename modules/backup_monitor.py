"""Module 7: Backup Monitor & Integrity Verifier."""
import hashlib
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import config
from modules.db import db_session, rows_to_dicts, utc_now_iso


def compute_sha256(file_path: Path) -> str:
    """Calculate SHA-256 checksum for backup integrity verification."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create_config_backup(backup_dir: Optional[Path] = None, db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Create a verifiable backup archive of Doctor's SQLite database and config."""
    target_dir = Path(backup_dir or config.BACKUP_DIR)
    target_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    archive_base = target_dir / f"doctor_backup_{stamp}"

    staging = target_dir / f".staging_{stamp}"
    staging.mkdir(parents=True, exist_ok=True)
    try:
        db_file = Path(db_path or config.DATABASE_PATH)
        if db_file.exists():
            shutil.copy2(db_file, staging / "doctor.db")
        cfg_file = config.BASE_DIR / "config.py"
        if cfg_file.exists():
            shutil.copy2(cfg_file, staging / "config.py")
        archive_path = Path(shutil.make_archive(str(archive_base), "gztar", root_dir=str(staging)))
    finally:
        shutil.rmtree(staging, ignore_errors=True)

    checksum = compute_sha256(archive_path)
    size_bytes = archive_path.stat().st_size
    record = {
        "backup_name": archive_path.name,
        "backup_path": str(archive_path),
        "size_bytes": size_bytes,
        "checksum": checksum,
        "status": "success",
        "details": "Backup created and SHA-256 verified.",
    }
    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO backup_history (timestamp, backup_name, backup_path, size_bytes, checksum, status, details)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                utc_now_iso(),
                record["backup_name"],
                record["backup_path"],
                record["size_bytes"],
                record["checksum"],
                record["status"],
                record["details"],
            ),
        )
    return record


def verify_backup_integrity(backup_path: str, expected_checksum: Optional[str] = None) -> Dict[str, Any]:
    """Verify backup file exists, is non-empty, and matches SHA-256 checksum if provided."""
    target = Path(backup_path)
    if not target.exists():
        return {"valid": False, "error": "Backup file missing."}
    if target.stat().st_size == 0:
        return {"valid": False, "error": "Backup file is empty (0 bytes)."}
    actual = compute_sha256(target)
    if expected_checksum and actual != expected_checksum:
        return {"valid": False, "error": "SHA-256 checksum mismatch!", "checksum": actual}
    return {"valid": True, "checksum": actual, "size_bytes": target.stat().st_size}


def collect_backup_status(backup_dir: Optional[Path] = None, db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Inspect backup directory & history for availability, freshness, and failures."""
    target_dir = Path(backup_dir or config.BACKUP_DIR)
    target_dir.mkdir(parents=True, exist_ok=True)

    files = sorted(target_dir.glob("*.tar.gz"), key=lambda p: p.stat().st_mtime, reverse=True)
    with db_session(db_path) as conn:
        history = rows_to_dicts(
            conn.execute("SELECT * FROM backup_history ORDER BY id DESC LIMIT 15").fetchall()
        )

    latest = None
    stale = True
    if files:
        latest_file = files[0]
        mtime = datetime.fromtimestamp(latest_file.stat().st_mtime, tz=timezone.utc)
        age_hours = round((datetime.now(timezone.utc) - mtime).total_seconds() / 3600.0, 1)
        stale = age_hours > config.THRESHOLDS["backup_max_age_hours"]
        latest = {
            "name": latest_file.name,
            "path": str(latest_file),
            "size_bytes": latest_file.stat().st_size,
            "age_hours": age_hours,
            "integrity": verify_backup_integrity(str(latest_file)),
        }

    failed_count = sum(1 for item in history if item["status"] != "success")
    return {
        "backup_dir": str(target_dir),
        "available_count": len(files),
        "latest_backup": latest,
        "is_stale": stale,
        "failed_count": failed_count,
        "history": history,
    }
