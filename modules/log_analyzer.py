"""Module 3: Linux Log Analyzer with sensitive-data redaction."""
import re
import shutil
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

import config

REDACTION_PATTERNS = [
    (re.compile(r"(?i)(password|passwd|token|secret|api[_-]?key)\s*[:=]\s*\S+"), r"\1=[REDACTED]"),
    (re.compile(r"(?i)Authorization:\s*Bearer\s+\S+"), "Authorization: Bearer [REDACTED]"),
]

ERROR_KEYWORDS = ("error", "fail", "failed", "critical", "fatal", "panic", "segfault", "denied", "refused")


def sanitize_log_line(line: str) -> str:
    """Mask sensitive credentials or tokens before displaying log snippets."""
    cleaned = line.strip()
    for pattern, replacement in REDACTION_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned[:300]


def _read_tail(path: str, max_lines: int = 200) -> Dict[str, Any]:
    """Read the last N lines of a log file safely without raising on missing/denied files."""
    target = Path(path)
    if not target.exists():
        return {"available": False, "error": "File not found", "lines": []}
    try:
        with target.open("r", encoding="utf-8", errors="replace") as handle:
            lines = handle.readlines()[-max_lines:]
        return {"available": True, "error": None, "lines": [sanitize_log_line(l) for l in lines]}
    except PermissionError:
        return {
            "available": False,
            "error": f"Permission denied reading {path}. Add user to 'adm' group or grant read ACL.",
            "lines": [],
        }
    except OSError as exc:
        return {"available": False, "error": str(exc), "lines": []}


def read_systemd_journal(max_lines: int = 100) -> Dict[str, Any]:
    """Read recent error-priority entries from systemd journal if journalctl exists."""
    if shutil.which("journalctl") is None:
        return {"available": False, "error": "journalctl not available on this OS", "lines": []}
    try:
        res = subprocess.run(
            ["journalctl", "-p", "err", "-n", str(max_lines), "--no-pager", "-o", "short-iso"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if res.returncode != 0:
            return {"available": False, "error": res.stderr.strip() or "journalctl failed", "lines": []}
        lines = [sanitize_log_line(line) for line in res.stdout.splitlines() if line.strip()]
        return {"available": True, "error": None, "lines": lines}
    except (subprocess.SubprocessError, OSError) as exc:
        return {"available": False, "error": str(exc), "lines": []}


def _categorize_line(source: str, line: str) -> str:
    """Assign a high-level error category for reporting."""
    low = line.lower()
    if "ssh" in low or "auth" in source or "invalid user" in low or "authentication failure" in low:
        return "authentication"
    if "nginx" in source or "http" in low or "upstream" in low:
        return "web_server"
    if "oom" in low or "memory" in low or "disk" in low or "i/o error" in low:
        return "resource"
    if "network" in low or "timeout" in low or "dns" in low or "connection refused" in low:
        return "network"
    return "system"


def analyze_logs(log_paths: Dict[str, str] = None, max_lines: int = 200) -> Dict[str, Any]:
    """Inspect configured system/web logs and systemd journal to summarize errors."""
    targets = log_paths or config.LOG_PATHS
    sources_status: Dict[str, Any] = {}
    category_counts: Counter = Counter()
    pattern_counts: Counter = Counter()
    failed_logins = 0
    sample_errors: List[Dict[str, str]] = []

    all_sources: Dict[str, Dict[str, Any]] = {
        name: _read_tail(path, max_lines=max_lines) for name, path in targets.items()
    }
    all_sources["systemd_journal"] = read_systemd_journal(max_lines=max_lines)

    for source_name, data in all_sources.items():
        sources_status[source_name] = {
            "available": data["available"],
            "error": data["error"],
            "lines_scanned": len(data["lines"]),
        }
        for line in data["lines"]:
            low = line.lower()
            if "failed password" in low or "authentication failure" in low or "invalid user" in low:
                failed_logins += 1
            if any(kw in low for kw in ERROR_KEYWORDS):
                category = _categorize_line(source_name, line)
                category_counts[category] += 1
                normalized = re.sub(r"\b\d+\b", "<N>", line)[:110]
                pattern_counts[normalized] += 1
                if len(sample_errors) < 20:
                    sample_errors.append(
                        {"source": source_name, "category": category, "message": line}
                    )

    repeated_errors = [
        {"pattern": pattern, "count": count}
        for pattern, count in pattern_counts.most_common(10)
        if count >= 2
    ]

    return {
        "sources": sources_status,
        "total_errors": sum(category_counts.values()),
        "failed_login_events": failed_logins,
        "categories": dict(category_counts),
        "repeated_errors": repeated_errors,
        "recent_errors": sample_errors,
    }
