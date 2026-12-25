"""SQLite database helper for ScamShield AI.

Stores privacy-safe scan summaries (type, masked preview, risk score,
risk category, indicator count, language, and timestamp).
All queries use parameterized placeholders (?) to prevent SQL injection.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
import os
import re
import sqlite3
from typing import Any, Dict, Generator, List, Optional

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_DB_PATH = os.path.join(BASE_DIR, "database", "scamshield.db")


def get_db_path() -> str:
    """Return the active SQLite database path (overridable via env var for tests)."""
    return os.environ.get("SCAMSHIELD_DB_PATH", DEFAULT_DB_PATH)


@contextmanager
def get_connection(db_path: Optional[str] = None) -> Generator[sqlite3.Connection, None, None]:
    """Yield a SQLite connection and always close it cleanly on exit."""
    target = db_path or get_db_path()
    os.makedirs(os.path.dirname(target), exist_ok=True)
    conn = sqlite3.connect(target)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Optional[str] = None) -> None:
    """Create the scan_history table if it does not already exist."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_type TEXT NOT NULL,
                channel TEXT NOT NULL DEFAULT 'general',
                preview TEXT NOT NULL,
                risk_score INTEGER NOT NULL CHECK(risk_score >= 0 AND risk_score <= 100),
                risk_level TEXT NOT NULL CHECK(risk_level IN ('LOW', 'MEDIUM', 'HIGH')),
                indicator_count INTEGER NOT NULL DEFAULT 0,
                top_indicators TEXT NOT NULL DEFAULT '',
                language TEXT NOT NULL DEFAULT 'en',
                sensitive_masked INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


def mask_sensitive_data(text: str) -> tuple[str, bool]:
    """Redact potential OTPs, card numbers, emails, phone numbers, and PINs.

    Ensures we do not unnecessarily persist personal or sensitive credentials
    in scan history.
    """
    masked = False
    cleaned = text

    # Mask long digit sequences (e.g., card numbers, bank account numbers, phone numbers)
    def _mask_digits(match: re.Match) -> str:
        nonlocal masked
        raw = match.group(0)
        digits = re.sub(r"\D", "", raw)
        if len(digits) >= 9:
            masked = True
            return f"[REDACTED-{len(digits)}-DIGITS]"
        return raw

    cleaned = re.sub(r"\b(?:\d[ -]?){9,18}\d\b", _mask_digits, cleaned)

    # Mask 4-8 digit OTP/PIN/code values near sensitive keywords
    def _mask_code(match: re.Match) -> str:
        nonlocal masked
        masked = True
        return f"{match.group(1)}[REDACTED]"

    cleaned = re.sub(
        r"(?i)\b((?:otp|pin|cvv|code|password|passcode|pwd)\s*(?:is|:|=|-)?\s*)([A-Za-z0-9@#\$%&*!]{3,16})",
        _mask_code,
        cleaned,
    )

    # Mask email addresses
    def _mask_email(match: re.Match) -> str:
        nonlocal masked
        masked = True
        return "[REDACTED-EMAIL]"

    cleaned = re.sub(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", _mask_email, cleaned)

    return cleaned, masked


def build_safe_preview(raw_text: str, scan_type: str, max_length: int = 110) -> tuple[str, bool]:
    """Return a short, redacted preview safe for storing in SQLite."""
    single_line = " ".join(raw_text.strip().split())
    if scan_type == "url":
        # Strip embedded credentials from URLs before storing
        sanitized = re.sub(r"(https?://)[^/@\s]+@", r"\1[REDACTED]@", single_line, flags=re.IGNORECASE)
        masked = sanitized != single_line
        sanitized, extra_masked = mask_sensitive_data(sanitized)
        masked = masked or extra_masked
    else:
        sanitized, masked = mask_sensitive_data(single_line)

    if len(sanitized) > max_length:
        sanitized = sanitized[: max_length - 3].rstrip() + "..."

    return sanitized, masked


def save_scan(
    scan_type: str,
    channel: str,
    raw_input: str,
    risk_score: int,
    risk_level: str,
    indicator_codes: List[str],
    language: str = "en",
    db_path: Optional[str] = None,
) -> int:
    """Save a privacy-safe scan record and return its inserted ID."""
    init_db(db_path)

    allowed_type = scan_type if scan_type in ("message", "url") else "message"
    allowed_level = risk_level.upper() if risk_level.upper() in ("LOW", "MEDIUM", "HIGH") else "LOW"
    allowed_lang = language if language in ("en", "kn", "hi") else "en"
    clamped_score = max(0, min(100, int(risk_score)))
    clean_channel = re.sub(r"[^a-zA-Z0-9_-]", "", channel or "general")[:24] or "general"

    preview, was_masked = build_safe_preview(raw_input, allowed_type)
    top_codes = ",".join(indicator_codes[:5])
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scan_history (
                scan_type, channel, preview, risk_score, risk_level,
                indicator_count, top_indicators, language, sensitive_masked, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                allowed_type,
                clean_channel,
                preview,
                clamped_score,
                allowed_level,
                len(indicator_codes),
                top_codes,
                allowed_lang,
                1 if was_masked else 0,
                timestamp,
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)


def get_history(
    limit: int = 50,
    scan_type: Optional[str] = None,
    risk_level: Optional[str] = None,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Fetch scan history records with optional parameterized filters."""
    init_db(db_path)
    clauses: List[str] = []
    params: List[Any] = []

    if scan_type in ("message", "url"):
        clauses.append("scan_type = ?")
        params.append(scan_type)

    if risk_level and risk_level.upper() in ("LOW", "MEDIUM", "HIGH"):
        clauses.append("risk_level = ?")
        params.append(risk_level.upper())

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    safe_limit = max(1, min(200, int(limit)))
    params.append(safe_limit)

    query = f"""
        SELECT id, scan_type, channel, preview, risk_score, risk_level,
               indicator_count, top_indicators, language, sensitive_masked, created_at
        FROM scan_history
        {where_sql}
        ORDER BY id DESC
        LIMIT ?
    """

    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()

    return [
        {
            "id": row["id"],
            "scan_type": row["scan_type"],
            "channel": row["channel"],
            "preview": row["preview"],
            "risk_score": row["risk_score"],
            "risk_level": row["risk_level"],
            "indicator_count": row["indicator_count"],
            "top_indicators": [c for c in row["top_indicators"].split(",") if c],
            "language": row["language"],
            "sensitive_masked": bool(row["sensitive_masked"]),
            "created_at": row["created_at"],
        }
        for row in rows
    ]


def delete_scan(scan_id: int, db_path: Optional[str] = None) -> bool:
    """Delete a single scan history entry by ID."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.execute("DELETE FROM scan_history WHERE id = ?", (int(scan_id),))
        conn.commit()
        return cursor.rowcount > 0


def clear_history(db_path: Optional[str] = None) -> int:
    """Delete all scan history entries and return count deleted."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.execute("DELETE FROM scan_history")
        conn.commit()
        return int(cursor.rowcount)


def get_stats(db_path: Optional[str] = None) -> Dict[str, int]:
    """Return aggregate counts from scan history for dashboard cards."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        total = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
        high = conn.execute(
            "SELECT COUNT(*) FROM scan_history WHERE risk_level = 'HIGH'"
        ).fetchone()[0]
        medium = conn.execute(
            "SELECT COUNT(*) FROM scan_history WHERE risk_level = 'MEDIUM'"
        ).fetchone()[0]
        low = conn.execute(
            "SELECT COUNT(*) FROM scan_history WHERE risk_level = 'LOW'"
        ).fetchone()[0]
        msg_count = conn.execute(
            "SELECT COUNT(*) FROM scan_history WHERE scan_type = 'message'"
        ).fetchone()[0]
        url_count = conn.execute(
            "SELECT COUNT(*) FROM scan_history WHERE scan_type = 'url'"
        ).fetchone()[0]

    return {
        "total_scans": int(total),
        "high_risk": int(high),
        "medium_risk": int(medium),
        "low_risk": int(low),
        "message_scans": int(msg_count),
        "url_scans": int(url_count),
    }
