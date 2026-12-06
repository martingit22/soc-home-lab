"""SQLite database helpers for events and alerts."""

import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import List, Optional, Dict, Any

from .config import DB_PATH, STATUS_NEW


SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE NOT NULL,
    timestamp TEXT NOT NULL,
    source TEXT NOT NULL,
    host TEXT NOT NULL,
    event_type TEXT NOT NULL,
    username TEXT,
    src_ip TEXT,
    details TEXT,
    raw TEXT,
    extra TEXT
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    mitre_techniques TEXT,
    related_event_ids TEXT,
    username TEXT,
    host TEXT,
    src_ip TEXT,
    status TEXT NOT NULL DEFAULT 'new',
    analyst_notes TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
"""


def get_connection(db_path: Path = DB_PATH) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def db_session(db_path: Path = DB_PATH):
    conn = get_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path = DB_PATH) -> None:
    """Create tables if they do not exist."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = get_connection(db_path)
    try:
        for stmt in SCHEMA.split(";"):
            s = stmt.strip()
            if s:
                conn.execute(s)
                conn.commit()
    finally:
        conn.close()


def clear_db(db_path: Path = DB_PATH) -> None:
    """Drop and recreate tables (useful for demos/tests)."""
    # Remove file entirely for a clean slate (avoids journal/lock issues)
    if db_path.exists():
        db_path.unlink()
    for suffix in ("-wal", "-shm", "-journal"):
        side = Path(str(db_path) + suffix)
        if side.exists():
            side.unlink()
    init_db(db_path)


def insert_event(conn: sqlite3.Connection, event: Dict[str, Any]) -> int:
    """Insert a normalized event. Returns row id. Ignores duplicates by event_id."""
    cur = conn.execute(
        """
        INSERT OR IGNORE INTO events
        (event_id, timestamp, source, host, event_type, username, src_ip, details, raw, extra)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event["event_id"],
            event["timestamp"],
            event["source"],
            event["host"],
            event["event_type"],
            event.get("username"),
            event.get("src_ip"),
            event.get("details", ""),
            event.get("raw", ""),
            str(event.get("extra", {})),
        ),
    )
    return cur.lastrowid


def insert_alert(conn: sqlite3.Connection, alert: Dict[str, Any]) -> int:
    now = datetime.utcnow().isoformat()
    cur = conn.execute(
        """
        INSERT INTO alerts
        (rule_id, title, description, severity, mitre_techniques, related_event_ids,
         username, host, src_ip, status, analyst_notes, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            alert["rule_id"],
            alert["title"],
            alert["description"],
            alert["severity"],
            alert.get("mitre_techniques", ""),
            alert.get("related_event_ids", ""),
            alert.get("username"),
            alert.get("host"),
            alert.get("src_ip"),
            alert.get("status", STATUS_NEW),
            alert.get("analyst_notes", ""),
            alert.get("created_at") or now,
            now,
        ),
    )
    return cur.lastrowid


def get_all_events(conn: sqlite3.Connection) -> List[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM events ORDER BY timestamp ASC"
    ).fetchall()


def get_events_by_ids(conn: sqlite3.Connection, event_ids: List[str]) -> List[sqlite3.Row]:
    if not event_ids:
        return []
    placeholders = ",".join("?" * len(event_ids))
    return conn.execute(
        f"SELECT * FROM events WHERE event_id IN ({placeholders}) ORDER BY timestamp ASC",
        event_ids,
    ).fetchall()


def get_all_alerts(
    conn: sqlite3.Connection,
    status: Optional[str] = None,
    severity: Optional[str] = None,
) -> List[sqlite3.Row]:
    query = "SELECT * FROM alerts WHERE 1=1"
    params: List[Any] = []
    if status:
        query += " AND status = ?"
        params.append(status)
    if severity:
        query += " AND severity = ?"
        params.append(severity)
    query += " ORDER BY created_at DESC"
    return conn.execute(query, params).fetchall()


def get_alert_by_id(conn: sqlite3.Connection, alert_id: int) -> Optional[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM alerts WHERE id = ?", (alert_id,)
    ).fetchone()


def update_alert_status(
    conn: sqlite3.Connection,
    alert_id: int,
    status: str,
    notes: str = "",
) -> None:
    now = datetime.utcnow().isoformat()
    conn.execute(
        """
        UPDATE alerts
        SET status = ?, analyst_notes = ?, updated_at = ?
        WHERE id = ?
        """,
        (status, notes, now, alert_id),
    )


def count_alerts_by_status(conn: sqlite3.Connection) -> Dict[str, int]:
    rows = conn.execute(
        "SELECT status, COUNT(*) as cnt FROM alerts GROUP BY status"
    ).fetchall()
    return {r["status"]: r["cnt"] for r in rows}


def count_alerts_by_severity(conn: sqlite3.Connection) -> Dict[str, int]:
    rows = conn.execute(
        "SELECT severity, COUNT(*) as cnt FROM alerts GROUP BY severity"
    ).fetchall()
    return {r["severity"]: r["cnt"] for r in rows}
