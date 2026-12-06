"""Orchestration: parse logs → store events → run detections → store alerts."""

from pathlib import Path
from typing import List, Optional

from .config import SAMPLE_LOGS_DIR, DB_PATH
from .db import init_db, clear_db, db_session, insert_event, insert_alert, get_all_events
from .parsers import parse_windows_log, parse_linux_log
from .detections import ALL_RULES
from .models import SecurityEvent, Alert


def load_sample_logs(
    windows_path: Optional[Path] = None,
    linux_path: Optional[Path] = None,
) -> List[SecurityEvent]:
    """Parse sample Windows + Linux logs into a combined event list."""
    events: List[SecurityEvent] = []
    win = windows_path or (SAMPLE_LOGS_DIR / "windows_security.csv")
    lin = linux_path or (SAMPLE_LOGS_DIR / "linux_auth.log")

    if win.exists():
        events.extend(parse_windows_log(win))
    if lin.exists():
        events.extend(parse_linux_log(lin))

    events.sort(key=lambda e: e.timestamp)
    return events


def run_detections(events: List[SecurityEvent]) -> List[Alert]:
    """Run all detection rules and return combined alerts."""
    alerts: List[Alert] = []
    for rule in ALL_RULES:
        alerts.extend(rule(events))
    return alerts


def ingest_and_detect(
    reset: bool = True,
    windows_path: Optional[Path] = None,
    linux_path: Optional[Path] = None,
) -> dict:
    """
    Full pipeline: init DB, load sample logs, store events, run detections, store alerts.
    Returns summary counts.
    """
    if reset:
        clear_db(DB_PATH)
    else:
        init_db(DB_PATH)

    events = load_sample_logs(windows_path, linux_path)
    alerts = run_detections(events)

    with db_session(DB_PATH) as conn:
        for ev in events:
            insert_event(conn, ev.to_dict())
        for al in alerts:
            insert_alert(conn, al.to_dict())

    return {
        "events_loaded": len(events),
        "alerts_generated": len(alerts),
        "by_severity": _count_severity(alerts),
        "by_rule": _count_rule(alerts),
    }


def _count_severity(alerts: List[Alert]) -> dict:
    from collections import Counter
    return dict(Counter(a.severity for a in alerts))


def _count_rule(alerts: List[Alert]) -> dict:
    from collections import Counter
    return dict(Counter(a.rule_id for a in alerts))
