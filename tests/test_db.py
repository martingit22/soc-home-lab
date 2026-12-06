"""Unit tests for database layer."""

import sys
from pathlib import Path
from datetime import datetime

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from soc_lab.db import (
    init_db,
    clear_db,
    db_session,
    insert_event,
    insert_alert,
    get_all_alerts,
    update_alert_status,
)
from soc_lab.config import STATUS_CONFIRMED

TEST_DB = Path("/tmp/soc_lab_test.db")


def setup_function():
    clear_db(TEST_DB)


def teardown_function():
    if TEST_DB.exists():
        TEST_DB.unlink()


def test_insert_and_query_alert():
    init_db(TEST_DB)
    with db_session(TEST_DB) as conn:
        aid = insert_alert(
            conn,
            {
                "rule_id": "test_rule",
                "title": "Test alert",
                "description": "desc",
                "severity": "high",
                "mitre_techniques": "T1110",
                "related_event_ids": "e1,e2",
                "username": "admin",
                "status": "new",
            },
        )
        assert aid > 0
        alerts = get_all_alerts(conn)
        assert len(alerts) == 1
        assert alerts[0]["title"] == "Test alert"


def test_update_status():
    init_db(TEST_DB)
    with db_session(TEST_DB) as conn:
        aid = insert_alert(
            conn,
            {
                "rule_id": "test_rule",
                "title": "Test",
                "description": "d",
                "severity": "medium",
                "mitre_techniques": "",
                "related_event_ids": "",
            },
        )
        update_alert_status(conn, aid, STATUS_CONFIRMED, "Confirmed after review")
        alerts = get_all_alerts(conn, status=STATUS_CONFIRMED)
        assert len(alerts) == 1
        assert "Confirmed" in alerts[0]["analyst_notes"]
