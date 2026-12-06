"""Unit tests for detection rules."""

import sys
from pathlib import Path
from datetime import datetime, timedelta

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from soc_lab.models import SecurityEvent
from soc_lab.detections.failed_logins import detect_failed_logins
from soc_lab.detections.unusual_logins import detect_unusual_logins
from soc_lab.detections.account_activity import detect_suspicious_account_activity
from soc_lab.engine import load_sample_logs, run_detections


def _fail(user, ip, host, minutes_ago, idx):
    return SecurityEvent(
        event_id=f"t-fail-{idx}",
        timestamp=datetime(2026, 12, 5, 10, 0, 0) + timedelta(minutes=minutes_ago),
        source="test",
        host=host,
        event_type="failed_login",
        username=user,
        src_ip=ip,
        details="test fail",
    )


def test_failed_logins_triggers_on_threshold():
    events = [_fail("admin", "1.2.3.4", "dc01", i, i) for i in range(6)]
    alerts = detect_failed_logins(events)
    assert len(alerts) >= 1
    assert any("admin" in a.title for a in alerts)
    assert any("T1110" in a.mitre_techniques for a in alerts)


def test_failed_logins_no_alert_below_threshold():
    events = [_fail("admin", "1.2.3.4", "dc01", i, i) for i in range(2)]
    alerts = detect_failed_logins(events)
    assert len(alerts) == 0


def test_password_spray_by_ip():
    events = [
        _fail("alice", "9.9.9.9", "dc01", 0, 0),
        _fail("bob", "9.9.9.9", "dc01", 1, 1),
        _fail("charlie", "9.9.9.9", "dc01", 2, 2),
        _fail("dave", "9.9.9.9", "dc01", 3, 3),
        _fail("eve", "9.9.9.9", "dc01", 4, 4),
    ]
    alerts = detect_failed_logins(events)
    assert any(a.rule_id == "failed_logins_by_ip" for a in alerts)


def test_account_created_alert():
    ev = SecurityEvent(
        event_id="t-ac-1",
        timestamp=datetime(2026, 12, 5, 12, 0, 0),
        source="linux",
        host="web",
        event_type="account_created",
        username="svc_temp",
        details="new user",
    )
    alerts = detect_suspicious_account_activity([ev])
    assert len(alerts) == 1
    assert "T1136" in alerts[0].mitre_techniques


def test_sample_data_produces_alerts():
    events = load_sample_logs()
    assert len(events) > 10
    alerts = run_detections(events)
    assert len(alerts) >= 3
    rules = {a.rule_id for a in alerts}
    assert any("failed" in r for r in rules)
