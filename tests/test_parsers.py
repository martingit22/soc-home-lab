"""Unit tests for log parsers."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from soc_lab.parsers.windows import parse_windows_log
from soc_lab.parsers.linux import parse_linux_log

SAMPLE = ROOT / "data" / "sample_logs"


def test_windows_parser_loads_events():
    events = parse_windows_log(SAMPLE / "windows_security.csv")
    assert len(events) > 0
    assert any(e.event_type == "failed_login" for e in events)
    assert any(e.event_type == "successful_login" for e in events)
    assert any(e.source == "windows" for e in events)


def test_windows_failed_and_success():
    events = parse_windows_log(SAMPLE / "windows_security.csv")
    fails = [e for e in events if e.event_type == "failed_login"]
    oks = [e for e in events if e.event_type == "successful_login"]
    assert len(fails) >= 5
    assert len(oks) >= 3
    assert all(e.username for e in fails)


def test_linux_parser_loads_events():
    events = parse_linux_log(SAMPLE / "linux_auth.log")
    assert len(events) > 0
    assert any(e.event_type == "failed_login" for e in events)
    assert any(e.event_type == "successful_login" for e in events)
    assert any(e.event_type == "account_created" for e in events)


def test_linux_extracts_ip_and_user():
    events = parse_linux_log(SAMPLE / "linux_auth.log")
    fails = [e for e in events if e.event_type == "failed_login"]
    assert any(e.src_ip and e.src_ip.startswith("203.") for e in fails)
    assert any(e.username == "admin" for e in fails)
