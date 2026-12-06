"""
Detection: Unusual login activity.

Purpose:
  Successful logins outside normal business hours, logins from unexpected
  source IPs after recent failures, or first-time source IPs can indicate
  compromised credentials or unauthorized access. This rule helps analysts
  prioritize high-risk authentication events.

MITRE ATT&CK: T1078 - Valid Accounts; T1021 - Remote Services (when remote).
"""

from datetime import timedelta
from typing import List, Set

from ..config import (
    OFF_HOURS_START,
    OFF_HOURS_END,
    SUCCESS_AFTER_FAILURES_MIN,
    SEVERITY_MEDIUM,
    SEVERITY_HIGH,
)
from ..models import SecurityEvent, Alert
from .base import group_by_key


def _is_off_hours(ts) -> bool:
    hour = ts.hour
    if OFF_HOURS_START > OFF_HOURS_END:  # e.g. 22 → 6
        return hour >= OFF_HOURS_START or hour < OFF_HOURS_END
    return OFF_HOURS_START <= hour < OFF_HOURS_END


def detect_unusual_logins(events: List[SecurityEvent]) -> List[Alert]:
    """Flag off-hours successes and success-after-failures patterns."""
    alerts: List[Alert] = []
    successes = [e for e in events if e.event_type == "successful_login"]
    failures = [e for e in events if e.event_type == "failed_login"]

    # Off-hours successful logins
    for ev in successes:
        if _is_off_hours(ev.timestamp):
            alerts.append(
                Alert(
                    rule_id="off_hours_login",
                    title=f"Off-hours successful login: {ev.username}",
                    description=(
                        f"User '{ev.username}' successfully logged in at "
                        f"{ev.timestamp.strftime('%Y-%m-%d %H:%M:%S')} (off-hours) "
                        f"from {ev.src_ip or 'unknown'} on host {ev.host}."
                    ),
                    severity=SEVERITY_MEDIUM,
                    mitre_techniques=["T1078"],
                    related_event_ids=[ev.event_id],
                    username=ev.username,
                    host=ev.host,
                    src_ip=ev.src_ip,
                )
            )

    # Success shortly after multiple failures (possible brute-force success)
    by_user = group_by_key(events, lambda e: (e.username or "unknown").lower())
    for username, user_events in by_user.items():
        user_events = sorted(user_events, key=lambda e: e.timestamp)
        for i, ev in enumerate(user_events):
            if ev.event_type != "successful_login":
                continue
            window_start = ev.timestamp - timedelta(minutes=30)
            prior_fails = [
                e for e in user_events
                if e.event_type == "failed_login"
                and window_start <= e.timestamp < ev.timestamp
            ]
            if len(prior_fails) >= SUCCESS_AFTER_FAILURES_MIN:
                alerts.append(
                    Alert(
                        rule_id="success_after_failures",
                        title=f"Successful login after multiple failures: {username}",
                        description=(
                            f"User '{username}' had {len(prior_fails)} failed attempts "
                            f"in the 30 minutes before a successful login at "
                            f"{ev.timestamp.strftime('%Y-%m-%d %H:%M:%S')} "
                            f"from {ev.src_ip or 'unknown'}."
                        ),
                        severity=SEVERITY_HIGH,
                        mitre_techniques=["T1110", "T1078"],
                        related_event_ids=[e.event_id for e in prior_fails] + [ev.event_id],
                        username=username,
                        host=ev.host,
                        src_ip=ev.src_ip,
                    )
                )

    return alerts
