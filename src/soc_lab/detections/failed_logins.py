"""
Detection: Repeated failed login attempts (brute-force / password spray indicator).

Purpose:
  Multiple failed authentication attempts against the same account (or from the
  same source IP) in a short window often indicate credential guessing or
  password spraying. This is a foundational defensive detection used in almost
  every SOC.

MITRE ATT&CK: T1110 - Brute Force (sub-techniques T1110.001 Password Guessing,
  T1110.003 Password Spraying).
"""

from collections import defaultdict
from datetime import timedelta
from typing import List

from ..config import (
    FAILED_LOGIN_THRESHOLD,
    FAILED_LOGIN_WINDOW_MINUTES,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
)
from ..models import SecurityEvent, Alert
from .base import group_by_key


def detect_failed_logins(events: List[SecurityEvent]) -> List[Alert]:
    """Flag accounts or source IPs with many failed logins in a time window."""
    alerts: List[Alert] = []
    failures = [e for e in events if e.event_type == "failed_login"]
    if not failures:
        return alerts

    # --- By username ---
    by_user = group_by_key(failures, lambda e: (e.username or "unknown").lower())
    for username, user_events in by_user.items():
        user_events = sorted(user_events, key=lambda e: e.timestamp)
        for i, ev in enumerate(user_events):
            window_start = ev.timestamp - timedelta(minutes=FAILED_LOGIN_WINDOW_MINUTES)
            window_events = [
                e for e in user_events
                if window_start <= e.timestamp <= ev.timestamp
            ]
            if len(window_events) >= FAILED_LOGIN_THRESHOLD:
                # Emit once per user when threshold first reached
                src_ips = sorted({e.src_ip for e in window_events if e.src_ip})
                hosts = sorted({e.host for e in window_events})
                severity = (
                    SEVERITY_HIGH
                    if len(window_events) >= FAILED_LOGIN_THRESHOLD * 2
                    else SEVERITY_MEDIUM
                )
                alerts.append(
                    Alert(
                        rule_id="failed_logins_by_user",
                        title=f"Repeated failed logins for account '{username}'",
                        description=(
                            f"{len(window_events)} failed login attempts for user '{username}' "
                            f"within {FAILED_LOGIN_WINDOW_MINUTES} minutes. "
                            f"Source IPs: {', '.join(src_ips) or 'unknown'}. "
                            f"Hosts: {', '.join(hosts)}."
                        ),
                        severity=severity,
                        mitre_techniques=["T1110", "T1110.001"],
                        related_event_ids=[e.event_id for e in window_events],
                        username=username,
                        host=hosts[0] if hosts else None,
                        src_ip=src_ips[0] if src_ips else None,
                    )
                )
                break  # one alert per user is enough for the lab demo

    # --- By source IP (password spray style) ---
    by_ip = group_by_key(
        [e for e in failures if e.src_ip],
        lambda e: e.src_ip,
    )
    for src_ip, ip_events in by_ip.items():
        ip_events = sorted(ip_events, key=lambda e: e.timestamp)
        users_hit = { (e.username or "").lower() for e in ip_events }
        if len(ip_events) >= FAILED_LOGIN_THRESHOLD and len(users_hit) >= 2:
            alerts.append(
                Alert(
                    rule_id="failed_logins_by_ip",
                    title=f"Possible password spray from {src_ip}",
                    description=(
                        f"{len(ip_events)} failed logins from {src_ip} targeting "
                        f"{len(users_hit)} distinct accounts: {', '.join(sorted(users_hit)[:10])}."
                    ),
                    severity=SEVERITY_HIGH,
                    mitre_techniques=["T1110", "T1110.003"],
                    related_event_ids=[e.event_id for e in ip_events],
                    username=None,
                    host=None,
                    src_ip=src_ip,
                )
            )

    return alerts
