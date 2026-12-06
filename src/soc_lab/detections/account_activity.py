"""
Detection: Suspicious account activity.

Purpose:
  Account creation, enabling, password resets, and group membership changes
  can be legitimate admin work or indicators of persistence / privilege
  escalation. This rule surfaces those events so analysts can verify intent.

MITRE ATT&CK:
  T1136 - Create Account
  T1098 - Account Manipulation
  T1078 - Valid Accounts
"""

from typing import List

from ..config import SEVERITY_MEDIUM, SEVERITY_HIGH, SEVERITY_LOW
from ..models import SecurityEvent, Alert

# Event types that indicate account lifecycle / privilege changes
ACCOUNT_EVENT_TYPES = {
    "account_created": ("New account created", SEVERITY_HIGH, ["T1136"]),
    "account_enabled": ("Account enabled", SEVERITY_MEDIUM, ["T1098"]),
    "password_reset": ("Password reset", SEVERITY_MEDIUM, ["T1098"]),
    "user_added_to_group": ("User added to privileged group", SEVERITY_HIGH, ["T1098", "T1078"]),
    "privilege_use": ("Elevated privilege use (sudo/admin)", SEVERITY_LOW, ["T1078"]),
}


def detect_suspicious_account_activity(events: List[SecurityEvent]) -> List[Alert]:
    """Create alerts for account creation and manipulation events."""
    alerts: List[Alert] = []

    for ev in events:
        if ev.event_type not in ACCOUNT_EVENT_TYPES:
            continue
        title_prefix, severity, techniques = ACCOUNT_EVENT_TYPES[ev.event_type]
        alerts.append(
            Alert(
                rule_id=f"account_{ev.event_type}",
                title=f"{title_prefix}: {ev.username or 'unknown'}",
                description=(
                    f"{title_prefix} observed for '{ev.username}' on host {ev.host} "
                    f"at {ev.timestamp.strftime('%Y-%m-%d %H:%M:%S')}. "
                    f"Details: {ev.details[:200]}"
                ),
                severity=severity,
                mitre_techniques=techniques,
                related_event_ids=[ev.event_id],
                username=ev.username,
                host=ev.host,
                src_ip=ev.src_ip,
            )
        )

    return alerts
