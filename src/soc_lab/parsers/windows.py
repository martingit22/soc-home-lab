"""Parse synthetic Windows Security event CSV logs into normalized events.

Expected columns:
  TimeGenerated, EventID, Computer, AccountName, IpAddress, Message, Status
"""

import csv
from datetime import datetime
from pathlib import Path
from typing import List

from ..models import SecurityEvent

# Common Windows Security Event IDs we care about
EVENT_MAP = {
    "4625": "failed_login",
    "4624": "successful_login",
    "4720": "account_created",
    "4722": "account_enabled",
    "4724": "password_reset",
    "4732": "user_added_to_group",
    "4728": "user_added_to_group",
    "4634": "logoff",
}


def parse_windows_log(path: Path) -> List[SecurityEvent]:
    """Parse a Windows security CSV export into SecurityEvent list."""
    events: List[SecurityEvent] = []
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for i, row in enumerate(reader):
            event_id_raw = (row.get("EventID") or "").strip()
            event_type = EVENT_MAP.get(event_id_raw, f"windows_{event_id_raw}")
            ts_str = (row.get("TimeGenerated") or "").strip()
            try:
                # Support both ISO and common Windows export formats
                if "T" in ts_str:
                    ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00").split("+")[0])
                else:
                    ts = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
            except ValueError:
                ts = datetime.utcnow()

            username = (row.get("AccountName") or row.get("TargetUserName") or "").strip()
            host = (row.get("Computer") or "UNKNOWN").strip()
            src_ip = (row.get("IpAddress") or row.get("IpAddress") or "").strip() or None
            if src_ip in ("-", "127.0.0.1", "::1"):
                src_ip = src_ip  # keep local for analysis

            message = (row.get("Message") or row.get("Status") or "").strip()
            eid = f"win-{event_id_raw}-{i}-{ts.strftime('%Y%m%d%H%M%S')}"

            events.append(
                SecurityEvent(
                    event_id=eid,
                    timestamp=ts,
                    source="windows",
                    host=host,
                    event_type=event_type,
                    username=username,
                    src_ip=src_ip,
                    details=message,
                    raw=str(row),
                    extra={"windows_event_id": event_id_raw},
                )
            )
    return events
