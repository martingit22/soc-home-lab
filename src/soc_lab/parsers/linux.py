"""Parse synthetic Linux auth/syslog-style logs into normalized events.

Expected line format examples:
  Dec  5 08:12:01 webserver sshd[1234]: Failed password for invalid user admin from 203.0.113.50 port 51234 ssh2
  Dec  5 08:15:22 webserver sshd[1235]: Accepted password for alice from 10.0.0.15 port 49821 ssh2
  Dec  5 09:01:00 webserver useradd[2001]: new user: name=svc_backup, UID=1005, GID=1005, home=/home/svc_backup
"""

import re
from datetime import datetime
from pathlib import Path
from typing import List, Optional

from ..models import SecurityEvent

# Current year assumption for auth logs that omit year
CURRENT_YEAR = datetime.utcnow().year

FAILED_RE = re.compile(
    r"(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+\S+:\s+"
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)",
    re.IGNORECASE,
)
SUCCESS_RE = re.compile(
    r"(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+\S+:\s+"
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+)",
    re.IGNORECASE,
)
USERADD_RE = re.compile(
    r"(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+useradd\[\d+\]:\s+"
    r"new user: name=(?P<user>\S+)",
    re.IGNORECASE,
)
SUDO_RE = re.compile(
    r"(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+sudo:\s+"
    r"(?P<user>\S+)\s+:.*COMMAND=(?P<cmd>.+)",
    re.IGNORECASE,
)


def _parse_ts(ts_str: str) -> datetime:
    """Parse 'Mon DD HH:MM:SS' into datetime (current year)."""
    try:
        return datetime.strptime(f"{CURRENT_YEAR} {ts_str}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return datetime.utcnow()


def parse_linux_log(path: Path) -> List[SecurityEvent]:
    """Parse a Linux auth-style log file into SecurityEvent list."""
    events: List[SecurityEvent] = []
    with open(path, encoding="utf-8") as f:
        for i, line in enumerate(f):
            line = line.strip()
            if not line:
                continue

            event: Optional[SecurityEvent] = None

            m = FAILED_RE.search(line)
            if m:
                ts = _parse_ts(m.group("ts"))
                event = SecurityEvent(
                    event_id=f"lin-fail-{i}-{ts.strftime('%Y%m%d%H%M%S')}",
                    timestamp=ts,
                    source="linux",
                    host=m.group("host"),
                    event_type="failed_login",
                    username=m.group("user"),
                    src_ip=m.group("ip"),
                    details=line,
                    raw=line,
                )

            if not event:
                m = SUCCESS_RE.search(line)
                if m:
                    ts = _parse_ts(m.group("ts"))
                    event = SecurityEvent(
                        event_id=f"lin-ok-{i}-{ts.strftime('%Y%m%d%H%M%S')}",
                        timestamp=ts,
                        source="linux",
                        host=m.group("host"),
                        event_type="successful_login",
                        username=m.group("user"),
                        src_ip=m.group("ip"),
                        details=line,
                        raw=line,
                    )

            if not event:
                m = USERADD_RE.search(line)
                if m:
                    ts = _parse_ts(m.group("ts"))
                    event = SecurityEvent(
                        event_id=f"lin-useradd-{i}-{ts.strftime('%Y%m%d%H%M%S')}",
                        timestamp=ts,
                        source="linux",
                        host=m.group("host"),
                        event_type="account_created",
                        username=m.group("user"),
                        src_ip=None,
                        details=line,
                        raw=line,
                    )

            if not event:
                m = SUDO_RE.search(line)
                if m:
                    ts = _parse_ts(m.group("ts"))
                    event = SecurityEvent(
                        event_id=f"lin-sudo-{i}-{ts.strftime('%Y%m%d%H%M%S')}",
                        timestamp=ts,
                        source="linux",
                        host=m.group("host"),
                        event_type="privilege_use",
                        username=m.group("user"),
                        src_ip=None,
                        details=m.group("cmd").strip(),
                        raw=line,
                    )

            if event:
                events.append(event)

    return events
