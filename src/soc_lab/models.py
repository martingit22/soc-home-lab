"""Simple data models used across the SOC lab."""

from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Optional, List, Any


@dataclass
class SecurityEvent:
    """Normalized security event from Windows or Linux logs."""

    event_id: str
    timestamp: datetime
    source: str                 # "windows" | "linux"
    host: str
    event_type: str             # e.g. failed_login, successful_login, account_created
    username: str
    src_ip: Optional[str] = None
    details: str = ""
    raw: str = ""
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat()
        return d


@dataclass
class Alert:
    """Security alert produced by a detection rule."""

    rule_id: str
    title: str
    description: str
    severity: str
    mitre_techniques: List[str]
    related_event_ids: List[str]
    username: Optional[str] = None
    host: Optional[str] = None
    src_ip: Optional[str] = None
    status: str = "new"
    analyst_notes: str = ""
    created_at: Optional[datetime] = None
    id: Optional[int] = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["created_at"] = (
            self.created_at.isoformat()
            if self.created_at
            else datetime.utcnow().isoformat()
        )
        d["mitre_techniques"] = ",".join(self.mitre_techniques)
        d["related_event_ids"] = ",".join(self.related_event_ids)
        return d
