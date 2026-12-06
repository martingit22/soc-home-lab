"""Shared helpers for detection rules."""

from collections import defaultdict
from datetime import datetime, timedelta
from typing import List, Dict, Iterable

from ..models import SecurityEvent, Alert


def group_by_key(events: Iterable[SecurityEvent], key_fn) -> Dict:
    groups = defaultdict(list)
    for e in events:
        groups[key_fn(e)].append(e)
    return groups


def events_in_window(
    events: List[SecurityEvent],
    end: datetime,
    minutes: int,
) -> List[SecurityEvent]:
    start = end - timedelta(minutes=minutes)
    return [e for e in events if start <= e.timestamp <= end]
