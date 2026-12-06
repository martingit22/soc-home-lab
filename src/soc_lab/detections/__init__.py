"""Detection rules for the SOC Home Lab."""

from .failed_logins import detect_failed_logins
from .unusual_logins import detect_unusual_logins
from .account_activity import detect_suspicious_account_activity

ALL_RULES = [
    detect_failed_logins,
    detect_unusual_logins,
    detect_suspicious_account_activity,
]

__all__ = [
    "detect_failed_logins",
    "detect_unusual_logins",
    "detect_suspicious_account_activity",
    "ALL_RULES",
]
