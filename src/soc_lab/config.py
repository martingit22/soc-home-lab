"""Configuration for the SOC Home Lab."""

from pathlib import Path

# Project root (two levels up from this file: src/soc_lab/config.py)
PROJECT_ROOT = Path(__file__).resolve().parents[2]

DATA_DIR = PROJECT_ROOT / "data"
SAMPLE_LOGS_DIR = DATA_DIR / "sample_logs"
DB_PATH = DATA_DIR / "soc_lab.db"

# Detection thresholds
FAILED_LOGIN_THRESHOLD = 5          # failures in window → alert
FAILED_LOGIN_WINDOW_MINUTES = 15
OFF_HOURS_START = 22                # 22:00
OFF_HOURS_END = 6                   # 06:00
SUCCESS_AFTER_FAILURES_MIN = 3      # success after N failures is suspicious

# Severity labels
SEVERITY_CRITICAL = "critical"
SEVERITY_HIGH = "high"
SEVERITY_MEDIUM = "medium"
SEVERITY_LOW = "low"
SEVERITY_INFO = "info"

# Alert status values
STATUS_NEW = "new"
STATUS_INVESTIGATING = "investigating"
STATUS_FALSE_POSITIVE = "false_positive"
STATUS_CONFIRMED = "confirmed"
STATUS_RESOLVED = "resolved"
