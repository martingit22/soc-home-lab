"""Log parsers for Windows and Linux security events."""

from .windows import parse_windows_log
from .linux import parse_linux_log

__all__ = ["parse_windows_log", "parse_linux_log"]
