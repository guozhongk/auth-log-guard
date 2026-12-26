"""auth-log-guard: defensive analysis of OpenSSH authentication logs."""

from .core import Alert, AuthEvent, build_report, detect_alerts, parse_log, render_text

__all__ = ["Alert", "AuthEvent", "build_report", "detect_alerts", "parse_log", "render_text"]
__version__ = "0.1.0"
