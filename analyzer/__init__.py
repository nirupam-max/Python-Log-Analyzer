"""Python Log Analyzer package.

Provides beginner-friendly modules for parsing log files, computing summary
statistics, detecting potential cybersecurity indicators, filtering entries,
and exporting structured reports (CSV, JSON, TXT).
"""

from analyzer.filters import FilterCriteria, filter_entries, parse_datetime_input
from analyzer.log_parser import (
    LogEntry,
    ParseResult,
    UnparsedEntry,
    parse_log_file,
    parse_log_line,
)
from analyzer.log_statistics import LogStatistics, compute_statistics
from analyzer.report_generator import (
    format_admin_alert_message,
    generate_admin_alert_report,
    generate_report,
)
from analyzer.security_detector import (
    SecurityAlert,
    SecurityAnalysisResult,
    SecurityConfig,
    detect_security_events,
)

__all__ = [
    "FilterCriteria",
    "LogEntry",
    "LogStatistics",
    "ParseResult",
    "SecurityAlert",
    "SecurityAnalysisResult",
    "SecurityConfig",
    "UnparsedEntry",
    "compute_statistics",
    "detect_security_events",
    "filter_entries",
    "format_admin_alert_message",
    "generate_admin_alert_report",
    "generate_report",
    "parse_datetime_input",
    "parse_log_file",
    "parse_log_line",
]
