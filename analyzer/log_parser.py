"""Log file loading and parsing utilities.

Supports several common plain-text log formats using Python's standard library:
1. Standard application logs (ISO/space timestamps with level and source)
2. Level-first timestamped logs
3. Apache/Nginx Common and Combined HTTP access logs
4. Syslog (RFC 3164) format

The original log file is always opened in read-only mode and never modified.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import ipaddress
from pathlib import Path
import re
from urllib.parse import unquote

SUPPORTED_EXTENSIONS = {".log", ".txt"}
VALID_LEVELS = ("INFO", "WARNING", "ERROR", "CRITICAL", "UNKNOWN")

# Map alternative severity names found in real-world logs to standard levels.
LEVEL_ALIASES = {
    "INFO": "INFO",
    "NOTICE": "INFO",
    "DEBUG": "INFO",
    "TRACE": "INFO",
    "WARN": "WARNING",
    "WARNING": "WARNING",
    "ERROR": "ERROR",
    "ERR": "ERROR",
    "CRITICAL": "CRITICAL",
    "CRIT": "CRITICAL",
    "FATAL": "CRITICAL",
    "EMERG": "CRITICAL",
    "ALERT": "CRITICAL",
}

# Longest level names appear first so WARNING never partially matches as WARN.
_LEVEL_TOKEN = r"CRITICAL|WARNING|NOTICE|DEBUG|TRACE|ERROR|FATAL|EMERG|ALERT|INFO|WARN|CRIT|ERR"

# Format 1: Standard application logs, e.g.:
#   2026-10-12 09:15:23 [ERROR] auth: Failed login for user admin from 192.168.1.10
#   2026-10-12T09:15:23Z INFO api_gateway - Request timeout from 10.0.0.5
#   2026-10-12 09:15:23 | WARNING | db_service | Slow query detected
#   [2026-10-12 09:15:23] CRITICAL [kernel] Out of memory
STANDARD_LOG_PATTERN = re.compile(
    r"^\s*\[?(?P<timestamp>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\]?"
    r"(?:\s*\|\s*|\s+)"
    rf"(?:\[(?P<level_b>{_LEVEL_TOKEN})\]|(?P<level_p>{_LEVEL_TOKEN})\b)"
    r"(?:\s*\|\s*|\s+-\s+|\s+)?"
    r"(?:(?:\[(?P<bracket_source>[^\]]+)\]\s*:?\s*)|(?:(?P<named_source>[A-Za-z0-9_.\-]+(?:\[\d+\])?)\s*(?::|\||\s-\s)\s*))?"
    r"(?P<message>.+?)\s*$",
    re.IGNORECASE,
)

# Format 2: Level-first timestamped logs, e.g.:
#   ERROR 2026-10-12 09:15:23 kernel: Disk read failure
LEVEL_FIRST_PATTERN = re.compile(
    rf"^\s*(?:\[(?P<level_b>{_LEVEL_TOKEN})\]|(?P<level_p>{_LEVEL_TOKEN})\b)"
    r"\s+\[?(?P<timestamp>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\]?"
    r"(?:\s+-\s+|\s*\|\s*|\s+)"
    r"(?:(?P<source>[A-Za-z0-9_.\-]+(?:\[\d+\])?)\s*:\s*)?"
    r"(?P<message>.+?)\s*$",
    re.IGNORECASE,
)

# Format 3: Apache / Nginx Common or Combined access logs, e.g.:
#   192.168.1.25 - - [12/Oct/2026:10:20:30 +0530] "GET /admin HTTP/1.1" 403 512
WEB_ACCESS_PATTERN = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<size>\S+)'
    r'(?:\s+"(?P<referrer>[^"]*)"\s+"(?P<agent>[^"]*)")?\s*$'
)

# Format 4: Syslog (RFC 3164), e.g.:
#   Oct 12 09:15:23 web-server sshd[1234]: Failed password for user bob from 203.0.113.45 port 54321 ssh2
SYSLOG_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<source>[A-Za-z0-9_.\-/]+(?:\[\d+\])?):\s+"
    r"(?P<message>.+?)\s*$"
)

# Candidate IP patterns; every match is validated with Python's ipaddress module.
IPV4_CANDIDATE_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_CANDIDATE_PATTERN = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])"
)

# Event classification keyword lists (order matters in classify_event_type).
FAILED_LOGIN_PATTERNS = (
    "failed password",
    "failed login",
    "login failed",
    "authentication failure",
    "auth failed",
    "invalid credentials",
    "incorrect password",
    "bad password",
    "access denied for user",
    "login attempt failed",
)

SUCCESS_LOGIN_PATTERNS = (
    "accepted password",
    "accepted publickey",
    "successful login",
    "login successful",
    "user logged in",
    "authentication succeeded",
    "session opened for user",
)

PRIVILEGE_PATTERNS = (
    "sudo:",
    "sudo ",
    "privilege escalation",
    "elevated privileges",
    "added to sudo",
    "added to group 'sudo'",
    "added to group sudo",
    "added to administrators",
    "usermod",
    "useradd",
    "sudoers",
    "chmod 777",
    "su[",
    "root login",
    "login as root",
    "accepted password for root",
    "accepted publickey for root",
    "administrator role",
    "admin role granted",
    "password changed for root",
)

SUSPICIOUS_ACCESS_PATTERNS = (
    "../",
    "..\\",
    "/etc/passwd",
    "/etc/shadow",
    "/.env",
    "/wp-login",
    "/wp-admin",
    "/phpmyadmin",
    "/.git",
    "union select",
    "' or '1'='1",
    "1=1",
    "<script",
    "cmd.exe",
    "/bin/sh",
    "unauthorized access",
    "forbidden",
    "invalid user",
    "nonexistent user",
    "unknown user",
    "port scan",
    "directory traversal",
    "sql injection",
    "suspicious request",
    "blocked access",
)


@dataclass
class LogEntry:
    """Represents a single successfully parsed log entry."""

    line_number: int
    raw_line: str
    timestamp: datetime | None
    timestamp_str: str
    level: str
    source: str
    ip_address: str | None
    event_type: str
    message: str
    log_format: str

    def to_dict(self) -> dict[str, object]:
        """Convert this log entry into a JSON-serializable dictionary."""
        return {
            "line_number": self.line_number,
            "timestamp": self.timestamp.isoformat(sep=" ") if self.timestamp else None,
            "level": self.level,
            "source": self.source,
            "ip_address": self.ip_address,
            "event_type": self.event_type,
            "message": self.message,
            "log_format": self.log_format,
        }


@dataclass
class UnparsedEntry:
    """Records a line that could not be matched to any supported log format."""

    line_number: int
    raw_line: str
    reason: str

    def to_dict(self) -> dict[str, object]:
        """Convert this unparsed entry record into a dictionary."""
        return {
            "line_number": self.line_number,
            "raw_line": self.raw_line,
            "reason": self.reason,
        }


@dataclass
class ParseResult:
    """Holds all results produced when reading and parsing a log file."""

    file_path: Path
    entries: list[LogEntry] = field(default_factory=list)
    unparsed_entries: list[UnparsedEntry] = field(default_factory=list)
    total_lines: int = 0
    blank_lines: int = 0


def validate_log_file(file_path: str | Path) -> Path:
    """Validate that a log file exists, is a regular file, and is .log or .txt."""
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {path}")

    if not path.is_file():
        raise IsADirectoryError(f"Path is not a file: {path}")

    if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
        supported = ", ".join(sorted(SUPPORTED_EXTENSIONS))
        raise ValueError(
            f"Unsupported file type '{path.suffix}'. Supported extensions: {supported}"
        )

    return path


def normalize_level(raw_level: str) -> str:
    """Normalize log level aliases (for example WARN -> WARNING)."""
    return LEVEL_ALIASES.get(raw_level.strip().upper(), "UNKNOWN")


def extract_ip_address(text: str) -> str | None:
    """Extract and validate the first IPv4 or IPv6 address found in text."""
    for candidate in IPV4_CANDIDATE_PATTERN.findall(text):
        try:
            ipaddress.ip_address(candidate)
            return candidate
        except ValueError:
            continue

    for candidate in IPV6_CANDIDATE_PATTERN.findall(text):
        cleaned = candidate.strip("[]")
        if "::" not in cleaned and cleaned.count(":") < 3:
            continue
        try:
            ipaddress.ip_address(cleaned)
            return cleaned
        except ValueError:
            continue

    return None


def _parse_standard_timestamp(raw_timestamp: str) -> datetime | None:
    """Parse common ISO-like timestamps into a naive local datetime object."""
    cleaned = raw_timestamp.strip().replace("T", " ").rstrip("Z")
    formats = (
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
    )
    for fmt in formats:
        try:
            return datetime.strptime(cleaned, fmt)
        except ValueError:
            continue
    return None


def _parse_web_timestamp(raw_timestamp: str) -> datetime | None:
    """Parse Apache/Nginx timestamps like '12/Oct/2026:10:20:30 +0530'."""
    try:
        dt = datetime.strptime(raw_timestamp.strip(), "%d/%b/%Y:%H:%M:%S %z")
        return dt.replace(tzinfo=None)
    except ValueError:
        try:
            return datetime.strptime(raw_timestamp.strip(), "%d/%b/%Y:%H:%M:%S")
        except ValueError:
            return None


def _parse_syslog_timestamp(raw_timestamp: str, default_year: int) -> datetime | None:
    """Parse RFC 3164 syslog timestamps by attaching a year before parsing."""
    normalized = " ".join(raw_timestamp.split())
    try:
        return datetime.strptime(f"{default_year} {normalized}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def _infer_syslog_level(message: str) -> str:
    """Infer a standard log level when a syslog message omits an explicit level."""
    lower = message.lower()

    if any(word in lower for word in ("critical", "fatal", "panic", "emerg")):
        return "CRITICAL"
    if any(word in lower for word in ("error", "exception", "crash", "segfault")):
        return "ERROR"
    if any(
        word in lower
        for word in (
            "warn",
            "failed",
            "failure",
            "invalid",
            "denied",
            "unauthorized",
            "refused",
            "forbidden",
            "timeout",
            "blocked",
        )
    ):
        return "WARNING"
    return "INFO"


def _http_status_to_level(status_code: int) -> str:
    """Map HTTP status codes to beginner-friendly severity levels."""
    if status_code >= 500:
        return "ERROR"
    if status_code >= 400:
        return "WARNING"
    return "INFO"


def classify_event_type(message: str, level: str = "INFO") -> str:
    """Assign a high-level event category based on message keywords and severity."""
    # Decode URL-encoded text (e.g., %20 or %2F) so web payloads are still recognized.
    lower = unquote(message).lower()

    if any(pattern in lower for pattern in FAILED_LOGIN_PATTERNS):
        return "FAILED_LOGIN"

    if any(pattern in lower for pattern in PRIVILEGE_PATTERNS):
        return "PRIVILEGE_CHANGE"

    if any(pattern in lower for pattern in SUSPICIOUS_ACCESS_PATTERNS):
        return "SUSPICIOUS_ACCESS"

    if any(pattern in lower for pattern in SUCCESS_LOGIN_PATTERNS):
        return "SUCCESS_LOGIN"

    if level in ("ERROR", "CRITICAL"):
        return "SYSTEM_ERROR"

    return "GENERAL"


def parse_log_line(
    line: str,
    line_number: int,
    default_year: int | None = None,
) -> LogEntry | UnparsedEntry:
    """Parse a single non-empty log line into a LogEntry or UnparsedEntry."""
    raw_line = line.rstrip("\r\n")
    year = default_year if default_year is not None else datetime.now().year

    # 1. Standard timestamp-first application log format
    match = STANDARD_LOG_PATTERN.match(raw_line)
    if match:
        timestamp_str = match.group("timestamp")
        timestamp = _parse_standard_timestamp(timestamp_str)
        if timestamp is None:
            return UnparsedEntry(
                line_number=line_number,
                raw_line=raw_line,
                reason=f"Invalid timestamp '{timestamp_str}'",
            )

        raw_level = match.group("level_b") or match.group("level_p")
        level = normalize_level(raw_level)
        source = (match.group("bracket_source") or match.group("named_source") or "unknown").strip()
        message = match.group("message").strip()
        ip_address = extract_ip_address(message)
        event_type = classify_event_type(message, level)

        return LogEntry(
            line_number=line_number,
            raw_line=raw_line,
            timestamp=timestamp,
            timestamp_str=timestamp.isoformat(sep=" "),
            level=level,
            source=source,
            ip_address=ip_address,
            event_type=event_type,
            message=message,
            log_format="standard",
        )

    # 2. Level-first timestamped log format
    match = LEVEL_FIRST_PATTERN.match(raw_line)
    if match:
        timestamp_str = match.group("timestamp")
        timestamp = _parse_standard_timestamp(timestamp_str)
        if timestamp is None:
            return UnparsedEntry(
                line_number=line_number,
                raw_line=raw_line,
                reason=f"Invalid timestamp '{timestamp_str}'",
            )

        raw_level = match.group("level_b") or match.group("level_p")
        level = normalize_level(raw_level)
        source = (match.group("source") or "unknown").strip()
        message = match.group("message").strip()
        ip_address = extract_ip_address(message)
        event_type = classify_event_type(message, level)

        return LogEntry(
            line_number=line_number,
            raw_line=raw_line,
            timestamp=timestamp,
            timestamp_str=timestamp.isoformat(sep=" "),
            level=level,
            source=source,
            ip_address=ip_address,
            event_type=event_type,
            message=message,
            log_format="level_first",
        )

    # 3. Apache / Nginx HTTP access log format
    match = WEB_ACCESS_PATTERN.match(raw_line)
    if match:
        timestamp_str = match.group("timestamp")
        timestamp = _parse_web_timestamp(timestamp_str)
        if timestamp is None:
            return UnparsedEntry(
                line_number=line_number,
                raw_line=raw_line,
                reason=f"Invalid web log timestamp '{timestamp_str}'",
            )

        raw_ip = match.group("ip")
        ip_address = extract_ip_address(raw_ip)
        status_code = int(match.group("status"))
        request = match.group("request")
        size = match.group("size")
        level = _http_status_to_level(status_code)
        message = f'HTTP {status_code} "{request}" (bytes={size})'

        event_type = classify_event_type(message, level)
        if event_type == "GENERAL" and status_code in (401, 403):
            event_type = "SUSPICIOUS_ACCESS"

        return LogEntry(
            line_number=line_number,
            raw_line=raw_line,
            timestamp=timestamp,
            timestamp_str=timestamp.isoformat(sep=" "),
            level=level,
            source="web_server",
            ip_address=ip_address,
            event_type=event_type,
            message=message,
            log_format="web_access",
        )

    # 4. Syslog (RFC 3164) format
    match = SYSLOG_PATTERN.match(raw_line)
    if match:
        timestamp_str = match.group("timestamp")
        timestamp = _parse_syslog_timestamp(timestamp_str, default_year=year)
        if timestamp is None:
            return UnparsedEntry(
                line_number=line_number,
                raw_line=raw_line,
                reason=f"Invalid syslog timestamp '{timestamp_str}'",
            )

        source = match.group("source").strip()
        message = match.group("message").strip()
        # Strip trailing process ID only for cleaner level inference; keep source intact.
        level = _infer_syslog_level(message)
        ip_address = extract_ip_address(message)
        event_type = classify_event_type(message, level)

        return LogEntry(
            line_number=line_number,
            raw_line=raw_line,
            timestamp=timestamp,
            timestamp_str=timestamp.isoformat(sep=" "),
            level=level,
            source=source,
            ip_address=ip_address,
            event_type=event_type,
            message=message,
            log_format="syslog",
        )

    return UnparsedEntry(
        line_number=line_number,
        raw_line=raw_line,
        reason="Line did not match any supported log format",
    )


def parse_log_file(
    file_path: str | Path,
    default_year: int | None = None,
) -> ParseResult:
    """Read and parse a .log or .txt file without modifying it."""
    validated_path = validate_log_file(file_path)
    result = ParseResult(file_path=validated_path)

    with validated_path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_number, line in enumerate(handle, start=1):
            result.total_lines += 1
            if not line.strip():
                result.blank_lines += 1
                continue

            parsed = parse_log_line(line, line_number, default_year=default_year)
            if isinstance(parsed, LogEntry):
                result.entries.append(parsed)
            else:
                result.unparsed_entries.append(parsed)

    return result
