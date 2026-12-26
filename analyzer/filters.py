"""Search and filtering utilities for parsed log entries."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import ipaddress

from analyzer.log_parser import LogEntry, normalize_level


@dataclass
class FilterCriteria:
    """Defines optional filters combined with logical AND."""

    level: str | None = None
    start_time: datetime | None = None
    end_time: datetime | None = None
    ip_address: str | None = None
    keyword: str | None = None
    event_type: str | None = None

    def active_descriptions(self) -> dict[str, str]:
        """Return a dictionary of only the filters that were actually set."""
        active: dict[str, str] = {}
        if self.level:
            active["level"] = normalize_level(self.level)
        if self.start_time:
            active["from"] = self.start_time.isoformat(sep=" ")
        if self.end_time:
            active["to"] = self.end_time.isoformat(sep=" ")
        if self.ip_address:
            active["ip"] = self.ip_address
        if self.keyword:
            active["keyword"] = self.keyword
        if self.event_type:
            active["event_type"] = self.event_type.upper()
        return active


def parse_datetime_input(value: str, is_end: bool = False) -> datetime:
    """Parse a user-supplied date or datetime CLI argument.

    Accepted formats:
    - YYYY-MM-DD (if is_end=True, expands to 23:59:59 so the whole day is included)
    - YYYY-MM-DD HH:MM
    - YYYY-MM-DD HH:MM:SS
    - ISO format with 'T' separator (optional trailing 'Z')
    """
    cleaned = value.strip().replace("T", " ").rstrip("Z")

    if len(cleaned) == 10:
        parsed_date = datetime.strptime(cleaned, "%Y-%m-%d")
        if is_end:
            return parsed_date.replace(hour=23, minute=59, second=59)
        return parsed_date

    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return datetime.strptime(cleaned, fmt)
        except ValueError:
            continue

    raise ValueError(
        f"Invalid date/time format '{value}'. Use YYYY-MM-DD or 'YYYY-MM-DD HH:MM:SS'."
    )


def validate_ip_filter(ip_value: str) -> str:
    """Validate an IP address filter string using the standard ipaddress module."""
    try:
        return str(ipaddress.ip_address(ip_value.strip()))
    except ValueError as exc:
        raise ValueError(f"Invalid IP address filter: '{ip_value}'") from exc


def filter_entries(
    entries: list[LogEntry],
    criteria: FilterCriteria,
) -> list[LogEntry]:
    """Return only log entries matching every active filter in criteria."""
    target_level = normalize_level(criteria.level) if criteria.level else None
    target_ip = validate_ip_filter(criteria.ip_address) if criteria.ip_address else None
    target_keyword = criteria.keyword.lower() if criteria.keyword else None
    target_event_type = criteria.event_type.strip().upper() if criteria.event_type else None

    if criteria.start_time and criteria.end_time and criteria.start_time > criteria.end_time:
        raise ValueError("--from date/time cannot be later than --to date/time.")

    filtered: list[LogEntry] = []
    for entry in entries:
        if target_level and entry.level != target_level:
            continue

        if criteria.start_time is not None:
            if entry.timestamp is None or entry.timestamp < criteria.start_time:
                continue

        if criteria.end_time is not None:
            if entry.timestamp is None or entry.timestamp > criteria.end_time:
                continue

        if target_ip and entry.ip_address != target_ip:
            continue

        if target_keyword:
            searchable = f"{entry.source} {entry.message} {entry.raw_line}".lower()
            if target_keyword not in searchable:
                continue

        if target_event_type and entry.event_type.upper() != target_event_type:
            continue

        filtered.append(entry)

    return filtered
