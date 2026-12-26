"""Summary statistics calculation for parsed log entries."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from analyzer.log_parser import LogEntry


@dataclass
class LogStatistics:
    """Stores aggregate counts and top recurring items for a set of log entries."""

    total_entries: int
    unparsed_count: int
    blank_lines: int
    level_counts: dict[str, int]
    event_type_counts: dict[str, int] = field(default_factory=dict)
    top_error_messages: list[tuple[str, int]] = field(default_factory=list)
    top_ip_addresses: list[tuple[str, int]] = field(default_factory=list)
    earliest_timestamp: str | None = None
    latest_timestamp: str | None = None

    def to_dict(self) -> dict[str, object]:
        """Convert statistics into a JSON-serializable dictionary."""
        return {
            "total_entries": self.total_entries,
            "unparsed_count": self.unparsed_count,
            "blank_lines": self.blank_lines,
            "level_counts": self.level_counts,
            "event_type_counts": self.event_type_counts,
            "top_error_messages": [
                {"message": message, "count": count}
                for message, count in self.top_error_messages
            ],
            "top_ip_addresses": [
                {"ip_address": ip_address, "count": count}
                for ip_address, count in self.top_ip_addresses
            ],
            "earliest_timestamp": self.earliest_timestamp,
            "latest_timestamp": self.latest_timestamp,
        }


def compute_statistics(
    entries: list[LogEntry],
    unparsed_count: int = 0,
    blank_lines: int = 0,
    top_n: int = 5,
) -> LogStatistics:
    """Compute counts, top errors, top IPs, and time range from parsed entries."""
    level_counts = {
        "INFO": 0,
        "WARNING": 0,
        "ERROR": 0,
        "CRITICAL": 0,
    }
    event_counter: Counter[str] = Counter()
    error_counter: Counter[str] = Counter()
    ip_counter: Counter[str] = Counter()
    timestamps = []

    for entry in entries:
        level_counts[entry.level] = level_counts.get(entry.level, 0) + 1
        event_counter[entry.event_type] += 1

        if entry.level in ("ERROR", "CRITICAL"):
            normalized_message = " ".join(entry.message.split())
            error_counter[normalized_message] += 1

        if entry.ip_address:
            ip_counter[entry.ip_address] += 1

        if entry.timestamp is not None:
            timestamps.append(entry.timestamp)

    # Remove UNKNOWN from output only if there are none, keeping standard levels always visible.
    if level_counts.get("UNKNOWN", 0) == 0:
        level_counts.pop("UNKNOWN", None)

    earliest = min(timestamps).isoformat(sep=" ") if timestamps else None
    latest = max(timestamps).isoformat(sep=" ") if timestamps else None

    return LogStatistics(
        total_entries=len(entries),
        unparsed_count=unparsed_count,
        blank_lines=blank_lines,
        level_counts=level_counts,
        event_type_counts=dict(event_counter.most_common()),
        top_error_messages=error_counter.most_common(top_n),
        top_ip_addresses=ip_counter.most_common(top_n),
        earliest_timestamp=earliest,
        latest_timestamp=latest,
    )
