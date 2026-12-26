"""Report generation in CSV, JSON, and human-readable TXT formats."""

from __future__ import annotations

import csv
from datetime import datetime
import json
from pathlib import Path

from analyzer.log_parser import LogEntry, ParseResult
from analyzer.log_statistics import LogStatistics
from analyzer.security_detector import SecurityAnalysisResult

SUPPORTED_FORMATS = ("csv", "json", "txt")


def _resolve_output_path(
    source_file: Path,
    output_format: str,
    output_path: str | Path | None = None,
    output_dir: str | Path = "reports",
) -> Path:
    """Compute a safe output path and prevent overwriting the source log file."""
    fmt = output_format.lower()
    if fmt not in SUPPORTED_FORMATS:
        raise ValueError(
            f"Unsupported report format '{output_format}'. Choose from: {', '.join(SUPPORTED_FORMATS)}"
        )

    if output_path is not None:
        destination = Path(output_path)
        if not destination.suffix:
            destination = destination.with_suffix(f".{fmt}")
    else:
        target_dir = Path(output_dir)
        destination = target_dir / f"{source_file.stem}_report.{fmt}"

    if destination.resolve() == source_file.resolve():
        raise ValueError("Refusing to overwrite the original log file with a report.")

    destination.parent.mkdir(parents=True, exist_ok=True)
    return destination


def _build_json_report(
    parse_result: ParseResult,
    stats: LogStatistics,
    security_result: SecurityAnalysisResult,
    entries: list[LogEntry],
    filters_applied: dict[str, str],
    generated_at: str,
) -> dict[str, object]:
    """Assemble the full JSON report structure."""
    return {
        "metadata": {
            "source_file": str(parse_result.file_path),
            "generated_at": generated_at,
            "total_lines_in_file": parse_result.total_lines,
            "blank_lines": parse_result.blank_lines,
            "parsed_entries_in_file": len(parse_result.entries),
            "entries_in_report": len(entries),
            "unparsed_lines": len(parse_result.unparsed_entries),
            "filters_applied": filters_applied,
        },
        "statistics": stats.to_dict(),
        "security_analysis": security_result.to_dict(),
        "entries": [entry.to_dict() for entry in entries],
        "unparsed_entries": [item.to_dict() for item in parse_result.unparsed_entries],
    }


def _write_csv_report(
    destination: Path,
    parse_result: ParseResult,
    stats: LogStatistics,
    security_result: SecurityAnalysisResult,
    entries: list[LogEntry],
    filters_applied: dict[str, str],
    generated_at: str,
) -> None:
    """Write a uniform-column CSV containing summary stats, alerts, and log entries."""
    fieldnames = [
        "record_type",
        "identifier",
        "timestamp",
        "level",
        "source",
        "ip_address",
        "event_type",
        "severity",
        "details",
    ]

    with destination.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()

        # Metadata / Summary rows
        summary_rows = [
            ("SUMMARY", "source_file", generated_at, "", "", "", "", "", str(parse_result.file_path)),
            ("SUMMARY", "total_entries", "", "", "", "", "", "", str(stats.total_entries)),
            ("SUMMARY", "unparsed_lines", "", "", "", "", "", "", str(stats.unparsed_count)),
            ("SUMMARY", "filters_applied", "", "", "", "", "", "", json.dumps(filters_applied) if filters_applied else "None"),
        ]
        for level, count in stats.level_counts.items():
            summary_rows.append(("SUMMARY", f"level_{level}", "", level, "", "", "", "", str(count)))
        for message, count in stats.top_error_messages:
            summary_rows.append(("SUMMARY", "top_error", "", "ERROR", "", "", "", "", f"{count}x: {message}"))
        for ip_addr, count in stats.top_ip_addresses:
            summary_rows.append(("SUMMARY", "top_ip", "", "", "", ip_addr, "", "", f"{count} events"))
        summary_rows.append(("SUMMARY", "security_note", "", "", "", "", "", "", security_result.note))

        for row in summary_rows:
            writer.writerow(dict(zip(fieldnames, row)))

        # Security alert rows
        for alert in security_result.alerts:
            writer.writerow(
                {
                    "record_type": "SECURITY_ALERT",
                    "identifier": alert.rule_id,
                    "timestamp": alert.time_window or "",
                    "level": "",
                    "source": "security_detector",
                    "ip_address": alert.ip_address or "",
                    "event_type": alert.title,
                    "severity": alert.severity,
                    "details": (
                        f"{alert.explanation} | Evidence lines: "
                        f"{', '.join(str(num) for num in alert.evidence_lines)}"
                    ),
                }
            )

        # Log entry rows
        for entry in entries:
            writer.writerow(
                {
                    "record_type": "LOG_ENTRY",
                    "identifier": str(entry.line_number),
                    "timestamp": entry.timestamp_str,
                    "level": entry.level,
                    "source": entry.source,
                    "ip_address": entry.ip_address or "",
                    "event_type": entry.event_type,
                    "severity": "",
                    "details": entry.message,
                }
            )

        # Unparsed entry rows
        for item in parse_result.unparsed_entries:
            writer.writerow(
                {
                    "record_type": "UNPARSED_LINE",
                    "identifier": str(item.line_number),
                    "timestamp": "",
                    "level": "UNKNOWN",
                    "source": "",
                    "ip_address": "",
                    "event_type": "",
                    "severity": "",
                    "details": f"{item.reason} | Raw: {item.raw_line}",
                }
            )


def _format_txt_report(
    parse_result: ParseResult,
    stats: LogStatistics,
    security_result: SecurityAnalysisResult,
    entries: list[LogEntry],
    filters_applied: dict[str, str],
    generated_at: str,
) -> str:
    """Build a clean, human-readable plain-text report."""
    lines: list[str] = [
        "=" * 72,
        "PYTHON LOG ANALYZER — SECURITY & SUMMARY REPORT",
        "=" * 72,
        f"Source File     : {parse_result.file_path}",
        f"Generated At    : {generated_at}",
        f"Lines in File   : {parse_result.total_lines} (blank: {parse_result.blank_lines}, unparsed: {len(parse_result.unparsed_entries)})",
        f"Analyzed Entries: {stats.total_entries}",
        f"Filters Applied : {', '.join(f'{k}={v}' for k, v in filters_applied.items()) if filters_applied else 'None'}",
    ]
    if stats.earliest_timestamp and stats.latest_timestamp:
        lines.append(f"Time Range      : {stats.earliest_timestamp}  to  {stats.latest_timestamp}")

    lines.extend(["", "-" * 72, "1. LOG STATISTICS", "-" * 72])
    for level in ("INFO", "WARNING", "ERROR", "CRITICAL"):
        lines.append(f"  {level:<10}: {stats.level_counts.get(level, 0)}")
    if "UNKNOWN" in stats.level_counts:
        lines.append(f"  {'UNKNOWN':<10}: {stats.level_counts['UNKNOWN']}")

    if stats.event_type_counts:
        lines.append("")
        lines.append("Event Categories:")
        for event_type, count in stats.event_type_counts.items():
            lines.append(f"  {event_type:<20}: {count}")

    lines.append("")
    lines.append("Most Frequent Error/Critical Messages:")
    if stats.top_error_messages:
        for message, count in stats.top_error_messages:
            lines.append(f"  [{count}x] {message}")
    else:
        lines.append("  None found.")

    lines.append("")
    lines.append("Most Frequent Source IP Addresses:")
    if stats.top_ip_addresses:
        for ip_address, count in stats.top_ip_addresses:
            lines.append(f"  {ip_address:<18} ({count} events)")
    else:
        lines.append("  No IP addresses found.")

    lines.extend(["", "-" * 72, "2. SECURITY EVENT INDICATORS", "-" * 72])
    lines.append(f"Note: {security_result.note}")
    lines.append("")
    if security_result.alerts:
        for index, alert in enumerate(security_result.alerts, start=1):
            lines.append(f"[{index}] {alert.rule_id} | {alert.severity} | {alert.title}")
            if alert.ip_address:
                lines.append(f"    IP Address    : {alert.ip_address}")
            if alert.time_window:
                lines.append(f"    Time Window   : {alert.time_window}")
            lines.append(f"    Evidence Count: {alert.evidence_count} (lines: {', '.join(map(str, alert.evidence_lines))})")
            lines.append(f"    Why Flagged   : {alert.explanation}")
            lines.append(f"    Next Step     : {alert.recommendation}")
            lines.append("    Sample Events :")
            for sample in alert.sample_events:
                lines.append(f"      - {sample}")
            lines.append("")
    else:
        lines.append("  No suspicious patterns crossed the configured thresholds.")
        lines.append("")

    lines.extend(["-" * 72, f"3. RELEVANT LOG ENTRIES ({len(entries)})", "-" * 72])
    if entries:
        for entry in entries:
            ip_part = f" | IP={entry.ip_address}" if entry.ip_address else ""
            lines.append(
                f"  L{entry.line_number:<4} {entry.timestamp_str} [{entry.level:<8}] "
                f"{entry.source} ({entry.event_type}){ip_part}: {entry.message}"
            )
    else:
        lines.append("  No entries matched the current selection.")

    if parse_result.unparsed_entries:
        lines.extend(["", "-" * 72, f"4. UNPARSED LINES ({len(parse_result.unparsed_entries)})", "-" * 72])
        for item in parse_result.unparsed_entries:
            lines.append(f"  L{item.line_number:<4} Reason: {item.reason}")
            lines.append(f"        Raw   : {item.raw_line}")

    lines.append("=" * 72)
    return "\n".join(lines) + "\n"


def generate_report(
    parse_result: ParseResult,
    stats: LogStatistics,
    security_result: SecurityAnalysisResult,
    output_format: str,
    filtered_entries: list[LogEntry] | None = None,
    output_path: str | Path | None = None,
    output_dir: str | Path = "reports",
    filters_applied: dict[str, str] | None = None,
) -> Path:
    """Generate a CSV, JSON, or TXT report and return the written file path."""
    fmt = output_format.lower()
    destination = _resolve_output_path(
        source_file=parse_result.file_path,
        output_format=fmt,
        output_path=output_path,
        output_dir=output_dir,
    )
    entries = filtered_entries if filtered_entries is not None else parse_result.entries
    active_filters = filters_applied or {}
    generated_at = datetime.now().isoformat(sep=" ", timespec="seconds")

    if fmt == "json":
        payload = _build_json_report(
            parse_result=parse_result,
            stats=stats,
            security_result=security_result,
            entries=entries,
            filters_applied=active_filters,
            generated_at=generated_at,
        )
        destination.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    elif fmt == "csv":
        _write_csv_report(
            destination=destination,
            parse_result=parse_result,
            stats=stats,
            security_result=security_result,
            entries=entries,
            filters_applied=active_filters,
            generated_at=generated_at,
        )
    else:
        text = _format_txt_report(
            parse_result=parse_result,
            stats=stats,
            security_result=security_result,
            entries=entries,
            filters_applied=active_filters,
            generated_at=generated_at,
        )
        destination.write_text(text, encoding="utf-8")

    return destination


def format_admin_alert_message(
    parse_result: ParseResult,
    security_result: SecurityAnalysisResult,
    admin_email: str = "admin@example.local",
) -> str:
    """Build a ready-to-send offline administrator alert preview."""
    generated_at = datetime.now().isoformat(sep=" ", timespec="seconds")
    flagged_ips = sorted({alert.ip_address for alert in security_result.alerts if alert.ip_address})

    severity_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    highest_severity = "INFO"
    if security_result.alerts:
        highest_severity = max(
            (alert.severity for alert in security_result.alerts),
            key=lambda sev: severity_rank.get(sev, 0),
        )

    lines = [
        "=" * 72,
        "ADMINISTRATOR SECURITY ALERT (OFFLINE PREVIEW — NO EMAIL SENT)",
        "=" * 72,
        f"To          : {admin_email}",
        "From        : python-log-analyzer@example.local",
        f"Date        : {generated_at}",
        f"Subject     : [{highest_severity}] Security Alert for {parse_result.file_path.name}",
        f"Source File : {parse_result.file_path}",
        f"Total Alerts: {len(security_result.alerts)}",
        (
            "Flagged IPs : " + ", ".join(flagged_ips)
            if flagged_ips
            else "Flagged IPs : None identified"
        ),
        "-" * 72,
    ]

    if not security_result.alerts:
        lines.append("No alerts crossed the configured thresholds. No escalation needed.")
    else:
        lines.append("Hello Administrator,")
        lines.append("")
        lines.append(
            "The Python Log Analyzer flagged the following event(s) for your review:"
        )
        lines.append("")
        for index, alert in enumerate(security_result.alerts, start=1):
            lines.append(f"{index}. [{alert.severity}] {alert.rule_id} — {alert.title}")
            if alert.ip_address:
                lines.append(f"   IP Address : {alert.ip_address}")
            if alert.time_window:
                lines.append(f"   Time Window: {alert.time_window}")
            lines.append(f"   Details    : {alert.explanation}")
            lines.append(f"   Action     : {alert.recommendation}")
            lines.append(
                f"   Evidence   : Line(s) {', '.join(str(n) for n in alert.evidence_lines)}"
            )
            lines.append("")

        lines.append("Note: " + security_result.note)

    lines.append("=" * 72)
    return "\n".join(lines) + "\n"


def generate_admin_alert_report(
    parse_result: ParseResult,
    security_result: SecurityAnalysisResult,
    output_path: str | Path | None = None,
    output_dir: str | Path = "reports",
    admin_email: str = "admin@example.local",
) -> Path:
    """Save the formatted administrator alert preview to a text file."""
    if output_path is not None:
        destination = Path(output_path)
    else:
        destination = Path(output_dir) / f"{parse_result.file_path.stem}_admin_alert.txt"

    if destination.resolve() == parse_result.file_path.resolve():
        raise ValueError("Refusing to overwrite the original log file with an alert.")

    destination.parent.mkdir(parents=True, exist_ok=True)
    message = format_admin_alert_message(
        parse_result=parse_result,
        security_result=security_result,
        admin_email=admin_email,
    )
    destination.write_text(message, encoding="utf-8")
    return destination
