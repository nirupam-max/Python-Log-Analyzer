"""Command-line entry point for the Python Log Analyzer.

Examples:
    python main.py --file sample_logs/sample_auth.log
    python main.py --file sample_logs/sample_auth.log --level ERROR
    python main.py --file sample_logs/sample_auth.log --detect-security
    python main.py --file sample_logs/sample_auth.log --export json
    python main.py --file sample_logs/sample_auth.log --ip 192.168.1.10
"""

from __future__ import annotations

import argparse
import sys

from analyzer import (
    FilterCriteria,
    LogEntry,
    LogStatistics,
    ParseResult,
    SecurityAnalysisResult,
    SecurityConfig,
    compute_statistics,
    detect_security_events,
    filter_entries,
    format_admin_alert_message,
    generate_admin_alert_report,
    generate_report,
    parse_datetime_input,
    parse_log_file,
)


def build_parser() -> argparse.ArgumentParser:
    """Create and configure the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="python main.py",
        description=(
            "Analyze system, application, web, and authentication log files "
            "for summary statistics and cybersecurity indicators."
        ),
        epilog=(
            "Examples:\n"
            "  python main.py --file sample_logs/sample_auth.log\n"
            "  python main.py --file sample_logs/sample_auth.log --level ERROR\n"
            "  python main.py --file sample_logs/sample_auth.log --detect-security\n"
            "  python main.py --file sample_logs/sample_auth.log --export json\n"
            "  python main.py --file sample_logs/sample_auth.log --ip 192.168.1.10\n"
            "  python main.py --file sample_logs/sample_system.log --detect-security --export all\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "--file",
        required=True,
        help="Path to the .log or .txt file to analyze (opened read-only).",
    )

    # Filtering options
    filter_group = parser.add_argument_group("Filtering options")
    filter_group.add_argument(
        "--level",
        help="Filter by log level: INFO, WARNING, ERROR, or CRITICAL.",
    )
    filter_group.add_argument(
        "--from",
        dest="start_time",
        help="Include events at or after this date/time (YYYY-MM-DD or 'YYYY-MM-DD HH:MM:SS').",
    )
    filter_group.add_argument(
        "--to",
        dest="end_time",
        help="Include events at or before this date/time (YYYY-MM-DD or 'YYYY-MM-DD HH:MM:SS').",
    )
    filter_group.add_argument(
        "--ip",
        help="Filter events containing this exact IPv4 or IPv6 address.",
    )
    filter_group.add_argument(
        "--keyword",
        help="Filter events containing this keyword (case-insensitive).",
    )
    filter_group.add_argument(
        "--event-type",
        help=(
            "Filter by category: FAILED_LOGIN, SUCCESS_LOGIN, PRIVILEGE_CHANGE, "
            "SUSPICIOUS_ACCESS, SYSTEM_ERROR, or GENERAL."
        ),
    )

    # Security detection options
    sec_group = parser.add_argument_group("Security detection options")
    sec_group.add_argument(
        "--detect-security",
        action="store_true",
        help="Run and display rule-based cybersecurity indicator detection.",
    )
    sec_group.add_argument(
        "--failed-login-threshold",
        type=int,
        default=3,
        help="Minimum total failed logins in the time window to flag (default: 3).",
    )
    sec_group.add_argument(
        "--ip-failed-threshold",
        type=int,
        default=3,
        help="Minimum failed logins from one IP in the window to flag (default: 3).",
    )
    sec_group.add_argument(
        "--login-window",
        type=int,
        default=10,
        help="Time window in minutes for repeated failed logins (default: 10).",
    )
    sec_group.add_argument(
        "--failed-before-success",
        type=int,
        default=3,
        help=(
            "Minimum failed logins before a successful login (same IP or user) "
            "to trigger SEC-006 (default: 3)."
        ),
    )
    sec_group.add_argument(
        "--notify-admin",
        action="store_true",
        help=(
            "Generate an offline administrator alert preview containing flagged "
            "IP addresses and evidence."
        ),
    )
    sec_group.add_argument(
        "--admin-email",
        default="admin@example.local",
        help="Recipient address shown in the offline admin alert preview (default: admin@example.local).",
    )
    sec_group.add_argument(
        "--error-burst-threshold",
        type=int,
        default=5,
        help="Minimum ERROR/CRITICAL entries in the window to flag (default: 5).",
    )
    sec_group.add_argument(
        "--error-window",
        type=int,
        default=5,
        help="Time window in minutes for repeated error bursts (default: 5).",
    )

    # Output & export options
    out_group = parser.add_argument_group("Output and report options")
    out_group.add_argument(
        "--export",
        choices=("csv", "json", "txt", "all"),
        help="Export analysis report as csv, json, txt, or all three formats.",
    )
    out_group.add_argument(
        "--output",
        help="Custom output file path (used when exporting a single format).",
    )
    out_group.add_argument(
        "--output-dir",
        default="reports",
        help="Folder where generated reports are saved (default: reports).",
    )
    out_group.add_argument(
        "--show-entries",
        action="store_true",
        help="Display matching log entries in the terminal even without filters.",
    )
    out_group.add_argument(
        "--max-entries",
        type=int,
        default=25,
        help="Maximum number of matching entries printed in the terminal (default: 25).",
    )
    out_group.add_argument(
        "--show-unparsed",
        action="store_true",
        help="Display details for lines that could not be parsed.",
    )

    return parser


def print_statistics(
    parse_result: ParseResult,
    stats: LogStatistics,
    filters_applied: dict[str, str],
) -> None:
    """Print clear summary statistics to the terminal."""
    print("=" * 68)
    print("PYTHON LOG ANALYZER — SUMMARY")
    print("=" * 68)
    print(f"File             : {parse_result.file_path}")
    print(
        f"Lines read       : {parse_result.total_lines} "
        f"(parsed: {len(parse_result.entries)}, blank: {parse_result.blank_lines}, "
        f"unparsed: {len(parse_result.unparsed_entries)})"
    )
    if filters_applied:
        filter_text = ", ".join(f"{key}={val}" for key, val in filters_applied.items())
        print(f"Active filters   : {filter_text}")
    print(f"Matching entries : {stats.total_entries}")
    if stats.earliest_timestamp and stats.latest_timestamp:
        print(f"Time range       : {stats.earliest_timestamp}  to  {stats.latest_timestamp}")

    print("\nLog Level Breakdown:")
    for level in ("INFO", "WARNING", "ERROR", "CRITICAL"):
        print(f"  {level:<10}: {stats.level_counts.get(level, 0)}")
    if "UNKNOWN" in stats.level_counts:
        print(f"  {'UNKNOWN':<10}: {stats.level_counts['UNKNOWN']}")

    if stats.top_error_messages:
        print("\nMost Frequent Error/Critical Messages:")
        for message, count in stats.top_error_messages:
            print(f"  [{count}x] {message}")

    if stats.top_ip_addresses:
        print("\nMost Frequent Source IP Addresses:")
        for ip_address, count in stats.top_ip_addresses:
            print(f"  {ip_address:<18} ({count} events)")


def print_security_results(security_result: SecurityAnalysisResult) -> None:
    """Print detected security indicators and explanations to the terminal."""
    print("\n" + "-" * 68)
    print("SECURITY EVENT INDICATORS")
    print("-" * 68)
    print(f"Note: {security_result.note}")

    if not security_result.alerts:
        print("\nNo suspicious patterns crossed the configured thresholds.")
        return

    for index, alert in enumerate(security_result.alerts, start=1):
        print(f"\n[{index}] {alert.rule_id} | {alert.severity} | {alert.title}")
        if alert.ip_address:
            print(f"    IP Address    : {alert.ip_address}")
        if alert.time_window:
            print(f"    Time Window   : {alert.time_window}")
        lines_str = ", ".join(str(line_no) for line_no in alert.evidence_lines)
        print(f"    Evidence Count: {alert.evidence_count} (lines: {lines_str})")
        print(f"    Why Flagged   : {alert.explanation}")
        print(f"    Next Step     : {alert.recommendation}")
        print("    Sample Events :")
        for sample in alert.sample_events:
            print(f"      - {sample}")


def print_entries(entries: list[LogEntry], max_entries: int) -> None:
    """Print matching log entries concisely."""
    print("\n" + "-" * 68)
    print(f"MATCHING LOG ENTRIES ({len(entries)})")
    print("-" * 68)
    if not entries:
        print("No log entries matched your filters.")
        return

    shown = entries[:max_entries]
    for entry in shown:
        ip_part = f" | IP={entry.ip_address}" if entry.ip_address else ""
        print(
            f"L{entry.line_number:<4} {entry.timestamp_str} [{entry.level:<8}] "
            f"{entry.source} ({entry.event_type}){ip_part}: {entry.message}"
        )

    remaining = len(entries) - len(shown)
    if remaining > 0:
        print(f"... and {remaining} more matching entries (use --max-entries to show more).")


def print_unparsed(parse_result: ParseResult, show_details: bool) -> None:
    """Report unparsed lines clearly without silently ignoring them."""
    count = len(parse_result.unparsed_entries)
    if count == 0:
        return

    print("\n" + "-" * 68)
    print(f"UNPARSED LINES ({count})")
    print("-" * 68)
    if show_details:
        for item in parse_result.unparsed_entries:
            print(f"L{item.line_number:<4} {item.reason}")
            print(f"      Raw: {item.raw_line}")
    else:
        line_numbers = ", ".join(str(item.line_number) for item in parse_result.unparsed_entries)
        print(
            f"{count} line(s) could not be parsed (line numbers: {line_numbers}). "
            "Use --show-unparsed to inspect them."
        )


def main(argv: list[str] | None = None) -> int:
    """Run the CLI workflow and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        parse_result = parse_log_file(args.file)
    except (FileNotFoundError, IsADirectoryError, PermissionError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if parse_result.total_lines == 0 or (
        not parse_result.entries and not parse_result.unparsed_entries
    ):
        print(f"Warning: The log file '{parse_result.file_path}' is empty.")
        return 0

    try:
        criteria = FilterCriteria(
            level=args.level,
            start_time=parse_datetime_input(args.start_time, is_end=False)
            if args.start_time
            else None,
            end_time=parse_datetime_input(args.end_time, is_end=True)
            if args.end_time
            else None,
            ip_address=args.ip,
            keyword=args.keyword,
            event_type=args.event_type,
        )
        active_filters = criteria.active_descriptions()
        selected_entries = (
            filter_entries(parse_result.entries, criteria)
            if active_filters
            else parse_result.entries
        )

        security_config = SecurityConfig(
            failed_login_threshold=args.failed_login_threshold,
            ip_failed_login_threshold=args.ip_failed_threshold,
            failed_login_window_minutes=args.login_window,
            failed_before_success_threshold=args.failed_before_success,
            error_burst_threshold=args.error_burst_threshold,
            error_burst_window_minutes=args.error_window,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    stats = compute_statistics(
        selected_entries,
        unparsed_count=len(parse_result.unparsed_entries),
        blank_lines=parse_result.blank_lines,
    )

    print_statistics(parse_result, stats, active_filters)

    if args.show_entries or active_filters:
        print_entries(selected_entries, max_entries=max(1, args.max_entries))

    security_result: SecurityAnalysisResult | None = None
    if args.detect_security or args.export or args.notify_admin:
        security_result = detect_security_events(selected_entries, config=security_config)

    if args.detect_security and security_result is not None:
        print_security_results(security_result)
    elif not args.export and not args.notify_admin:
        print("\nTip: Add --detect-security to scan for suspicious patterns.")

    print_unparsed(parse_result, show_details=args.show_unparsed)

    if args.notify_admin and security_result is not None:
        print("\n" + format_admin_alert_message(parse_result, security_result, args.admin_email))
        try:
            alert_path = generate_admin_alert_report(
                parse_result=parse_result,
                security_result=security_result,
                output_dir=args.output_dir,
                admin_email=args.admin_email,
            )
            print(f"[ADMIN ALERT] Saved offline preview to: {alert_path}")
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

    if args.export and security_result is not None:
        formats = ("csv", "json", "txt") if args.export == "all" else (args.export,)
        if args.output and len(formats) > 1:
            print(
                "Error: --output can only be used with a single export format, not 'all'.",
                file=sys.stderr,
            )
            return 1

        print("\n" + "-" * 68)
        print("GENERATED REPORTS")
        print("-" * 68)
        try:
            for fmt in formats:
                report_path = generate_report(
                    parse_result=parse_result,
                    stats=stats,
                    security_result=security_result,
                    output_format=fmt,
                    filtered_entries=selected_entries,
                    output_path=args.output if len(formats) == 1 else None,
                    output_dir=args.output_dir,
                    filters_applied=active_filters,
                )
                print(f"  [{fmt.upper():<4}] Saved to: {report_path}")
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

    print("=" * 68)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
