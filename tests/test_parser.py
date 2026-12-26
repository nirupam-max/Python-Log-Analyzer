"""Unit tests for analyzer.log_parser."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
import tempfile
import unittest

from analyzer.log_parser import (
    LogEntry,
    UnparsedEntry,
    extract_ip_address,
    parse_log_file,
    parse_log_line,
)


class TestLogParser(unittest.TestCase):
    """Tests for normal log parsing, invalid entries, and file handling."""

    def test_parse_standard_bracketed_log(self) -> None:
        line = "2026-10-12 09:15:23 [ERROR] auth_service: Failed login for user admin from 192.168.1.10"
        entry = parse_log_line(line, line_number=1)

        self.assertIsInstance(entry, LogEntry)
        assert isinstance(entry, LogEntry)
        self.assertEqual(entry.timestamp, datetime(2026, 10, 12, 9, 15, 23))
        self.assertEqual(entry.level, "ERROR")
        self.assertEqual(entry.source, "auth_service")
        self.assertEqual(entry.ip_address, "192.168.1.10")
        self.assertEqual(entry.event_type, "FAILED_LOGIN")
        self.assertEqual(entry.log_format, "standard")

    def test_parse_bracketed_warning_and_critical_levels(self) -> None:
        warn_line = "2026-10-12 09:05:00 [WARNING] auth_service: Account locked for user admin from 192.168.1.10"
        crit_line = "[2026-10-12 09:06:00] CRITICAL [kernel] Out of memory"

        warn_entry = parse_log_line(warn_line, line_number=1)
        crit_entry = parse_log_line(crit_line, line_number=2)

        self.assertIsInstance(warn_entry, LogEntry)
        assert isinstance(warn_entry, LogEntry)
        self.assertEqual(warn_entry.level, "WARNING")
        self.assertEqual(warn_entry.source, "auth_service")
        self.assertEqual(warn_entry.message, "Account locked for user admin from 192.168.1.10")

        self.assertIsInstance(crit_entry, LogEntry)
        assert isinstance(crit_entry, LogEntry)
        self.assertEqual(crit_entry.level, "CRITICAL")
        self.assertEqual(crit_entry.source, "kernel")
        self.assertEqual(crit_entry.message, "Out of memory")

    def test_parse_pipe_and_dash_standard_variants(self) -> None:
        pipe_line = "2026-10-14 14:05:22 | WARN | db_service | Slow query detected"
        dash_line = "2026-10-14T14:07:40Z INFO api_gateway - Request completed for 10.0.0.5"

        pipe_entry = parse_log_line(pipe_line, line_number=1)
        dash_entry = parse_log_line(dash_line, line_number=2)

        self.assertIsInstance(pipe_entry, LogEntry)
        assert isinstance(pipe_entry, LogEntry)
        self.assertEqual(pipe_entry.level, "WARNING")
        self.assertEqual(pipe_entry.source, "db_service")

        self.assertIsInstance(dash_entry, LogEntry)
        assert isinstance(dash_entry, LogEntry)
        self.assertEqual(dash_entry.level, "INFO")
        self.assertEqual(dash_entry.source, "api_gateway")
        self.assertEqual(dash_entry.ip_address, "10.0.0.5")

    def test_parse_level_first_log(self) -> None:
        line = "ERROR 2026-10-14 14:13:10 cache_service: Redis connection refused on 10.0.0.40"
        entry = parse_log_line(line, line_number=5)

        self.assertIsInstance(entry, LogEntry)
        assert isinstance(entry, LogEntry)
        self.assertEqual(entry.level, "ERROR")
        self.assertEqual(entry.source, "cache_service")
        self.assertEqual(entry.ip_address, "10.0.0.40")
        self.assertEqual(entry.log_format, "level_first")

    def test_parse_syslog_format(self) -> None:
        line = "Oct 12 09:10:11 lab-server sshd[2410]: Failed password for invalid user guest from 203.0.113.45 port 54001 ssh2"
        entry = parse_log_line(line, line_number=9, default_year=2026)

        self.assertIsInstance(entry, LogEntry)
        assert isinstance(entry, LogEntry)
        self.assertEqual(entry.timestamp, datetime(2026, 10, 12, 9, 10, 11))
        self.assertEqual(entry.level, "WARNING")
        self.assertEqual(entry.source, "sshd[2410]")
        self.assertEqual(entry.ip_address, "203.0.113.45")
        self.assertEqual(entry.event_type, "FAILED_LOGIN")
        self.assertEqual(entry.log_format, "syslog")

    def test_parse_web_access_log_and_url_decoding(self) -> None:
        line = '192.0.2.88 - - [14/Oct/2026:14:16:15 +0530] "GET /search?q=1%20UNION%20SELECT%20* HTTP/1.1" 403 310'
        entry = parse_log_line(line, line_number=15)

        self.assertIsInstance(entry, LogEntry)
        assert isinstance(entry, LogEntry)
        self.assertEqual(entry.ip_address, "192.0.2.88")
        self.assertEqual(entry.level, "WARNING")
        self.assertEqual(entry.event_type, "SUSPICIOUS_ACCESS")
        self.assertEqual(entry.log_format, "web_access")

    def test_invalid_log_line_returns_unparsed_entry(self) -> None:
        line = "not a real log entry at all"
        result = parse_log_line(line, line_number=7)

        self.assertIsInstance(result, UnparsedEntry)
        assert isinstance(result, UnparsedEntry)
        self.assertEqual(result.line_number, 7)
        self.assertEqual(result.raw_line, line)

    def test_extract_ip_rejects_invalid_ip_numbers(self) -> None:
        self.assertIsNone(extract_ip_address("Error code 999.999.999.999 at 09:15:23"))
        self.assertEqual(extract_ip_address("Login from 192.168.1.10 succeeded"), "192.168.1.10")

    def test_parse_empty_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            empty_path = Path(tmpdir) / "empty.log"
            empty_path.write_text("", encoding="utf-8")

            result = parse_log_file(empty_path)
            self.assertEqual(result.total_lines, 0)
            self.assertEqual(result.entries, [])
            self.assertEqual(result.unparsed_entries, [])

    def test_parse_file_does_not_modify_original(self) -> None:
        content = "2026-10-12 08:00:00 [INFO] app: Startup\nINVALID LINE\n"
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "sample.txt"
            log_path.write_text(content, encoding="utf-8")

            result = parse_log_file(log_path)
            self.assertEqual(len(result.entries), 1)
            self.assertEqual(len(result.unparsed_entries), 1)
            self.assertEqual(log_path.read_text(encoding="utf-8"), content)

    def test_missing_and_unsupported_file_errors(self) -> None:
        with self.assertRaises(FileNotFoundError):
            parse_log_file("does_not_exist_12345.log")

        with tempfile.TemporaryDirectory() as tmpdir:
            bad_ext = Path(tmpdir) / "data.csv"
            bad_ext.write_text("a,b,c\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                parse_log_file(bad_ext)


if __name__ == "__main__":
    unittest.main()
