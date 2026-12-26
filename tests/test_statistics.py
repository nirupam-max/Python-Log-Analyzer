"""Unit tests for analyzer.log_statistics."""

from __future__ import annotations

import unittest

from analyzer.log_parser import LogEntry, parse_log_line
from analyzer.log_statistics import compute_statistics


class TestLogStatistics(unittest.TestCase):
    """Tests for summary counts, top errors, and top source IPs."""

    def test_compute_statistics_counts_levels_errors_and_ips(self) -> None:
        raw_lines = [
            "2026-10-12 10:00:00 [INFO] app: Started",
            "2026-10-12 10:01:00 [WARNING] auth: Slow response from 10.0.0.5",
            "2026-10-12 10:02:00 [ERROR] db: Connection timeout from 10.0.0.5",
            "2026-10-12 10:03:00 [ERROR] db: Connection timeout from 10.0.0.5",
            "2026-10-12 10:04:00 [CRITICAL] app: Out of memory on 10.0.0.9",
        ]
        entries = []
        for idx, line in enumerate(raw_lines, start=1):
            parsed = parse_log_line(line, idx)
            assert isinstance(parsed, LogEntry)
            entries.append(parsed)

        stats = compute_statistics(entries, unparsed_count=2, blank_lines=1, top_n=2)

        self.assertEqual(stats.total_entries, 5)
        self.assertEqual(stats.unparsed_count, 2)
        self.assertEqual(stats.blank_lines, 1)
        self.assertEqual(stats.level_counts["INFO"], 1)
        self.assertEqual(stats.level_counts["WARNING"], 1)
        self.assertEqual(stats.level_counts["ERROR"], 2)
        self.assertEqual(stats.level_counts["CRITICAL"], 1)
        self.assertEqual(stats.top_error_messages[0], ("Connection timeout from 10.0.0.5", 2))
        self.assertEqual(stats.top_ip_addresses[0], ("10.0.0.5", 3))
        self.assertEqual(stats.earliest_timestamp, "2026-10-12 10:00:00")
        self.assertEqual(stats.latest_timestamp, "2026-10-12 10:04:00")

    def test_compute_statistics_on_empty_list(self) -> None:
        stats = compute_statistics([])
        self.assertEqual(stats.total_entries, 0)
        self.assertEqual(stats.level_counts["INFO"], 0)
        self.assertEqual(stats.level_counts["ERROR"], 0)
        self.assertEqual(stats.top_error_messages, [])
        self.assertEqual(stats.top_ip_addresses, [])
        self.assertIsNone(stats.earliest_timestamp)


if __name__ == "__main__":
    unittest.main()
