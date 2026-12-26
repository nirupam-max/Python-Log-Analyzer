"""Unit tests for filtering and report generation."""

from __future__ import annotations

import csv
from datetime import datetime
import json
from pathlib import Path
import tempfile
import unittest

from analyzer.filters import FilterCriteria, filter_entries, parse_datetime_input
from analyzer.log_parser import parse_log_file
from analyzer.log_statistics import compute_statistics
from analyzer.report_generator import generate_admin_alert_report, generate_report
from analyzer.security_detector import detect_security_events


class TestFiltersAndReports(unittest.TestCase):
    """Tests for search/filtering and CSV/JSON/TXT report export."""

    def _create_sample_file(self, folder: Path) -> Path:
        sample = folder / "sample.log"
        sample.write_text(
            "\n".join([
                "2026-10-12 09:00:00 [INFO] auth: Accepted password for user alice from 10.0.0.1",
                "2026-10-12 09:02:00 [ERROR] auth: Failed login for user admin from 192.168.1.10",
                "2026-10-12 09:03:00 [ERROR] auth: Failed login for user admin from 192.168.1.10",
                "2026-10-12 09:04:00 [ERROR] auth: Failed login for user admin from 192.168.1.10",
                "2026-10-13 11:00:00 [WARNING] web: Unauthorized access to /admin from 198.51.100.5",
                "CORRUPTED LINE",
            ]),
            encoding="utf-8",
        )
        return sample

    def test_combined_filters(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = self._create_sample_file(Path(tmpdir))
            parsed = parse_log_file(log_path)

            by_level = filter_entries(parsed.entries, FilterCriteria(level="ERROR"))
            self.assertEqual(len(by_level), 3)

            by_ip = filter_entries(parsed.entries, FilterCriteria(ip_address="192.168.1.10"))
            self.assertEqual(len(by_ip), 3)

            by_keyword = filter_entries(parsed.entries, FilterCriteria(keyword="/admin"))
            self.assertEqual(len(by_keyword), 1)

            by_event = filter_entries(parsed.entries, FilterCriteria(event_type="SUCCESS_LOGIN"))
            self.assertEqual(len(by_event), 1)

            by_date = filter_entries(
                parsed.entries,
                FilterCriteria(
                    start_time=parse_datetime_input("2026-10-12"),
                    end_time=parse_datetime_input("2026-10-12", is_end=True),
                ),
            )
            self.assertEqual(len(by_date), 4)
            self.assertEqual(
                parse_datetime_input("2026-10-12", is_end=True),
                datetime(2026, 10, 12, 23, 59, 59),
            )

    def test_generate_csv_json_and_txt_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            log_path = self._create_sample_file(tmp)
            report_dir = tmp / "reports"

            parsed = parse_log_file(log_path)
            stats = compute_statistics(
                parsed.entries,
                unparsed_count=len(parsed.unparsed_entries),
                blank_lines=parsed.blank_lines,
            )
            security = detect_security_events(parsed.entries)

            # JSON report
            json_path = generate_report(parsed, stats, security, "json", output_dir=report_dir)
            self.assertTrue(json_path.exists())
            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(data["statistics"]["total_entries"], 5)
            self.assertGreaterEqual(data["security_analysis"]["total_alerts"], 2)
            self.assertEqual(len(data["unparsed_entries"]), 1)

            # CSV report
            csv_path = generate_report(parsed, stats, security, "csv", output_dir=report_dir)
            self.assertTrue(csv_path.exists())
            with csv_path.open("r", encoding="utf-8", newline="") as handle:
                rows = list(csv.DictReader(handle))
            record_types = {row["record_type"] for row in rows}
            self.assertIn("SUMMARY", record_types)
            self.assertIn("SECURITY_ALERT", record_types)
            self.assertIn("LOG_ENTRY", record_types)
            self.assertIn("UNPARSED_LINE", record_types)

            # TXT report
            txt_path = generate_report(parsed, stats, security, "txt", output_dir=report_dir)
            self.assertTrue(txt_path.exists())
            txt_content = txt_path.read_text(encoding="utf-8")
            self.assertIn("1. LOG STATISTICS", txt_content)
            self.assertIn("2. SECURITY EVENT INDICATORS", txt_content)
            self.assertIn("3. RELEVANT LOG ENTRIES", txt_content)

    def test_generate_admin_alert_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            log_path = self._create_sample_file(tmp)
            report_dir = tmp / "reports"

            parsed = parse_log_file(log_path)
            security = detect_security_events(parsed.entries)
            alert_path = generate_admin_alert_report(
                parsed,
                security,
                output_dir=report_dir,
                admin_email="soc-admin@example.local",
            )
            self.assertTrue(alert_path.exists())
            content = alert_path.read_text(encoding="utf-8")
            self.assertIn("To          : soc-admin@example.local", content)
            self.assertIn("Flagged IPs : ", content)
            self.assertIn("192.168.1.10", content)

    def test_refuses_to_overwrite_source_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = self._create_sample_file(Path(tmpdir))
            parsed = parse_log_file(log_path)
            stats = compute_statistics(parsed.entries)
            security = detect_security_events(parsed.entries)

            with self.assertRaises(ValueError):
                generate_report(parsed, stats, security, "txt", output_path=log_path)


if __name__ == "__main__":
    unittest.main()
