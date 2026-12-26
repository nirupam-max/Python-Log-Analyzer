"""Unit tests for analyzer.security_detector."""

from __future__ import annotations

import unittest

from analyzer.log_parser import LogEntry, parse_log_line
from analyzer.security_detector import SecurityConfig, detect_security_events


def _parse_lines(lines: list[str]) -> list[LogEntry]:
    entries: list[LogEntry] = []
    for index, line in enumerate(lines, start=1):
        parsed = parse_log_line(line, index, default_year=2026)
        assert isinstance(parsed, LogEntry)
        entries.append(parsed)
    return entries


class TestSecurityDetector(unittest.TestCase):
    """Tests for threshold-based cybersecurity event detection."""

    def test_single_failed_login_is_not_flagged_as_attack(self) -> None:
        entries = _parse_lines([
            "2026-10-12 09:00:00 [WARNING] sshd: Failed password for user alice from 10.0.0.2",
            "2026-10-12 09:00:30 [INFO] sshd: Accepted password for user alice from 10.0.0.2",
        ])
        result = detect_security_events(entries, SecurityConfig(failed_login_threshold=3, ip_failed_login_threshold=3))
        rule_ids = [alert.rule_id for alert in result.alerts]

        self.assertNotIn("SEC-001", rule_ids)
        self.assertNotIn("SEC-002", rule_ids)

    def test_repeated_failed_logins_from_same_ip_are_flagged(self) -> None:
        entries = _parse_lines([
            "2026-10-12 09:01:00 [ERROR] auth: Failed login for user admin from 203.0.113.45",
            "2026-10-12 09:02:00 [ERROR] auth: Failed login for user admin from 203.0.113.45",
            "2026-10-12 09:03:00 [ERROR] auth: Failed login for user root from 203.0.113.45",
        ])
        result = detect_security_events(entries, SecurityConfig(failed_login_threshold=3, ip_failed_login_threshold=3))
        rule_ids = [alert.rule_id for alert in result.alerts]

        self.assertIn("SEC-001", rule_ids)
        self.assertIn("SEC-002", rule_ids)
        ip_alert = next(alert for alert in result.alerts if alert.rule_id == "SEC-002")
        self.assertEqual(ip_alert.ip_address, "203.0.113.45")
        self.assertEqual(ip_alert.evidence_count, 3)

    def test_failed_logins_outside_time_window_are_not_grouped(self) -> None:
        entries = _parse_lines([
            "2026-10-12 09:00:00 [ERROR] auth: Failed login for user admin from 192.168.1.10",
            "2026-10-12 10:00:00 [ERROR] auth: Failed login for user admin from 192.168.1.10",
            "2026-10-12 11:00:00 [ERROR] auth: Failed login for user admin from 192.168.1.10",
        ])
        config = SecurityConfig(
            failed_login_threshold=3,
            ip_failed_login_threshold=3,
            failed_login_window_minutes=10,
        )
        result = detect_security_events(entries, config)
        rule_ids = [alert.rule_id for alert in result.alerts]

        self.assertNotIn("SEC-001", rule_ids)
        self.assertNotIn("SEC-002", rule_ids)

    def test_error_burst_and_suspicious_access_and_privilege(self) -> None:
        entries = _parse_lines([
            "2026-10-14 14:10:00 [ERROR] db: Timeout",
            "2026-10-14 14:10:30 [ERROR] db: Timeout",
            "2026-10-14 14:11:00 [ERROR] db: Timeout",
            "2026-10-14 14:11:30 [ERROR] db: Timeout",
            "2026-10-14 14:12:00 [CRITICAL] app: Service crashed",
            "2026-10-14 14:12:10 [WARNING] web: Request for ../../etc/passwd from 198.51.100.77",
            "Oct 14 14:12:20 host sudo[100]: alice : COMMAND=/usr/sbin/usermod -aG sudo bob",
        ])
        result = detect_security_events(entries)
        rule_ids = {alert.rule_id for alert in result.alerts}

        self.assertIn("SEC-003", rule_ids)
        self.assertIn("SEC-004", rule_ids)
        self.assertIn("SEC-005", rule_ids)

    def test_five_failed_logins_then_success_triggers_sec_006(self) -> None:
        entries = _parse_lines([
            "2026-10-12 09:00:00 [ERROR] demo_auth: Failed login for user alice from 192.168.1.50",
            "2026-10-12 09:00:20 [ERROR] demo_auth: Failed login for user alice from 192.168.1.50",
            "2026-10-12 09:00:40 [ERROR] demo_auth: Failed login for user alice from 192.168.1.50",
            "2026-10-12 09:01:00 [ERROR] demo_auth: Failed login for user alice from 192.168.1.50",
            "2026-10-12 09:01:20 [ERROR] demo_auth: Failed login for user alice from 192.168.1.50",
            "2026-10-12 09:01:40 [INFO] demo_auth: Successful login for user alice from 192.168.1.50",
        ])
        result = detect_security_events(entries)
        sec_006 = [alert for alert in result.alerts if alert.rule_id == "SEC-006"]

        self.assertEqual(len(sec_006), 1)
        alert = sec_006[0]
        self.assertEqual(alert.severity, "CRITICAL")
        self.assertEqual(alert.ip_address, "192.168.1.50")
        self.assertEqual(alert.evidence_count, 6)
        self.assertIn("alice", alert.explanation)

    def test_single_failed_then_success_does_not_trigger_sec_006(self) -> None:
        entries = _parse_lines([
            "2026-10-12 09:00:00 [WARNING] sshd: Failed password for user bob from 10.0.0.22",
            "2026-10-12 09:00:25 [INFO] sshd: Accepted password for user bob from 10.0.0.22",
        ])
        result = detect_security_events(entries)
        rule_ids = [alert.rule_id for alert in result.alerts]
        self.assertNotIn("SEC-006", rule_ids)

    def test_failed_logins_then_root_success_triggers_sec_006(self) -> None:
        entries = _parse_lines([
            "2026-10-12 09:00:00 [ERROR] sshd: Failed password for root from 203.0.113.99",
            "2026-10-12 09:00:30 [ERROR] sshd: Failed password for root from 203.0.113.99",
            "2026-10-12 09:01:00 [ERROR] sshd: Failed password for root from 203.0.113.99",
            "2026-10-12 09:01:30 [CRITICAL] sshd: Accepted password for root from 203.0.113.99 port 60122 ssh2",
        ])
        result = detect_security_events(entries)
        sec_006 = [alert for alert in result.alerts if alert.rule_id == "SEC-006"]
        self.assertEqual(len(sec_006), 1)
        self.assertEqual(sec_006[0].severity, "CRITICAL")
        self.assertEqual(sec_006[0].ip_address, "203.0.113.99")

    def test_invalid_threshold_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            SecurityConfig(failed_login_threshold=0)


if __name__ == "__main__":
    unittest.main()
