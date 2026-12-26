"""Rule-based cybersecurity event detection with configurable thresholds.

Important design principle:
A single failed login or admin command is NOT automatically labeled an attack.
Each alert explains WHY the event sequence was flagged, includes the exact log
line evidence, and notes benign explanations that an analyst should rule out.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta
import re
from urllib.parse import unquote

from analyzer.log_parser import LogEntry, SUCCESS_LOGIN_PATTERNS

USERNAME_PATTERN = re.compile(
    r"\b(?:for\s+(?:invalid|nonexistent|unknown)?\s*user|for\s+user|for|user)\s+['\"]?([A-Za-z0-9._\-]+)['\"]?",
    re.IGNORECASE,
)

# Words that may follow 'for' or 'user' but are not usernames.
_NON_USERNAMES = {"invalid", "nonexistent", "unknown", "user", "login", "root-cause", "client"}

ANALYSIS_NOTE = (
    "These alerts are potential security indicators, not confirmed attacks. "
    "Always verify context such as authorized maintenance, user typos, or "
    "misconfigured services before taking incident-response action."
)

# Specific suspicious indicators with human-readable descriptions.
SUSPICIOUS_RULES: list[tuple[str, tuple[str, ...]]] = [
    ("path traversal", ("../", "..\\", "directory traversal")),
    ("sensitive file/path probing", ("/etc/passwd", "/etc/shadow", "/.env", "/.git", "/wp-login", "/wp-admin", "/phpmyadmin")),
    ("SQL injection-like pattern", ("union select", "' or '1'='1", "1=1", "sql injection")),
    ("cross-site scripting (XSS) pattern", ("<script",)),
    ("command shell attempt", ("cmd.exe", "/bin/sh")),
    ("invalid/nonexistent user probe", ("invalid user", "nonexistent user", "unknown user")),
    ("unauthorized/forbidden access", ("unauthorized access", "forbidden", "http 401 ", "http 403 ", "blocked access")),
    ("possible network scan", ("port scan",)),
]


@dataclass
class SecurityConfig:
    """Configurable thresholds used by the security event detector."""

    failed_login_threshold: int = 3
    ip_failed_login_threshold: int = 3
    failed_login_window_minutes: int = 10
    failed_before_success_threshold: int = 3
    error_burst_threshold: int = 5
    error_burst_window_minutes: int = 5
    suspicious_access_threshold: int = 1

    def __post_init__(self) -> None:
        if self.failed_login_threshold < 1:
            raise ValueError("failed_login_threshold must be at least 1")
        if self.ip_failed_login_threshold < 1:
            raise ValueError("ip_failed_login_threshold must be at least 1")
        if self.failed_login_window_minutes < 1:
            raise ValueError("failed_login_window_minutes must be at least 1")
        if self.failed_before_success_threshold < 1:
            raise ValueError("failed_before_success_threshold must be at least 1")
        if self.error_burst_threshold < 1:
            raise ValueError("error_burst_threshold must be at least 1")
        if self.error_burst_window_minutes < 1:
            raise ValueError("error_burst_window_minutes must be at least 1")
        if self.suspicious_access_threshold < 1:
            raise ValueError("suspicious_access_threshold must be at least 1")

    def to_dict(self) -> dict[str, int]:
        """Return threshold configuration as a dictionary."""
        return {
            "failed_login_threshold": self.failed_login_threshold,
            "ip_failed_login_threshold": self.ip_failed_login_threshold,
            "failed_login_window_minutes": self.failed_login_window_minutes,
            "failed_before_success_threshold": self.failed_before_success_threshold,
            "error_burst_threshold": self.error_burst_threshold,
            "error_burst_window_minutes": self.error_burst_window_minutes,
            "suspicious_access_threshold": self.suspicious_access_threshold,
        }


@dataclass
class SecurityAlert:
    """Represents a single flagged security indicator with supporting evidence."""

    rule_id: str
    title: str
    severity: str
    explanation: str
    recommendation: str
    evidence_count: int
    evidence_lines: list[int]
    sample_events: list[str]
    ip_address: str | None = None
    time_window: str | None = None

    def to_dict(self) -> dict[str, object]:
        """Convert this alert into a JSON-serializable dictionary."""
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "ip_address": self.ip_address,
            "time_window": self.time_window,
            "evidence_count": self.evidence_count,
            "evidence_lines": self.evidence_lines,
            "explanation": self.explanation,
            "recommendation": self.recommendation,
            "sample_events": self.sample_events,
        }


@dataclass
class SecurityAnalysisResult:
    """Groups all detected alerts with the thresholds used to find them."""

    alerts: list[SecurityAlert] = field(default_factory=list)
    config: SecurityConfig = field(default_factory=SecurityConfig)
    note: str = ANALYSIS_NOTE

    def to_dict(self) -> dict[str, object]:
        """Convert the full security analysis into a dictionary."""
        return {
            "total_alerts": len(self.alerts),
            "note": self.note,
            "thresholds": self.config.to_dict(),
            "alerts": [alert.to_dict() for alert in self.alerts],
        }


def _find_best_time_window(
    entries: list[LogEntry],
    threshold: int,
    window_minutes: int,
) -> list[LogEntry]:
    """Find the largest cluster of entries occurring within window_minutes.

    If entries lack timestamps, falls back to checking total count only.
    Returns an empty list when the threshold is not met.
    """
    if len(entries) < threshold:
        return []

    timestamped = sorted(
        (entry for entry in entries if entry.timestamp is not None),
        key=lambda item: item.timestamp,  # type: ignore[arg-type, return-value]
    )

    if not timestamped:
        return entries if len(entries) >= threshold else []

    window = timedelta(minutes=window_minutes)
    best_cluster: list[LogEntry] = []
    left = 0

    for right in range(len(timestamped)):
        current_time = timestamped[right].timestamp
        while (
            left < right
            and current_time is not None
            and timestamped[left].timestamp is not None
            and (current_time - timestamped[left].timestamp) > window
        ):
            left += 1

        cluster = timestamped[left : right + 1]
        if len(cluster) >= threshold and len(cluster) > len(best_cluster):
            best_cluster = cluster

    return best_cluster


def _format_time_window(entries: list[LogEntry]) -> str | None:
    """Format earliest and latest timestamps for a cluster of entries."""
    times = [entry.timestamp for entry in entries if entry.timestamp is not None]
    if not times:
        return "Timestamps unavailable"
    start = min(times).isoformat(sep=" ")
    end = max(times).isoformat(sep=" ")
    return start if start == end else f"{start} to {end}"


def _sample_lines(entries: list[LogEntry], limit: int = 5) -> list[str]:
    """Build concise evidence strings with line numbers."""
    return [f"Line {entry.line_number}: {entry.raw_line}" for entry in entries[:limit]]


def _detect_repeated_failed_logins(
    entries: list[LogEntry],
    config: SecurityConfig,
) -> list[SecurityAlert]:
    """Detect overall repeated failed logins and per-IP failed login bursts."""
    alerts: list[SecurityAlert] = []
    failed_entries = [entry for entry in entries if entry.event_type == "FAILED_LOGIN"]

    if not failed_entries:
        return alerts

    # Rule SEC-001: Overall repeated failed login attempts within time window.
    overall_cluster = _find_best_time_window(
        failed_entries,
        threshold=config.failed_login_threshold,
        window_minutes=config.failed_login_window_minutes,
    )
    if overall_cluster:
        severity = "HIGH" if len(overall_cluster) >= config.failed_login_threshold * 2 else "MEDIUM"
        alerts.append(
            SecurityAlert(
                rule_id="SEC-001",
                title="Repeated failed login attempts detected",
                severity=severity,
                explanation=(
                    f"{len(overall_cluster)} failed login attempts occurred within a "
                    f"{config.failed_login_window_minutes}-minute window "
                    f"(threshold: {config.failed_login_threshold}). "
                    "A single typo is normal, but repeated failures in a short span may "
                    "indicate password guessing, credential stuffing, or a misconfigured script."
                ),
                recommendation=(
                    "Review whether the targeted usernames are valid accounts and check "
                    "if any failed logins were followed by a successful login."
                ),
                evidence_count=len(overall_cluster),
                evidence_lines=[entry.line_number for entry in overall_cluster],
                sample_events=_sample_lines(overall_cluster),
                time_window=_format_time_window(overall_cluster),
            )
        )

    # Rule SEC-002: Multiple failed logins from the same IP address.
    by_ip: dict[str, list[LogEntry]] = defaultdict(list)
    for entry in failed_entries:
        if entry.ip_address:
            by_ip[entry.ip_address].append(entry)

    for ip_address in sorted(by_ip):
        ip_cluster = _find_best_time_window(
            by_ip[ip_address],
            threshold=config.ip_failed_login_threshold,
            window_minutes=config.failed_login_window_minutes,
        )
        if ip_cluster:
            severity = (
                "HIGH"
                if len(ip_cluster) >= config.ip_failed_login_threshold * 2
                else "MEDIUM"
            )
            alerts.append(
                SecurityAlert(
                    rule_id="SEC-002",
                    title=f"Multiple failed login attempts from IP {ip_address}",
                    severity=severity,
                    ip_address=ip_address,
                    explanation=(
                        f"IP address {ip_address} generated {len(ip_cluster)} failed login "
                        f"attempts within {config.failed_login_window_minutes} minutes "
                        f"(threshold: {config.ip_failed_login_threshold}). "
                        "This pattern is common in brute-force attempts, though it can also "
                        "happen if a legitimate user or automated client has an expired password."
                    ),
                    recommendation=(
                        "Verify ownership of this IP address. Consider rate-limiting or "
                        "temporary blocking if the source is unauthorized."
                    ),
                    evidence_count=len(ip_cluster),
                    evidence_lines=[entry.line_number for entry in ip_cluster],
                    sample_events=_sample_lines(ip_cluster),
                    time_window=_format_time_window(ip_cluster),
                )
            )

    return alerts


def _detect_suspicious_access(
    entries: list[LogEntry],
    config: SecurityConfig,
) -> list[SecurityAlert]:
    """Identify suspicious access indicators such as traversal or sensitive probes."""
    grouped: dict[str, list[LogEntry]] = defaultdict(list)

    for entry in entries:
        lower = unquote(entry.message).lower()
        matched_label = None
        for label, patterns in SUSPICIOUS_RULES:
            if any(pattern in lower for pattern in patterns):
                matched_label = label
                break

        if matched_label:
            grouped[matched_label].append(entry)

    alerts: list[SecurityAlert] = []
    for label in sorted(grouped):
        matched_entries = grouped[label]
        if len(matched_entries) < config.suspicious_access_threshold:
            continue

        if label in ("path traversal", "SQL injection-like pattern", "cross-site scripting (XSS) pattern", "command shell attempt"):
            severity = "HIGH"
        elif len(matched_entries) >= 3:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        unique_ips = sorted({e.ip_address for e in matched_entries if e.ip_address})
        ip_summary = ", ".join(unique_ips) if unique_ips else "unknown source"

        alerts.append(
            SecurityAlert(
                rule_id="SEC-003",
                title=f"Suspicious access indicator: {label}",
                severity=severity,
                ip_address=unique_ips[0] if len(unique_ips) == 1 else None,
                explanation=(
                    f"Found {len(matched_entries)} log event(s) matching '{label}' "
                    f"(source IP(s): {ip_summary}). These patterns are frequently used "
                    "during reconnaissance or web/authentication probing, though they can "
                    "also result from authorized security testing or mistyped URLs."
                ),
                recommendation=(
                    "Inspect the request paths and HTTP status codes to confirm whether "
                    "the server blocked the attempts and whether the source IP is expected."
                ),
                evidence_count=len(matched_entries),
                evidence_lines=[entry.line_number for entry in matched_entries],
                sample_events=_sample_lines(matched_entries),
                time_window=_format_time_window(matched_entries),
            )
        )

    return alerts


def _detect_privilege_activity(entries: list[LogEntry]) -> list[SecurityAlert]:
    """Flag privilege escalation or administrator-level actions for review."""
    priv_entries = [entry for entry in entries if entry.event_type == "PRIVILEGE_CHANGE"]
    if not priv_entries:
        return []

    high_risk_terms = (
        "sudoers",
        "added to sudo",
        "added to administrators",
        "chmod 777",
        "privilege escalation",
        "root login",
        "accepted password for root",
        "usermod",
        "useradd",
    )
    has_high_risk = any(
        any(term in entry.message.lower() for term in high_risk_terms)
        for entry in priv_entries
    )
    severity = "HIGH" if has_high_risk else "MEDIUM"

    return [
        SecurityAlert(
            rule_id="SEC-004",
            title="Unusual privilege or administrator activity",
            severity=severity,
            explanation=(
                f"Detected {len(priv_entries)} event(s) involving elevated privileges or "
                "administrative actions (such as sudo, root logins, or group/permission "
                "changes). Privileged activity may be completely legitimate during maintenance, "
                "but unauthorized changes carry high security impact."
            ),
            recommendation=(
                "Confirm each privileged command or account change matches an approved "
                "administrator action or maintenance window."
            ),
            evidence_count=len(priv_entries),
            evidence_lines=[entry.line_number for entry in priv_entries],
            sample_events=_sample_lines(priv_entries),
            time_window=_format_time_window(priv_entries),
        )
    ]


def _detect_error_bursts(
    entries: list[LogEntry],
    config: SecurityConfig,
) -> list[SecurityAlert]:
    """Detect repeated ERROR/CRITICAL events occurring within a short window."""
    error_entries = [
        entry for entry in entries if entry.level in ("ERROR", "CRITICAL")
    ]
    cluster = _find_best_time_window(
        error_entries,
        threshold=config.error_burst_threshold,
        window_minutes=config.error_burst_window_minutes,
    )
    if not cluster:
        return []

    critical_count = sum(1 for entry in cluster if entry.level == "CRITICAL")
    severity = "CRITICAL" if critical_count > 0 else "MEDIUM"

    return [
        SecurityAlert(
            rule_id="SEC-005",
            title="Repeated errors within a short time period",
            severity=severity,
            explanation=(
                f"Recorded {len(cluster)} ERROR/CRITICAL events (including {critical_count} "
                f"CRITICAL) within {config.error_burst_window_minutes} minutes "
                f"(threshold: {config.error_burst_threshold}). Error bursts can point to "
                "service instability, resource exhaustion, misconfiguration, or an active "
                "denial-of-service or exploitation attempt."
            ),
            recommendation=(
                "Check the first error in the burst to find the root cause and verify "
                "whether affected services are still healthy."
            ),
            evidence_count=len(cluster),
            evidence_lines=[entry.line_number for entry in cluster],
            sample_events=_sample_lines(cluster),
            time_window=_format_time_window(cluster),
        )
    ]


def _extract_username(message: str) -> str | None:
    """Extract a username from common authentication log messages."""
    for match in USERNAME_PATTERN.finditer(message):
        candidate = match.group(1).strip()
        if candidate.lower() not in _NON_USERNAMES:
            return candidate
    return None


def _is_successful_login(entry: LogEntry) -> bool:
    """Check whether a log entry records a successful login (including root)."""
    if entry.event_type == "SUCCESS_LOGIN":
        return True
    lower = entry.message.lower()
    return any(pattern in lower for pattern in SUCCESS_LOGIN_PATTERNS)


def _detect_failed_then_success(
    entries: list[LogEntry],
    config: SecurityConfig,
) -> list[SecurityAlert]:
    """Detect repeated failed logins followed by a successful login (SEC-006).

    Example: 5 failed attempts from 192.168.1.50 followed by a successful login
    on the 6th attempt may indicate a successful brute-force attack or password
    guessing (though it can also be a legitimate user who finally remembered
    their password).
    """
    failed_entries = [entry for entry in entries if entry.event_type == "FAILED_LOGIN"]
    success_entries = [entry for entry in entries if _is_successful_login(entry)]

    if not failed_entries or not success_entries:
        return []

    window = timedelta(minutes=config.failed_login_window_minutes)
    alerts: list[SecurityAlert] = []
    seen_success_lines: set[int] = set()

    for success in success_entries:
        if success.line_number in seen_success_lines:
            continue

        success_user = _extract_username(success.message)
        matching_failures: list[LogEntry] = []

        for failure in failed_entries:
            # Must happen before the successful login.
            if success.timestamp is not None and failure.timestamp is not None:
                if failure.timestamp > success.timestamp:
                    continue
                if (success.timestamp - failure.timestamp) > window:
                    continue
                if failure.timestamp == success.timestamp and failure.line_number >= success.line_number:
                    continue
            elif failure.line_number >= success.line_number:
                continue

            failure_user = _extract_username(failure.message)
            same_ip = bool(success.ip_address and failure.ip_address == success.ip_address)
            same_user = bool(
                success_user and failure_user and failure_user.lower() == success_user.lower()
            )

            if same_ip or same_user:
                matching_failures.append(failure)

        if len(matching_failures) < config.failed_before_success_threshold:
            continue

        seen_success_lines.add(success.line_number)
        evidence_cluster = matching_failures + [success]
        target_user = success_user or "unknown user"
        source_ip = success.ip_address or "unknown IP"
        is_privileged_user = target_user.lower() in ("root", "admin", "administrator")
        severity = (
            "CRITICAL"
            if len(matching_failures) >= 5 or is_privileged_user
            else "HIGH"
        )

        alerts.append(
            SecurityAlert(
                rule_id="SEC-006",
                title=(
                    f"Successful login after {len(matching_failures)} failed attempts "
                    f"(user: {target_user})"
                ),
                severity=severity,
                ip_address=success.ip_address,
                explanation=(
                    f"User '{target_user}' logged in successfully from {source_ip} "
                    f"after {len(matching_failures)} failed login attempt(s) within "
                    f"{config.failed_login_window_minutes} minutes "
                    f"(threshold: {config.failed_before_success_threshold}). "
                    "This sequence should be escalated to the administrator because it "
                    "may indicate successful password guessing—or a legitimate user who "
                    "finally entered the correct password."
                ),
                recommendation=(
                    f"Notify the administrator with source IP {source_ip} and user "
                    f"'{target_user}'. Confirm whether the login was legitimate, review "
                    "actions taken after login, and consider forcing a password reset."
                ),
                evidence_count=len(evidence_cluster),
                evidence_lines=[entry.line_number for entry in evidence_cluster],
                sample_events=_sample_lines(matching_failures, limit=5)
                + [f"Line {success.line_number}: {success.raw_line}"],
                time_window=_format_time_window(evidence_cluster),
            )
        )

    return alerts


def detect_security_events(
    entries: list[LogEntry],
    config: SecurityConfig | None = None,
) -> SecurityAnalysisResult:
    """Run all security detection rules against parsed log entries."""
    active_config = config if config is not None else SecurityConfig()
    alerts: list[SecurityAlert] = []

    alerts.extend(_detect_failed_then_success(entries, active_config))
    alerts.extend(_detect_repeated_failed_logins(entries, active_config))
    alerts.extend(_detect_suspicious_access(entries, active_config))
    alerts.extend(_detect_privilege_activity(entries))
    alerts.extend(_detect_error_bursts(entries, active_config))

    return SecurityAnalysisResult(alerts=alerts, config=active_config)
