# Python Log Analyzer

A beginner-friendly **Semester 3 B.Tech CSE** programming and cybersecurity portfolio project built with **Python 3.12** using only the Python standard library.

The tool reads plain-text log files (`.log` and `.txt`) without modifying them, parses multiple common log formats, calculates summary statistics, identifies potential cybersecurity indicators using configurable thresholds, supports filtering and search, and exports structured reports in **CSV**, **JSON**, and **TXT** formats.

---

## What Is Log Analysis?

Every operating system, web server, database, and application records events as it runs—such as user logins, configuration changes, HTTP requests, warnings, and errors. **Log analysis** is the process of systematically reading, parsing, filtering, and summarizing these records to understand what happened on a system and when it happened.

## Why Is Log Analysis Important in Cybersecurity?

Logs act like a **flight data recorder** for computers and networks:

- **Detecting suspicious activity early:** Repeated failed logins from one IP address, probing for `/.env` or `/admin`, or URL-encoded SQL injection strings can signal reconnaissance or attacks.
- **Monitoring privileged actions:** Tracking `sudo`, root logins, and account/group modifications helps verify that administrative changes were authorized.
- **Investigating incidents:** When something goes wrong, timestamped entries and source IP addresses help analysts reconstruct the timeline of events.
- **Separating noise from risk:** A single mistyped password is normal; five failed logins in two minutes is worth reviewing. Threshold-based analysis helps reduce false alarms.

> **Important note:** Automated log indicators are *signals for human investigation*, not proof of an attack. Always consider context such as authorized maintenance, user typos, or misconfigured services.

---

## Features

1. **Safe Log Loading**
   - Supports `.log` and `.txt` files via `--file`.
   - Opens files in read-only mode so original logs are never modified.
   - Gracefully handles missing files, directories, unsupported extensions, empty files, and malformed lines.

2. **Multi-Format Log Parsing**
   - Extracts **timestamp**, **log level** (`INFO`, `WARNING`, `ERROR`, `CRITICAL`), **source/component**, validated **IP address** (IPv4/IPv6), **event type**, and **message**.
   - Supports:
     - Standard timestamped logs (`2026-10-12 09:02:14 [ERROR] auth_service: ...`, pipe-delimited `|`, dash-separated `-`, and ISO `Z` timestamps)
     - Level-first timestamped logs (`ERROR 2026-10-14 14:13:10 cache_service: ...`)
     - Apache/Nginx HTTP access logs (Common/Combined format)
     - Syslog (RFC 3164) logs (`Oct 12 09:10:11 lab-server sshd[2410]: ...`)
   - Reports unparseable lines clearly with line numbers and reasons.
   - Decodes URL-encoded characters (such as `%20`) when classifying suspicious web requests.

3. **Log Statistics**
   - Total parsed entries, unparsed lines, and blank lines.
   - Counts for `INFO`, `WARNING`, `ERROR`, and `CRITICAL`.
   - Time range of parsed events.
   - Most frequent error/critical messages.
   - Most frequent source IP addresses.

4. **Threshold-Based Security Event Detection**
   - `SEC-001` — Repeated failed login attempts within a configurable time window.
   - `SEC-002` — Multiple failed login attempts from the same IP address.
   - `SEC-003` — Suspicious access indicators (path traversal, SQLi-like patterns, sensitive file probes, invalid user probes, unauthorized/forbidden access).
   - `SEC-004` — Unusual privilege or administrator activity (`sudo`, `usermod`, root logins, etc.).
   - `SEC-005` — Repeated `ERROR`/`CRITICAL` bursts within a short time period.
   - `SEC-006` — Repeated failed logins followed by a **successful login** from the same IP or user within the time window (escalates the suspect IP to the administrator).
   - Every alert includes severity, evidence line numbers, sample events, **why it was flagged**, benign possibilities, and a recommended next step.

5. **Administrator Alert Preview (`--notify-admin`)**
   - Formats a ready-to-send offline email/SOC alert (`reports/<log>_admin_alert.txt`) listing the **flagged IP addresses**, severity, evidence lines, and recommended action.

6. **Interactive Live Login Demo (`demo_login.py`)**
   - Lets you try logging in yourself with fictional demo accounts (`alice`, `bob`, `admin`), fail 5 times, succeed on the 6th try, write real log lines to `sample_logs/live_demo_auth.log`, and automatically detect `SEC-006` + generate the admin alert.

7. **Search and Filtering**
   - Filter by `--level`, `--from` / `--to` date or datetime range, `--ip`, `--keyword`, and `--event-type`.
   - Multiple filters can be combined together (logical AND).

8. **Report Generation**
   - Exports **CSV**, **JSON**, and human-readable **TXT** reports (or all three at once with `--export all`).
   - Reports include summary statistics, detected security indicators, matching log entries, and unparsed line details.
   - Refuses to overwrite the original input log file.

---

## Python Version and Requirements

- **Python:** 3.12.10 (tested on Windows 11)
- **External libraries:** None! Uses only Python's standard library (`argparse`, `collections`, `csv`, `dataclasses`, `datetime`, `ipaddress`, `json`, `pathlib`, `re`, `unittest`, `urllib.parse`).

---

## Installation

1. Open a terminal (PowerShell or Command Prompt) and navigate to the project folder:
   ```powershell
   cd Python-Log-Analyzer
   ```
2. Check your Python version:
   ```powershell
   python --version
   ```
   *(If `python` points to a different version on Windows, use `py -3.12` instead of `python`.)*
3. *(Optional)* Create and activate a virtual environment:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
4. No `pip install` packages are needed (`requirements.txt` documents this).

---

## How to Run

### Show all available options
```powershell
python main.py --help
```

### Command Examples

```powershell
# Basic summary statistics
python main.py --file sample_logs/sample_auth.log

# Filter only ERROR events
python main.py --file sample_logs/sample_auth.log --level ERROR

# Run security event detection
python main.py --file sample_logs/sample_auth.log --detect-security

# Filter all activity involving a specific IP address
python main.py --file sample_logs/sample_auth.log --ip 192.168.1.10

# Filter by keyword and date range
python main.py --file sample_logs/sample_system.log --keyword timeout --from 2026-10-14 --to 2026-10-14

# Filter by event type
python main.py --file sample_logs/sample_auth.log --event-type FAILED_LOGIN

# Export a JSON report (saved in reports/)
python main.py --file sample_logs/sample_auth.log --export json

# Export CSV, JSON, and TXT reports with security detection and unparsed line details
python main.py --file sample_logs/sample_system.log --detect-security --show-unparsed --export all

# Run the interactive live login demo (fail 5 times, succeed on 6th try!)
python demo_login.py --clear

# Generate an offline administrator alert preview with flagged IPs
python main.py --file sample_logs/sample_auth.log --detect-security --notify-admin

# Customize detection thresholds
python main.py --file sample_logs/sample_auth.log --detect-security --failed-login-threshold 4 --ip-failed-threshold 4 --login-window 5
```

---

## Sample Output

Running:
```powershell
python main.py --file sample_logs/sample_auth.log --detect-security --show-unparsed
```

Produces:
```text
====================================================================
PYTHON LOG ANALYZER — SUMMARY
====================================================================
File             : sample_logs\sample_auth.log
Lines read       : 21 (parsed: 20, blank: 0, unparsed: 1)
Matching entries : 20
Time range       : 2026-10-12 08:45:10  to  2026-10-12 09:28:18

Log Level Breakdown:
  INFO      : 7
  WARNING   : 8
  ERROR     : 4
  CRITICAL  : 1

Most Frequent Error/Critical Messages:
  [3x] Failed login for user admin from 192.168.1.10
  [1x] Failed login for user root from 192.168.1.10
  [1x] Accepted password for root from 203.0.113.99 port 60122 ssh2

Most Frequent Source IP Addresses:
  192.168.1.10       (5 events)
  203.0.113.45       (4 events)
  10.0.0.15          (2 events)
  10.0.0.22          (2 events)
  198.51.100.77      (2 events)

--------------------------------------------------------------------
SECURITY EVENT INDICATORS
--------------------------------------------------------------------
Note: These alerts are potential security indicators, not confirmed attacks. Always verify context such as authorized maintenance, user typos, or misconfigured services before taking incident-response action.

[1] SEC-001 | HIGH | Repeated failed login attempts detected
    Time Window   : 2026-10-12 09:02:14 to 2026-10-12 09:11:22
    Evidence Count: 7 (lines: 5, 6, 7, 9, 10, 11, 12)
...
[2] SEC-002 | MEDIUM | Multiple failed login attempts from IP 192.168.1.10
    IP Address    : 192.168.1.10
    Time Window   : 2026-10-12 09:02:14 to 2026-10-12 09:04:19
    Evidence Count: 3 (lines: 5, 6, 7)
...
[7] SEC-004 | HIGH | Unusual privilege or administrator activity
    Time Window   : 2026-10-12 09:15:05 to 2026-10-12 09:17:45
    Evidence Count: 2 (lines: 13, 16)
...
--------------------------------------------------------------------
UNPARSED LINES (1)
--------------------------------------------------------------------
L18   Line did not match any supported log format
      Raw: CORRUPTED_LINE_WITHOUT_TIMESTAMP_OR_FORMAT
```

---

## Project Folder Structure

```text
Python-Log-Analyzer/
├── main.py                         # Command-line interface entry point
├── demo_login.py                   # Interactive offline login simulator demo
├── requirements.txt                # Standard-library-only note
├── README.md                       # Project documentation
├── .gitignore                      # Git ignore rules
├── analyzer/
│   ├── __init__.py                 # Package exports
│   ├── log_parser.py               # File validation & multi-format parser
│   ├── log_statistics.py           # Level, error, IP & time-range stats
│   ├── security_detector.py        # Configurable security indicator rules
│   ├── filters.py                  # Level, date, IP, keyword & event filters
│   └── report_generator.py         # CSV, JSON, and TXT report exporters
├── sample_logs/
│   ├── sample_auth.log             # Fictional authentication/SSH sample log
│   └── sample_system.log           # Fictional system/app/web sample log
├── reports/
│   ├── sample_auth_report.csv
│   ├── sample_auth_report.json
│   ├── sample_auth_report.txt
│   ├── sample_system_report.csv
│   ├── sample_system_report.json
│   └── sample_system_report.txt
└── tests/
    ├── __init__.py
    ├── test_parser.py
    ├── test_statistics.py
    ├── test_security_detector.py
    └── test_filters_and_reports.py
```

*All sample logs use strictly fictional usernames and documentation/private IP ranges (`10.0.0.x`, `192.168.1.x`, `192.0.2.x`, `198.51.100.x`, `203.0.113.x`).*

---

## Running Automated Tests

Run all unit tests with Python's built-in `unittest` module:

```powershell
python -m unittest discover -s tests -v
```

Tests cover:
- Parsing standard (bracketed, pipe, dash), level-first, syslog, and web access formats.
- Rejecting invalid IP numbers and reporting invalid/malformed log lines.
- Empty files, missing files, unsupported extensions, and read-only safety.
- Log statistics calculation (levels, top errors, top IPs, time range).
- Security detection (confirming a single failed login is *not* flagged, while repeated failures within the time window *are* flagged, plus error bursts, suspicious access, and privilege changes).
- Combined filtering and CSV/JSON/TXT report generation (including overwrite protection).

---

## Limitations and Future Improvements

### Current Limitations
- **Plain-text formats only:** Binary logs such as Windows Event Logs (`.evtx`) or systemd journal files are not yet supported.
- **Rule-based detection:** Keyword and threshold rules can miss obfuscated payloads or produce false positives during authorized scans.
- **Syslog year assumption:** RFC 3164 syslog timestamps do not include a year, so the parser attaches the current year by default (configurable via `default_year` in Python code).
- **Single-file batch mode:** Analyzes one file per command rather than tailing live logs in real time.

### Future Improvements
- Add support for JSON-lines (`.jsonl` / structured) logs and Windows Event Log CSV exports.
- Implement real-time log monitoring (`--watch` mode).
- Add GeoIP/ASN lookup (offline database) and allowlist/ignorelist configuration files for trusted IPs.
- Build an optional HTML dashboard report with simple charts.
- Add multi-file correlation (linking failed SSH logins with subsequent web or privilege events across logs).
