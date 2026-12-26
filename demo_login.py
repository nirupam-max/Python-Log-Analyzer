"""Interactive offline login simulator for demonstrating the Python Log Analyzer.

Use this script to try logging in yourself — for example, fail 5 times and
succeed on the 6th try — then watch the analyzer detect SEC-006 (repeated
failed logins followed by a successful login) and generate an offline
administrator alert containing the source IP address.

NOTE: These are strictly fictional demo credentials stored only for local
classroom demonstrations. Never use plain-text passwords in real applications.
"""

from __future__ import annotations

import argparse
from datetime import datetime
import ipaddress
from pathlib import Path

from main import main as run_analyzer

DEMO_LOG_PATH = Path("sample_logs") / "live_demo_auth.log"

# Fictional classroom-only accounts
DEMO_USERS = {
    "alice": "alice123",
    "bob": "bob123",
    "admin": "admin@demo",
}


def _prompt_ip() -> str:
    """Ask the user for a simulated client IP address."""
    default_ip = "192.168.1.50"
    while True:
        raw = input(f"Simulated IP address [press Enter for {default_ip}]: ").strip()
        candidate = raw or default_ip
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            print("Invalid IP address. Example: 192.168.1.50 or 203.0.113.10")


def _append_log_line(log_path: Path, level: str, message: str) -> None:
    """Append one standard-format timestamped log line to the demo log file."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"{timestamp} [{level}] demo_auth: {message}\n"
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(line)
    print(f"  -> Logged: {line.strip()}")


def run_demo(log_path: Path, clear_existing: bool = False) -> int:
    """Run the interactive login demo and analyze the recorded log."""
    if clear_existing and log_path.exists():
        log_path.unlink()

    print("=" * 68)
    print("PYTHON LOG ANALYZER — INTERACTIVE LOGIN DEMO (OFFLINE)")
    print("=" * 68)
    print("Try failing a few times (e.g., 5 wrong passwords), then succeed on")
    print("the next try to see SEC-006 trigger and generate an admin alert.")
    print("\nFictional demo accounts:")
    for username, password in DEMO_USERS.items():
        print(f"  - username: {username:<6} | password: {password}")
    print("\nType 'quit' as username at any time to stop and analyze the log.\n")

    client_ip = _prompt_ip()
    failed_count = 0

    while True:
        print()
        username = input("Username (or 'quit'): ").strip()
        if username.lower() == "quit":
            break
        if not username:
            print("Please enter a username.")
            continue

        password = input("Password: ").strip()

        if DEMO_USERS.get(username) == password:
            print(f"\n[SUCCESS] Welcome, {username}! Login succeeded after {failed_count} failed attempt(s).")
            _append_log_line(
                log_path,
                "INFO",
                f"Successful login for user {username} from {client_ip}",
            )
            again = input("\nAnalyze the log now? [Y/n]: ").strip().lower()
            if again in ("", "y", "yes"):
                break
        else:
            failed_count += 1
            print(f"\n[FAILED] Invalid username or password (failed attempts this session: {failed_count}).")
            _append_log_line(
                log_path,
                "ERROR",
                f"Failed login for user {username} from {client_ip}",
            )

    if not log_path.exists():
        print("\nNo login attempts were recorded.")
        return 0

    print("\nRunning Python Log Analyzer on:", log_path)
    print()
    return run_analyzer(
        [
            "--file",
            str(log_path),
            "--detect-security",
            "--notify-admin",
            "--show-entries",
        ]
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Interactive offline login simulator that writes auth logs and runs the analyzer."
    )
    parser.add_argument(
        "--log-file",
        default=str(DEMO_LOG_PATH),
        help=f"Path to write demo auth logs (default: {DEMO_LOG_PATH}).",
    )
    parser.add_argument(
        "--clear",
        action="store_true",
        help="Start with a fresh empty demo log file before recording attempts.",
    )
    return parser


if __name__ == "__main__":
    args = build_parser().parse_args()
    raise SystemExit(run_demo(Path(args.log_file), clear_existing=args.clear))
