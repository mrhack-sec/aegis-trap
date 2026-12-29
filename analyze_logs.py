import argparse
import json
from collections import Counter
from pathlib import Path


def analyze_logs(log_path: Path, top_n: int = 5) -> dict:
    event_types = Counter()
    ips = Counter()
    users = Counter()
    passwords = Counter()

    total_lines = 0
    parsed_events = 0
    malformed_lines = 0
    first_ts = None
    last_ts = None

    if not log_path.exists():
        raise FileNotFoundError(f"Log file not found: {log_path}")

    with log_path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line:
                continue

            total_lines += 1
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                malformed_lines += 1
                continue

            if not isinstance(record, dict):
                malformed_lines += 1
                continue

            parsed_events += 1
            event_type = str(record.get("type") or "unknown")
            event_types[event_type] += 1

            ip = record.get("ip")
            if ip:
                ips[str(ip)] += 1

            user = record.get("user")
            if user:
                users[str(user)] += 1

            if event_type == "password_attempt":
                password = record.get("password")
                if password is not None and str(password) != "":
                    passwords[str(password)] += 1

            ts = record.get("timestamp")
            if ts:
                ts_str = str(ts)
                if first_ts is None:
                    first_ts = ts_str
                last_ts = ts_str

    return {
        "file": str(log_path),
        "total_lines": total_lines,
        "parsed_events": parsed_events,
        "malformed_lines": malformed_lines,
        "first_timestamp": first_ts,
        "last_timestamp": last_ts,
        "event_types": dict(event_types),
        "top_ips": ips.most_common(top_n),
        "top_users": users.most_common(top_n),
        "top_passwords": passwords.most_common(top_n),
    }


def print_report(summary: dict) -> None:
    print(f"Log File       : {summary['file']}")
    print(f"Total Lines    : {summary['total_lines']}")
    print(f"Parsed Events  : {summary['parsed_events']}")
    print(f"Malformed Lines: {summary['malformed_lines']}")
    print(f"Time Range     : {summary['first_timestamp']} -> {summary['last_timestamp']}")
    print("\nEvent Types:")
    for k, v in summary["event_types"].items():
        print(f"  - {k}: {v}")

    for title, key in [
        ("Top IPs", "top_ips"),
        ("Top Usernames", "top_users"),
        ("Top Passwords", "top_passwords"),
    ]:
        print(f"\n{title}:")
        items = summary[key]
        if not items:
            print("  - (none)")
        for value, count in items:
            print(f"  - {value}: {count}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze AEGIS-TRAP JSONL logs.")
    parser.add_argument(
        "--file",
        default="logs/events.jsonl",
        help="Path to JSONL log file (default: logs/events.jsonl)",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=5,
        help="Number of top entries to show (default: 5)",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="Optional path to save summary JSON report",
    )
    args = parser.parse_args()

    summary = analyze_logs(Path(args.file), top_n=args.top)
    print_report(summary)

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print(f"\nSaved JSON summary to: {out_path}")


if __name__ == "__main__":
    main()
