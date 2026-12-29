#!/usr/bin/env python3
import argparse
import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path


def parse_timestamp(ts_str):
    if not ts_str:
        return None
    try:
        dt = datetime.fromisoformat(ts_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def parse_since(since_str):
    if not since_str:
        return None
    # Accept YYYY-MM-DD or full ISO timestamp
    try:
        if len(since_str) == 10:
            return datetime.fromisoformat(since_str).replace(tzinfo=timezone.utc)
        dt = datetime.fromisoformat(since_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        raise ValueError(f"Invalid --since format: {since_str}. Use YYYY-MM-DD or ISO-8601.")


def main():
    parser = argparse.ArgumentParser(description="Detect SSH brute-force attempts from JSONL logs.")
    parser.add_argument("--log", default="logs/events.jsonl", help="Path to JSONL log file")
    parser.add_argument("--threshold", type=int, default=3, help="Attempts needed to trigger alert (default: 3)")
    parser.add_argument("--window", type=int, default=60, help="Time window in seconds (default: 60)")
    parser.add_argument("--since", default=None, help="Filter logs since YYYY-MM-DD or ISO timestamp")
    args = parser.parse_args()

    log_path = Path(args.log)
    if not log_path.exists():
        print(f"Error: Log file not found: {log_path}")
        return

    since_dt = parse_since(args.since)
    attempts_by_ip = defaultdict(list)
    total_checked = 0

    with log_path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            if event.get("type") != "password_attempt":
                continue

            ts = parse_timestamp(event.get("timestamp"))
            if not ts:
                continue
            if since_dt and ts < since_dt:
                continue

            ip = event.get("ip", "unknown")
            user = event.get("user", "unknown")
            attempts_by_ip[ip].append((ts, user))
            total_checked += 1

    print(f"Log File       : {log_path}")
    print(f"Filter (--since): {args.since or 'None (all logs)'}")
    print(f"Rule           : >= {args.threshold} password_attempts in {args.window}s")
    print(f"Attempts Scanned: {total_checked}\n")

    window_delta = timedelta(seconds=args.window)
    alerts_found = 0

    for ip, events in sorted(attempts_by_ip.items()):
        events.sort(key=lambda x: x[0])
        i = 0
        max_in_window = 0
        alert_start = None
        alert_end = None
        users_in_burst = set()

        for j in range(len(events)):
            while events[j][0] - events[i][0] > window_delta:
                i += 1
            count = j - i + 1
            if count > max_in_window:
                max_in_window = count
                if count >= args.threshold:
                    alert_start = events[i][0]
                    alert_end = events[j][0]
                    users_in_burst = {u for _, u in events[i : j + 1]}

        if max_in_window >= args.threshold:
            alerts_found += 1
            print(f"[ALERT] Brute-force detected!")
            print(f"  - Source IP  : {ip}")
            print(f"  - Peak Burst : {max_in_window} attempts in <= {args.window}s")
            print(f"  - Time Window: {alert_start.isoformat()} -> {alert_end.isoformat()}")
            print(f"  - Target Users: {', '.join(sorted(users_in_burst))}\n")

    if alerts_found == 0:
        print("No brute-force alerts triggered with the current rule.")
    else:
        print(f"Total IPs Flagged: {alerts_found}")


if __name__ == "__main__":
    main()
