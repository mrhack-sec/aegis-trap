#!/usr/bin/env python3
import argparse
import html
import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path


def parse_ts(ts_str):
    if not ts_str:
        return None
    try:
        dt = datetime.fromisoformat(ts_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def mask_ip(ip_str, enabled):
    if not enabled or not ip_str:
        return ip_str
    parts = ip_str.split(".")
    if len(parts) == 4:
        return ".".join(parts[:3] + ["x"])
    return "masked-ip"


def mask_secret(val, enabled):
    if not enabled or not val:
        return val
    if len(val) <= 2:
        return "*" * len(val)
    return val[0] + ("*" * (len(val) - 2)) + val[-1]


def detect_alerts(events, threshold, window_sec, redact_ips):
    by_ip = defaultdict(list)
    for ev in events:
        if ev.get("type") == "password_attempt" and ev["_dt"]:
            by_ip[ev.get("ip", "unknown")].append((ev["_dt"], ev.get("user", "unknown")))

    window = timedelta(seconds=window_sec)
    alerts = []
    for ip, items in sorted(by_ip.items()):
        items.sort(key=lambda x: x[0])
        i = 0
        best = 0
        best_range = None
        best_users = set()
        for j in range(len(items)):
            while items[j][0] - items[i][0] > window:
                i += 1
            cnt = j - i + 1
            if cnt > best:
                best = cnt
                if cnt >= threshold:
                    best_range = (items[i][0], items[j][0])
                    best_users = {u for _, u in items[i : j + 1]}
        if best >= threshold and best_range:
            alerts.append(
                {
                    "ip": mask_ip(ip, redact_ips),
                    "burst": best,
                    "start": best_range[0].isoformat(),
                    "end": best_range[1].isoformat(),
                    "users": sorted(best_users),
                }
            )
    return alerts


def render_rows(pairs, empty_msg):
    if not pairs:
        return f'<tr><td colspan="2" class="muted">{html.escape(empty_msg)}</td></tr>'
    return "\n".join(
        f"<tr><td><code>{html.escape(str(k))}</code></td><td>{v}</td></tr>" for k, v in pairs
    )


def main():
    parser = argparse.ArgumentParser(description="Generate HTML report from AEGIS-TRAP JSONL logs.")
    parser.add_argument("--log", default="logs/events.jsonl", help="Path to JSONL log file")
    parser.add_argument("--out", default="logs/report.html", help="Output HTML file path")
    parser.add_argument("--threshold", type=int, default=3, help="Brute-force threshold")
    parser.add_argument("--window", type=int, default=60, help="Brute-force window in seconds")
    parser.add_argument("--mask-ips", action="store_true", help="Mask last octet of IPv4 addresses")
    parser.add_argument("--redact-passwords", action="store_true", help="Mask passwords in report")
    parser.add_argument("--hide-passwords", action="store_true", help="Omit Top Passwords section")
    args = parser.parse_args()

    log_path = Path(args.log)
    if not log_path.exists():
        print(f"Error: Log file not found: {log_path}")
        return

    events = []
    total_lines = 0
    malformed = 0

    with log_path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            total_lines += 1
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                malformed += 1
                continue
            ev["_dt"] = parse_ts(ev.get("timestamp"))
            events.append(ev)

    types = Counter(e.get("type", "unknown") for e in events)
    ips = Counter(
        mask_ip(e.get("ip", "unknown"), args.mask_ips) for e in events if e.get("ip")
    )
    users = Counter(
        e.get("user") for e in events if e.get("type") == "password_attempt" and e.get("user")
    )
    passwords = Counter(
        mask_secret(e.get("password"), args.redact_passwords)
        for e in events
        if e.get("type") == "password_attempt" and e.get("password")
    )
    alerts = detect_alerts(events, args.threshold, args.window, args.mask_ips)

    alert_cards = ""
    if alerts:
        for a in alerts:
            alert_cards += (
                '<div class="alert">'
                f'<strong>ALERT: {html.escape(a["ip"])}</strong> — '
                f'{a["burst"]} attempts in &le; {args.window}s '
                f'(users: <code>{html.escape(", ".join(a["users"]))}</code>)<br>'
                f'<span class="muted">{html.escape(a["start"])} &rarr; {html.escape(a["end"])}</span>'
                "</div>\n"
            )
    else:
        alert_cards = '<div class="muted">No brute-force alerts triggered.</div>'

    passwords_section = ""
    if not args.hide_passwords:
        passwords_section = f"""
  <h2>Top Passwords</h2>
  <table><tr><th>Password</th><th>Attempts</th></tr>{render_rows(passwords.most_common(10), "No passwords")}</table>
"""

    html_doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AEGIS-TRAP Report</title>
<style>
  body {{ font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 2rem; }}
  h1 {{ margin: 0 0 0.25rem; color: #34d399; }}
  .muted {{ color: #94a3b8; font-size: 0.9rem; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 1rem; margin: 1.5rem 0; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 1rem; }}
  .num {{ font-size: 1.8rem; font-weight: 700; color: #22d3ee; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 10px; overflow: hidden; margin-bottom: 1.5rem; }}
  th, td {{ padding: 0.65rem 0.9rem; border-bottom: 1px solid #334155; text-align: left; }}
  th {{ background: #0b1220; color: #fbbf24; }}
  .alert {{ background: #3f1d24; border-left: 4px solid #f87171; padding: 0.8rem 1rem; border-radius: 8px; margin-bottom: 0.75rem; }}
  code {{ color: #a7f3d0; }}
</style>
</head>
<body>
  <h1>AEGIS-TRAP Security Report</h1>
  <div class="muted">Source: {html.escape(str(log_path))}</div>

  <div class="grid">
    <div class="card"><div class="muted">Total Lines</div><div class="num">{total_lines}</div></div>
    <div class="card"><div class="muted">Parsed Events</div><div class="num">{len(events)}</div></div>
    <div class="card"><div class="muted">Malformed</div><div class="num">{malformed}</div></div>
    <div class="card"><div class="muted">Alerts</div><div class="num">{len(alerts)}</div></div>
  </div>

  <h2>Brute-Force Alerts (&ge; {args.threshold} in {args.window}s)</h2>
  {alert_cards}

  <h2>Event Types</h2>
  <table><tr><th>Type</th><th>Count</th></tr>{render_rows(types.most_common(), "No events")}</table>

  <h2>Top Source IPs</h2>
  <table><tr><th>IP</th><th>Events</th></tr>{render_rows(ips.most_common(10), "No IPs")}</table>

  <h2>Top Usernames</h2>
  <table><tr><th>Username</th><th>Attempts</th></tr>{render_rows(users.most_common(10), "No usernames")}</table>
{passwords_section}
</body>
</html>
"""
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html_doc, encoding="utf-8")
    print(f"Generated HTML report: {out_path}")


if __name__ == "__main__":
    main()
