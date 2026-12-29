# AEGIS-TRAP

Custom Python (`asyncssh`) SSH honeypot designed for educational and authorized lab testing purposes. It captures and logs authentication attempts with real peer IP and port details in structured JSONL format.

## Features
- Built with Python `asyncssh`
- Logs real client IP, port, username, and password attempts
- Structured JSONL logging (`logs/events.jsonl`)
- Automated setup script (`setup_honeypot.sh`)

## Files
- `honeypot.py` — Core SSH honeypot server and event logging logic
- `setup_honeypot.sh` — Quick environment setup script
- `.gitignore` — Excludes virtual environments, SSH host keys, and raw logs
- `analyze_logs.py` — Read-only JSONL log analyzer for event, IP, user, and password summaries
- `detect_bruteforce.py` — Sliding-window SSH brute-force detector with `--since` time filters
- `generate_report.py` — Self-contained HTML report generator with optional IP/password masking

## Usage (Authorized Lab Only)
    chmod +x setup_honeypot.sh
    ./setup_honeypot.sh
    python3 honeypot.py

## Analysis, Detection & Reporting

```bash
# General JSONL summary
python3 analyze_logs.py

# Sliding-window brute-force detection + time filter
python3 detect_bruteforce.py --threshold 3 --window 60 --since 2026-12-28

# Full local HTML report
python3 generate_report.py

# Privacy-safe HTML report for screenshots / sharing
python3 generate_report.py --mask-ips --redact-passwords --hide-passwords
```

## Disclaimer
This project is strictly for educational, research, and authorized defensive lab testing. Do not deploy on unauthorized networks.
