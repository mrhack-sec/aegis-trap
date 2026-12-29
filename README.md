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

## Usage (Authorized Lab Only)
    chmod +x setup_honeypot.sh
    ./setup_honeypot.sh
    python3 honeypot.py

## Disclaimer
This project is strictly for educational, research, and authorized defensive lab testing. Do not deploy on unauthorized networks.
