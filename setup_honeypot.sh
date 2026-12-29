#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$HOME/aegis-trap"
mkdir -p "$APP_DIR/logs"
cd "$APP_DIR"

if [ ! -d "$APP_DIR/venv" ]; then
    python3 -m venv "$APP_DIR/venv"
fi

# shellcheck disable=SC1091
source "$APP_DIR/venv/bin/activate"
pip install --upgrade pip >/dev/null
pip install asyncssh >/dev/null

if [ ! -f "$APP_DIR/ssh_host_key" ]; then
    ssh-keygen -t rsa -b 2048 -f "$APP_DIR/ssh_host_key" -N "" >/dev/null
fi

cat <<'PYEOF' > "$APP_DIR/honeypot.py"
import asyncio
import json
import os
from datetime import datetime, timezone
from typing import Optional, Tuple
import asyncssh

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_PATH = os.path.join(BASE_DIR, "logs", "events.jsonl")
HOST_KEY_PATH = os.path.join(BASE_DIR, "ssh_host_key")
LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = 2222


def log_event(payload: dict) -> None:
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    payload.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(payload) + "\n")


class AegisSSHServer(asyncssh.SSHServer):
    def __init__(self) -> None:
        self.peer_ip: str = "0.0.0.0"
        self.peer_port: int = 0
        self._conn: Optional[asyncssh.SSHServerConnection] = None

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self._conn = conn
        peer: Optional[Tuple[str, int]] = conn.get_extra_info("peername")
        if peer:
            self.peer_ip = str(peer[0])
            self.peer_port = int(peer[1])
        log_event({
            "type": "connection_open",
            "ip": self.peer_ip,
            "port": self.peer_port,
        })

    def connection_lost(self, exc: Optional[Exception]) -> None:
        log_event({
            "type": "connection_close",
            "ip": self.peer_ip,
            "port": self.peer_port,
            "error": str(exc) if exc else None,
        })

    def begin_auth(self, username: str) -> bool:
        log_event({
            "type": "auth_start",
            "ip": self.peer_ip,
            "port": self.peer_port,
            "user": username,
        })
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        log_event({
            "type": "password_attempt",
            "ip": self.peer_ip,
            "port": self.peer_port,
            "user": username,
            "password": password,
        })
        return False


async def start_server() -> None:
    asyncssh.set_log_level("INFO")
    await asyncssh.create_server(
        AegisSSHServer,
        LISTEN_HOST,
        LISTEN_PORT,
        server_host_keys=[HOST_KEY_PATH],
    )
    print(f"[*] AEGIS-TRAP listening on {LISTEN_HOST}:{LISTEN_PORT} -> {LOG_PATH}")
    await asyncio.Future()


if __name__ == "__main__":
    try:
        asyncio.run(start_server())
    except KeyboardInterrupt:
        print("\n[!] AEGIS-TRAP stopped.")
PYEOF

chmod +x "$APP_DIR/honeypot.py"
echo "[+] Wrote $APP_DIR/honeypot.py successfully."
echo "[*] Run with: source $APP_DIR/venv/bin/activate && python3 $APP_DIR/honeypot.py"
