"""Single-process in-memory state and append-only JSONL observations."""

from __future__ import annotations

import json
import secrets
import threading
import time
from pathlib import Path

from .appattest import VerifyError


class Store:
    def __init__(self, event_path: Path):
        self.event_path = event_path
        self.lock = threading.RLock()
        self.challenges: dict[str, tuple[str, str, float]] = {}
        self.devices: dict[str, dict] = {}
        self.events: list[dict] = []
        self.event_path.parent.mkdir(parents=True, exist_ok=True)
        if self.event_path.exists():
            with self.event_path.open() as stream:
                self.events = [json.loads(line) for line in stream if line.strip()]

    def challenge(self, mode: str, purpose: str) -> tuple[str, int]:
        import base64
        with self.lock:
            value = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
            expires = int(time.time()) + 120
            self.challenges[value] = (mode, purpose, time.time() + 120)
            return value, expires

    def consume(self, value: str, mode: str, purpose: str) -> None:
        with self.lock:
            record = self.challenges.pop(value, None)
        if record is None:
            raise VerifyError("challenge_unknown")
        if time.time() > record[2]:
            raise VerifyError("challenge_expired")
        if record[:2] != (mode, purpose):
            raise VerifyError("challenge_scope")

    def log(self, event: dict) -> None:
        with self.lock:
            self.events.append(event)
            with self.event_path.open("a") as stream:
                stream.write(json.dumps(event, separators=(",", ":")) + "\n")

    def reset(self) -> None:
        with self.lock:
            self.challenges.clear()
            self.devices.clear()
            self.events.clear()
            self.event_path.write_text("")
