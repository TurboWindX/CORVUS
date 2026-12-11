"""Persistence for relay sessions, kept off store.py (c6's) on purpose.

A relay session outlives a single HTTP call (start, then status/coerce/stop over time), so it must
survive a restart — a listener the operator brought up and an AD write it made cannot be forgotten
because the core bounced. This is a small, self-contained JSON store with the same atomic-write +
lock shape as the main Store, holding only RelaySession objects (which are metadata — never a
secret; the secrets a relay produces live in the depot, referenced by LootRef)."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from .relay_models import RelaySession, RelayStatus


class RelayStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.RLock()
        self.sessions: dict[str, RelaySession] = {}
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            self.sessions = {
                k: RelaySession.model_validate(v) for k, v in data.get("sessions", {}).items()
            }

    def save(self) -> None:
        with self._lock:
            data = {"sessions": {k: s.model_dump(mode="json") for k, s in self.sessions.items()}}
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
            os.replace(tmp, self.path)

    def add(self, session: RelaySession) -> RelaySession:
        with self._lock:
            self.sessions[session.id] = session
            self.save()
            return session

    def get(self, session_id: str) -> RelaySession | None:
        return self.sessions.get(session_id)

    def list(self) -> list[RelaySession]:
        """Newest first (by created)."""
        return sorted(self.sessions.values(), key=lambda s: s.created, reverse=True)

    def live(self) -> list[RelaySession]:
        """Sessions whose listener is up — what the kill switch must tear down."""
        return [s for s in self.sessions.values() if s.status is RelayStatus.listening]
