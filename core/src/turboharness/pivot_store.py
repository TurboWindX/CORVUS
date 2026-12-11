"""Persistence for pivot sessions (mirrors relay_store.py)."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from .pivot_models import PivotSession, PivotStatus

LIVE_STATUSES = (PivotStatus.waiting_agent, PivotStatus.active)


class PivotStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.RLock()
        self.sessions: dict[str, PivotSession] = {}
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            self.sessions = {
                k: PivotSession.model_validate(v) for k, v in data.get("sessions", {}).items()
            }

    def save(self) -> None:
        with self._lock:
            data = {"sessions": {k: s.model_dump(mode="json") for k, s in self.sessions.items()}}
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
            os.replace(tmp, self.path)

    def add(self, session: PivotSession) -> PivotSession:
        with self._lock:
            self.sessions[session.id] = session
            self.save()
            return session

    def get(self, session_id: str) -> PivotSession | None:
        return self.sessions.get(session_id)

    def list(self) -> list[PivotSession]:
        """Newest first (by created)."""
        return sorted(self.sessions.values(), key=lambda s: s.created, reverse=True)

    def live(self) -> list[PivotSession]:
        """Sessions currently up (waiting for agent or actively tunneling) on the gate."""
        return [s for s in self.sessions.values() if s.status in LIVE_STATUSES]

    def leftovers(self) -> list[PivotSession]:
        """Sessions that were started on a jump host and still have an unremoved agent binary."""
        return [
            s for s in self.list()
            if s.started_at is not None and not s.agent_removed
        ]
