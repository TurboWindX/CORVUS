"""Operator authentication.

The operator proves who they are with a passphrase only they know.  Nothing that
grants approval rights is ever written to disk or to a log: the passphrase is
stored as a salted scrypt hash, and sessions live in memory.

First run: a one-time setup token is printed at startup.  Whoever presents it may
set the passphrase, once.  After that the token is dead.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from collections import deque
from pathlib import Path

MIN_PASSPHRASE = 12
SESSION_SECONDS = 12 * 3600
MAX_ATTEMPTS = 10
ATTEMPT_WINDOW = 60.0


class AuthError(Exception):
    def __init__(self, message: str, status: int = 401) -> None:
        super().__init__(message)
        self.status = status


def _hash(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)


class OperatorAuth:
    def __init__(self, path: Path, clock=time.monotonic) -> None:
        self.path = path
        self._clock = clock
        self._sessions: dict[str, float] = {}
        self._attempts: deque[float] = deque()
        self.setup_token: str | None = None if path.exists() else secrets.token_urlsafe(18)

    @property
    def setup_required(self) -> bool:
        return not self.path.exists()

    def _throttle(self) -> None:
        now = self._clock()
        while self._attempts and now - self._attempts[0] > ATTEMPT_WINDOW:
            self._attempts.popleft()
        if len(self._attempts) >= MAX_ATTEMPTS:
            raise AuthError("too many attempts; wait a minute", status=429)
        self._attempts.append(now)

    def setup(self, setup_token: str, passphrase: str) -> None:
        self._throttle()
        if not self.setup_required or self.setup_token is None:
            raise AuthError("operator passphrase is already set", status=409)
        if not secrets.compare_digest(setup_token.strip(), self.setup_token):
            raise AuthError("wrong setup token")
        if len(passphrase) < MIN_PASSPHRASE:
            raise AuthError(f"passphrase must be at least {MIN_PASSPHRASE} characters", status=422)
        salt = secrets.token_bytes(16)
        record = {"scheme": "scrypt", "salt": salt.hex(), "hash": _hash(passphrase, salt).hex()}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(record), encoding="utf-8")
        try:
            self.path.chmod(0o600)
        except OSError:
            pass
        self.setup_token = None

    def verify(self, passphrase: str) -> None:
        """Raise unless this is the operator passphrase. Counts as an attempt."""
        self._throttle()
        if self.setup_required:
            raise AuthError("operator passphrase not set yet", status=409)
        record = json.loads(self.path.read_text(encoding="utf-8"))
        expected = bytes.fromhex(record["hash"])
        if not secrets.compare_digest(_hash(passphrase, bytes.fromhex(record["salt"])), expected):
            raise AuthError("wrong passphrase")

    def login(self, passphrase: str) -> str:
        self.verify(passphrase)
        token = secrets.token_urlsafe(32)
        self._sessions[token] = self._clock() + SESSION_SECONDS
        return token

    def check(self, token: str) -> bool:
        expiry = self._sessions.get(token or "")
        if expiry is None:
            return False
        if self._clock() > expiry:
            del self._sessions[token]
            return False
        return True

    def logout(self, token: str) -> None:
        self._sessions.pop(token, None)
