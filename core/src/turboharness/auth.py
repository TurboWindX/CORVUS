"""Operator authentication.

The operator proves who they are with a passphrase only they know.  Nothing that
grants approval rights is ever written to disk or to a log: the passphrase is
stored as a salted scrypt hash, and sessions live in memory.

First run: a one-time setup token is printed at startup.  Whoever presents it may
set the passphrase, once.  After that the token is dead.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from collections import deque
from datetime import datetime, timezone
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
        self._lock = threading.Lock()
        self._sessions: dict[str, float] = {}
        self._attempts: deque[float] = deque()
        self.setup_token: str | None = None if path.exists() else secrets.token_urlsafe(18)

    @property
    def setup_required(self) -> bool:
        return not self.path.exists()

    def _check_throttle_locked(self) -> None:
        now = self._clock()
        while self._attempts and now - self._attempts[0] > ATTEMPT_WINDOW:
            self._attempts.popleft()
        if len(self._attempts) >= MAX_ATTEMPTS:
            raise AuthError("too many attempts; wait a minute", status=429)

    def _record_failure_locked(self) -> None:
        self._attempts.append(self._clock())

    def _prune_sessions_locked(self) -> None:
        now = self._clock()
        expired = [tok for tok, exp in self._sessions.items() if now > exp]
        for tok in expired:
            del self._sessions[tok]

    def setup(self, setup_token: str, passphrase: str) -> None:
        with self._lock:
            self._check_throttle_locked()
            if not self.setup_required or self.setup_token is None:
                self._record_failure_locked()
                raise AuthError("operator passphrase is already set", status=409)
            if not secrets.compare_digest(setup_token.strip(), self.setup_token):
                self._record_failure_locked()
                raise AuthError("wrong setup token")
            if len(passphrase) < MIN_PASSPHRASE:
                raise AuthError(f"passphrase must be at least {MIN_PASSPHRASE} characters", status=422)
            salt = secrets.token_bytes(16)
            record = {"scheme": "scrypt", "salt": salt.hex(), "hash": _hash(passphrase, salt).hex()}
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(json.dumps(record))
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp, self.path)
            except BaseException:
                with contextlib.suppress(OSError):
                    tmp.unlink(missing_ok=True)
                raise
            with contextlib.suppress(OSError):
                self.path.chmod(0o600)
            self.setup_token = None

    def verify(self, passphrase: str) -> None:
        """Raise unless this is the operator passphrase. Failed attempts are throttled."""
        with self._lock:
            self._check_throttle_locked()
            if self.setup_required:
                self._record_failure_locked()
                raise AuthError("operator passphrase not set yet", status=409)
            record = json.loads(self.path.read_text(encoding="utf-8"))
            expected = bytes.fromhex(record["hash"])
            if not secrets.compare_digest(_hash(passphrase, bytes.fromhex(record["salt"])), expected):
                self._record_failure_locked()
                raise AuthError("wrong passphrase")

    def login(self, passphrase: str) -> str:
        self.verify(passphrase)
        with self._lock:
            self._prune_sessions_locked()
            token = secrets.token_urlsafe(32)
            self._sessions[token] = self._clock() + SESSION_SECONDS
            return token

    def check(self, token: str) -> bool:
        with self._lock:
            expiry = self._sessions.get(token or "")
            if expiry is None:
                return False
            if self._clock() > expiry:
                del self._sessions[token]
                return False
            return True

    def logout(self, token: str) -> None:
        with self._lock:
            self._sessions.pop(token or "", None)


CLIENT_TOKEN_PREFIX = "corvus_mcp_"


class ClientToken:
    """The token of an MCP client of the operator's own (an editor, a second assistant), made and
    revoked by the operator in the GUI.

    The token is shown once, when it is made: what is kept is its SHA-256, which is enough for a
    value with 256 random bits and gives nothing back to whoever reads the file. There is one
    token at a time: making another replaces it, and the old one stops working at once. A client
    that brings it is served as the brain is (it proposes; nothing runs without the operator)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._record = self._load()

    def _load(self) -> dict | None:
        try:
            record = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        digest = record.get("sha256") if isinstance(record, dict) else None
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            return None  # not a record of ours: no token, and the operator makes one
        return {"sha256": digest, "created_at": str(record.get("created_at") or ""), "ends_with": str(record.get("ends_with") or "")[:4]}

    def status(self) -> dict:
        """Whether there is a token, since when, and its last four characters to tell it by."""
        with self._lock:
            record = self._record
            return {"set": record is not None, "created_at": record["created_at"] if record else None,
                    "ends_with": record["ends_with"] if record else None}

    def issue(self) -> str:
        """Make the token, replacing the one before it, and return it: this once, never again."""
        token = CLIENT_TOKEN_PREFIX + secrets.token_urlsafe(32)
        record = {"sha256": hashlib.sha256(token.encode("utf-8")).hexdigest(),
                  "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "ends_with": token[-4:]}
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(json.dumps(record))
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp, self.path)
            except BaseException:
                with contextlib.suppress(OSError):
                    tmp.unlink(missing_ok=True)
                raise
            self._record = record
        return token

    def revoke(self) -> bool:
        """End the token. True when there was one. The file goes first: a token that could not be
        removed from the disk would be back at the next start."""
        with self._lock:
            had = self._record is not None
            self.path.unlink(missing_ok=True)
            self._record = None
            return had

    def matches(self, supplied: str) -> bool:
        with self._lock:
            record = self._record
        if record is None or not supplied:
            return False
        given = hashlib.sha256(supplied.encode("utf-8", "replace")).hexdigest()
        return hmac.compare_digest(given, record["sha256"])
