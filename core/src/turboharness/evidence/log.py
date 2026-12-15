"""Append-only evidence log.

One JSON object per line.  Each record carries the hash of the previous one, so
editing or removing a line breaks the chain and verify() reports where.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

GENESIS = "0" * 64


class EvidenceError(ValueError):
    """The evidence log on disk cannot be loaded as a valid, gap-free chain."""


def _digest(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode()).hexdigest()


class EvidenceLog:
    def __init__(self, path: Path, engagement: str) -> None:
        self.path = path
        self.engagement = engagement
        self._lock = threading.Lock()
        self._seq = 0
        self._prev = GENESIS
        self._good_end = 0
        self._open_issues: list[dict[str, Any]] = []
        self._worker_completions: set[tuple[str, str]] = set()
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            for record in self._iter(loading=True):
                self._seq, self._prev = record["seq"], record["hash"]
                self._track_record(record)
            self._heal()

    def _track_record(self, record: dict[str, Any]) -> None:
        kind = record.get("kind")
        if kind == "crow_finished":
            payload = record.get("payload")
            if isinstance(payload, dict):
                self._worker_completions.add((str(payload.get("murder")), str(payload.get("crow"))))
        elif kind == "harness_issue":
            self._open_issues.append(record)
        elif kind == "harness_issues_acknowledged":
            self._open_issues.clear()

    def open_harness_issues(self) -> list[dict[str, Any]]:
        """Unacknowledged `harness_issue` records (newest first)."""
        with self._lock:
            return list(reversed(self._open_issues))

    def has_worker_completion(self, event: dict) -> bool:
        with self._lock:
            return (str(event["murder"]), str(event["crow"])) in self._worker_completions

    def _iter(self, *, loading: bool = False):
        """Yield each record, by byte, so a crash fragment can be told from tampering.

        An unclean shutdown can leave the last block never flushed: the filesystem reads it back
        as NUL bytes (or the write was cut short). Such a *trailing* all-NUL/blank fragment is a
        crash artifact, not data -- skip it, and record the offset of the last good record so
        __init__ can truncate the fragment away (self-heal). But a NUL/blank fragment with a valid
        record *after* it is an interior gap, and a non-NUL line that is not JSON is garbage: both
        mean the log is not what was written, so raise rather than silently load a damaged chain.
        A record edited in place stays valid JSON and loads here as before -- verify() still catches
        that by the hash chain; this guard is only about lines that do not parse at all.
        """
        corrupt_at: int | None = None  # a NUL fragment seen but not yet known to be trailing
        with open(self.path, "rb") as handle:
            offset = 0
            for lineno, raw in enumerate(handle, 1):
                end = offset + len(raw)
                offset = end
                if not raw.strip(b"\x00\r\n\t "):  # blank or NUL-only
                    if b"\x00" in raw and corrupt_at is None:
                        corrupt_at = lineno  # a crash fragment; tolerated only if nothing follows
                    continue
                if corrupt_at is not None:
                    raise EvidenceError(
                        f"{self.path}: corrupt fragment at line {corrupt_at} with a valid record "
                        f"after it (line {lineno}) -- refusing to load a log with an interior gap"
                    )
                try:
                    record = json.loads(raw.decode("utf-8"))
                except (ValueError, UnicodeDecodeError) as exc:
                    raise EvidenceError(f"{self.path}: line {lineno} is not valid JSON: {exc}") from exc
                if loading:
                    self._good_end = end
                yield record

    def _heal(self) -> None:
        """Drop a tolerated trailing crash fragment from the file, so the next append is clean and
        the fragment never becomes an interior gap on the following load."""
        try:
            size = self.path.stat().st_size
        except OSError:
            return
        if size > self._good_end:
            with open(self.path, "r+b") as handle:
                handle.truncate(self._good_end)
            log.warning("evidence log %s: dropped %d trailing byte(s) of a crash fragment",
                        self.path, size - self._good_end)

    def append(self, kind: str, payload: dict[str, Any], operator: str = "system") -> dict[str, Any]:
        with self._lock:
            record: dict[str, Any] = {
                "seq": self._seq + 1,
                "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                "engagement": self.engagement,
                "operator": operator,
                "kind": kind,
                "payload": payload,
                "prev": self._prev,
            }
            record["hash"] = _digest(record)
            line = (json.dumps(record, ensure_ascii=True) + "\n").encode("utf-8")
            # Unbuffered writes keep close() from replaying a short write after rollback.
            with open(self.path, "ab", buffering=0) as handle:
                start = handle.seek(0, os.SEEK_END)
                if start != self._good_end:
                    raise EvidenceError("evidence length changed outside this writer")
                try:
                    if handle.write(line) != len(line):
                        raise OSError("short evidence write")
                    os.fsync(handle.fileno())
                except OSError:
                    handle.truncate(start)
                    os.fsync(handle.fileno())
                    raise
            self._good_end = start + len(line)
            self._seq, self._prev = record["seq"], record["hash"]
            self._track_record(record)
            return record

    def read(self, limit: int | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if not self.path.exists():
                return []
            if limit and limit > 0:
                return list(deque(self._iter(), maxlen=limit))
            return list(self._iter())

    def verify(self) -> tuple[bool, int | None]:
        """Return (intact, seq of first bad record)."""
        snapshot = self.verified_tail(0)
        return snapshot["intact"], snapshot["first_bad_seq"]

    def verified_tail(self, limit: int) -> dict:
        """Verify all history and collect a bounded tail from the same read."""
        with self._lock:
            tail: deque[dict] = deque(maxlen=limit)
            prev, expected, bad = GENESIS, 1, None
            if self.path.exists():
                for record in self._iter():
                    if bad is None and (
                        record.get("seq") != expected or record.get("prev") != prev
                        or record.get("hash") != _digest(record)
                    ):
                        bad = expected
                    prev, expected = record.get("hash", ""), expected + 1
                    tail.append(record)
            if bad is None and (expected - 1 != self._seq or prev != self._prev):
                bad = min(expected, self._seq + 1)
            return {"intact": bad is None, "first_bad_seq": bad, "records": list(reversed(tail)),
                    "open_harness_issues": list(reversed(self._open_issues))}
