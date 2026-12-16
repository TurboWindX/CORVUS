"""Engagement state backed by SQLite (WAL mode) with legacy state.json auto-migration.

`corvus.db` (SQLite WAL) is the authoritative structured store per engagement, enabling
indexed lookups, atomic transactions, and safe concurrent reads. A JSON snapshot is
also mirrored to `state.json` for backward compatibility with inspection tools and tests.

The mirror is written through `atomic_write_text`: a reader, or a restart after a crash, finds
either the previous snapshot or the new one, never a part of one.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import CoverageEntry, Finding, Mandate, Plan
from .tools.nmap import HostResult


log = logging.getLogger(__name__)

MAX_OBSERVATIONS = 500  # sightings kept per host

_TMP_SUFFIX = ".tmp"
_STALE_TMP_SECONDS = 60.0  # a temporary file older than this belongs to a writer that died
_REPLACE_ATTEMPTS = 5


class StoreError(ValueError):
    """The state on disk cannot be loaded or has changed since it was read."""


def _replace(tmp: Path, path: Path) -> None:
    """os.replace, tried again when Windows refuses it because another program (an antivirus
    scan, a viewer) has the destination open at that moment."""
    for attempt in range(1, _REPLACE_ATTEMPTS + 1):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if attempt == _REPLACE_ATTEMPTS:
                raise
            time.sleep(0.02 * attempt)


def _fsync_dir(folder: Path) -> None:
    """Make the rename itself durable. Windows cannot open a directory for this; there the
    rename is journalled by the filesystem."""
    if os.name == "nt":
        return
    with contextlib.suppress(OSError):
        fd = os.open(folder, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def atomic_write_text(path: Path, text: str, encoding: str = "utf-8") -> None:
    """Replace the content of `path` so that it holds the old text or the new text, never a part.

    The text goes to a temporary file in the same directory, is flushed to the disk, and only then
    takes the place of `path` in one rename. A crash before the rename leaves `path` untouched; a
    failure removes the temporary file. The temporary name carries the process and the thread, so
    two writers do not write into each other's file.
    """
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}{_TMP_SUFFIX}")
    try:
        with open(tmp, "w", encoding=encoding, newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        _replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    _fsync_dir(path.parent)


def _drop_stale_tmp(path: Path) -> None:
    """Remove what a writer that died left beside `path`: this module's temporary files, and the
    `state.tmp` an earlier version wrote. A recent one is left, it may be in use."""
    now = time.time()
    leftovers = [*path.parent.glob(f".{path.name}.*{_TMP_SUFFIX}"), path.with_suffix(_TMP_SUFFIX)]
    for leftover in leftovers:
        with contextlib.suppress(OSError):
            if now - leftover.stat().st_mtime > _STALE_TMP_SECONDS:
                leftover.unlink()

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS plans (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    created TEXT NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_plans_kind_status ON plans(kind, status);
CREATE TABLE IF NOT EXISTS hosts (
    address TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS coverage (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    asset TEXT NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_asset ON findings(asset);
CREATE TABLE IF NOT EXISTS mandates (
    id TEXT PRIMARY KEY,
    payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS exploration_notes (
    id TEXT PRIMARY KEY,
    asset TEXT NOT NULL,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_exploration_asset ON exploration_notes(asset, status);
CREATE TABLE IF NOT EXISTS murders (
    id TEXT PRIMARY KEY,
    updated_at TEXT NOT NULL,
    payload TEXT NOT NULL
);
"""


class Store:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.db_path = path.with_name("corvus.db")
        self._lock = threading.RLock()
        self.kill_switch = False
        self.shutdown_errors: list[str] = []
        self.plans: dict[str, Plan] = {}
        self.hosts: dict[str, dict] = {}
        self.coverage: list[CoverageEntry] = []
        self.findings: dict[str, Finding] = {}
        self.autonomy_level = 1
        self.mandates: dict[str, Mandate] = {}
        self.budget: dict[str, int | float | None] = {
            "max_turns": None,
            "max_cost_usd": None,
            "max_tokens": None,
        }
        self.usage: dict[str, int | float | str | None] = {
            "turns": 0,
            "input_tokens": 0,
            "output_tokens": 0,
            "cache_read_tokens": 0,
            "cache_creation_tokens": 0,
            "cost_usd": 0.0,
            "last_turn_at": None,
            "crow_runs": 0,
            "crow_cost_usd": 0.0,
            "crow_input_tokens": 0,
            "crow_output_tokens": 0,
            "crow_cache_read_tokens": 0,
            "crow_cache_creation_tokens": 0,
        }
        self.exploration_notes: dict[str, dict[str, Any]] = {}
        self.murders: dict[str, dict[str, Any]] = {}
        self.pending_worker_events: list[dict[str, Any]] = []
        # Last-committed serialized payloads per SQLite table for incremental upserts.
        self._db_state: dict[str, dict[str, str]] = {}
        self._db_coverage: list[str] = []
        self._db_revision: str | None = None

        path.parent.mkdir(parents=True, exist_ok=True)
        _drop_stale_tmp(path)
        had_db = self.db_path.is_file() and self.db_path.stat().st_size > 0
        self._init_db()
        if had_db and self._db_has_state():
            self._load_from_db()
        elif path.exists():
            self._load_from_json(path)
            self._save_to_db()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            conn.execute("PRAGMA busy_timeout=5000;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA)

    def _db_has_state(self) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) FROM meta").fetchone()
            return bool(row and row[0] > 0)

    def _load_from_json(self, json_path: Path) -> None:
        """Load the JSON snapshot. It is read only when corvus.db holds no state; a snapshot that
        does not parse is refused by name, because starting empty would silently clear the kill
        switch, the mandates and the spent budget."""
        try:
            data = json.loads(json_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise StoreError(f"{json_path}: cannot be read as engagement state: {exc}") from exc
        if not isinstance(data, dict):
            raise StoreError(f"{json_path}: engagement state must be a JSON object")
        self.kill_switch = bool(data.get("kill_switch", False))
        self.shutdown_errors = list(data.get("shutdown_errors") or [])
        self.pending_worker_events = list(data.get("pending_worker_events") or [])
        self.plans = {k: Plan.model_validate(v) for k, v in data.get("plans", {}).items()}
        self.hosts = data.get("hosts", {})
        self.coverage = [CoverageEntry.model_validate(c) for c in data.get("coverage", [])]
        self.findings = {k: Finding.model_validate(v) for k, v in data.get("findings", {}).items()}
        self.autonomy_level = int(data.get("autonomy_level", 1))
        self.mandates = {k: Mandate.model_validate(v) for k, v in data.get("mandates", {}).items()}
        if isinstance(data.get("budget"), dict):
            self.budget.update({k: data["budget"].get(k) for k in self.budget})
        if isinstance(data.get("usage"), dict):
            self.usage.update({k: data["usage"].get(k, self.usage[k]) for k in self.usage})
        if isinstance(data.get("exploration_notes"), dict):
            self.exploration_notes = {
                k: v for k, v in data["exploration_notes"].items() if isinstance(v, dict)
            }
        if isinstance(data.get("murders"), dict):
            self.murders = {k: v for k, v in data["murders"].items() if isinstance(v, dict)}

    def _load_from_db(self) -> None:
        with self._connect() as conn:
            # All rows and the revision must come from the same WAL snapshot.
            conn.execute("BEGIN")
            meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
            self._db_revision = meta.pop("store_revision", None)
            if "kill_switch" in meta:
                self.kill_switch = bool(json.loads(meta["kill_switch"]))
            if "shutdown_errors" in meta:
                self.shutdown_errors = json.loads(meta["shutdown_errors"])
            if "pending_worker_events" in meta:
                self.pending_worker_events = json.loads(meta["pending_worker_events"])
            if "autonomy_level" in meta:
                self.autonomy_level = int(json.loads(meta["autonomy_level"]))
            if "budget" in meta:
                parsed = json.loads(meta["budget"])
                if isinstance(parsed, dict):
                    self.budget.update({k: parsed.get(k) for k in self.budget})
            if "usage" in meta:
                parsed = json.loads(meta["usage"])
                if isinstance(parsed, dict):
                    self.usage.update({k: parsed.get(k, self.usage[k]) for k in self.usage})

            self.plans = {}
            plan_cache: dict[str, str] = {}
            for pid, payload in conn.execute("SELECT id, payload FROM plans").fetchall():
                self.plans[pid] = Plan.model_validate(json.loads(payload))
                plan_cache[pid] = payload
            self.hosts = {}
            host_cache: dict[str, str] = {}
            for addr, payload in conn.execute("SELECT address, payload FROM hosts").fetchall():
                self.hosts[addr] = json.loads(payload)
                host_cache[addr] = payload
            self.coverage = []
            cov_cache: list[str] = []
            for (payload,) in conn.execute("SELECT payload FROM coverage ORDER BY seq ASC").fetchall():
                self.coverage.append(CoverageEntry.model_validate(json.loads(payload)))
                cov_cache.append(payload)
            self.findings = {}
            finding_cache: dict[str, str] = {}
            for fid, payload in conn.execute("SELECT id, payload FROM findings").fetchall():
                self.findings[fid] = Finding.model_validate(json.loads(payload))
                finding_cache[fid] = payload
            self.mandates = {}
            mandate_cache: dict[str, str] = {}
            for mid, payload in conn.execute("SELECT id, payload FROM mandates").fetchall():
                self.mandates[mid] = Mandate.model_validate(json.loads(payload))
                mandate_cache[mid] = payload
            self.exploration_notes = {}
            note_cache: dict[str, str] = {}
            for nid, payload in conn.execute("SELECT id, payload FROM exploration_notes").fetchall():
                self.exploration_notes[nid] = json.loads(payload)
                note_cache[nid] = payload
            self.murders = {}
            murder_cache: dict[str, str] = {}
            for mid, payload in conn.execute("SELECT id, payload FROM murders").fetchall():
                self.murders[mid] = json.loads(payload)
                murder_cache[mid] = payload
            self._db_state = {
                "meta": dict(meta),
                "plans": plan_cache,
                "hosts": host_cache,
                "findings": finding_cache,
                "mandates": mandate_cache,
                "exploration_notes": note_cache,
                "murders": murder_cache,
            }
            self._db_coverage = cov_cache

    def _serialize(self) -> dict[str, Any]:
        """Serialize the in-memory store once for both SQLite upserts and the JSON mirror."""
        return {
            "kill_switch": self.kill_switch,
            "shutdown_errors": self.shutdown_errors,
            "pending_worker_events": self.pending_worker_events,
            "plans": {k: p.model_dump(mode="json") for k, p in self.plans.items()},
            "hosts": self.hosts,
            "coverage": [c.model_dump(mode="json") for c in self.coverage],
            "findings": {k: f.model_dump(mode="json") for k, f in self.findings.items()},
            "autonomy_level": self.autonomy_level,
            "mandates": {k: m.model_dump(mode="json") for k, m in self.mandates.items()},
            "budget": self.budget,
            "usage": self.usage,
            "exploration_notes": self.exploration_notes,
            "murders": self.murders,
        }

    @staticmethod
    def _lock_revision(conn: sqlite3.Connection) -> str | None:
        """Serialize the revision check with competing writers, including other processes."""
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT value FROM meta WHERE key='store_revision'").fetchone()
        return row[0] if row else None

    def _save_to_db(self, *, mirror: bool = False) -> None:
        data = self._serialize()

        meta_payloads = {
            "kill_switch": json.dumps(data["kill_switch"]),
            "shutdown_errors": json.dumps(data["shutdown_errors"]),
            "pending_worker_events": json.dumps(data["pending_worker_events"]),
            "autonomy_level": json.dumps(data["autonomy_level"]),
            "budget": json.dumps(data["budget"]),
            "usage": json.dumps(data["usage"]),
        }
        plan_payloads = {pid: json.dumps(pd) for pid, pd in data["plans"].items()}
        host_payloads = {addr: json.dumps(h) for addr, h in data["hosts"].items()}
        cov_payloads = [json.dumps(c) for c in data["coverage"]]
        finding_payloads = {fid: json.dumps(fd) for fid, fd in data["findings"].items()}
        mandate_payloads = {mid: json.dumps(md) for mid, md in data["mandates"].items()}
        note_payloads = {nid: json.dumps(n) for nid, n in data["exploration_notes"].items()}
        murder_payloads = {mid: json.dumps(m) for mid, m in data["murders"].items()}

        def _sync_keyed(
            conn: sqlite3.Connection,
            table: str,
            pk: str,
            payloads: dict[str, str],
            upsert_sql: str,
            row_fn,
        ) -> None:
            prev = self._db_state.get(table)
            if prev is None:
                conn.execute(f"DELETE FROM {table}")
                if payloads:
                    conn.executemany(upsert_sql, [row_fn(k, p) for k, p in payloads.items()])
                return
            removed = [(k,) for k in prev if k not in payloads]
            if removed:
                conn.executemany(f"DELETE FROM {table} WHERE {pk} = ?", removed)
            changed = [row_fn(k, p) for k, p in payloads.items() if prev.get(k) != p]
            if changed:
                conn.executemany(upsert_sql, changed)

        with self._connect() as conn:
            if self._lock_revision(conn) != self._db_revision:
                raise StoreError("stale engagement state: reload before saving changes")
            _sync_keyed(
                conn, "meta", "key", meta_payloads,
                "INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                lambda k, p: (k, p),
            )
            _sync_keyed(
                conn, "plans", "id", plan_payloads,
                "INSERT INTO plans(id, kind, status, created, payload) VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET kind=excluded.kind, status=excluded.status, "
                "created=excluded.created, payload=excluded.payload",
                lambda pid, p: (
                    pid,
                    self.plans[pid].kind,
                    self.plans[pid].status.value,
                    self.plans[pid].created.isoformat(),
                    p,
                ),
            )
            _sync_keyed(
                conn, "hosts", "address", host_payloads,
                "INSERT INTO hosts(address, state, last_seen, payload) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(address) DO UPDATE SET state=excluded.state, last_seen=excluded.last_seen, "
                "payload=excluded.payload",
                lambda addr, p: (
                    addr,
                    str(self.hosts[addr].get("state") or "unknown"),
                    str(self.hosts[addr].get("last_seen") or self.hosts[addr].get("first_seen") or ""),
                    p,
                ),
            )
            if (
                "plans" in self._db_state
                and len(cov_payloads) >= len(self._db_coverage)
                and cov_payloads[: len(self._db_coverage)] == self._db_coverage
            ):
                new_cov = cov_payloads[len(self._db_coverage) :]
                if new_cov:
                    conn.executemany("INSERT INTO coverage(payload) VALUES (?)", [(p,) for p in new_cov])
            else:
                conn.execute("DELETE FROM coverage")
                if cov_payloads:
                    conn.executemany("INSERT INTO coverage(payload) VALUES (?)", [(p,) for p in cov_payloads])
            _sync_keyed(
                conn, "findings", "id", finding_payloads,
                "INSERT INTO findings(id, status, asset, payload) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET status=excluded.status, asset=excluded.asset, "
                "payload=excluded.payload",
                lambda fid, p: (fid, self.findings[fid].status.value, self.findings[fid].asset, p),
            )
            _sync_keyed(
                conn, "mandates", "id", mandate_payloads,
                "INSERT INTO mandates(id, payload) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload",
                lambda mid, p: (mid, p),
            )
            _sync_keyed(
                conn, "exploration_notes", "id", note_payloads,
                "INSERT INTO exploration_notes(id, asset, kind, status, updated_at, payload) VALUES (?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET asset=excluded.asset, kind=excluded.kind, status=excluded.status, "
                "updated_at=excluded.updated_at, payload=excluded.payload",
                lambda nid, p: (
                    nid,
                    str(self.exploration_notes[nid].get("asset") or ""),
                    str(self.exploration_notes[nid].get("kind") or ""),
                    str(self.exploration_notes[nid].get("status") or "open"),
                    str(self.exploration_notes[nid].get("updated_at") or ""),
                    p,
                ),
            )
            _sync_keyed(
                conn, "murders", "id", murder_payloads,
                "INSERT INTO murders(id, updated_at, payload) VALUES (?, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET updated_at=excluded.updated_at, payload=excluded.payload",
                lambda mid, p: (mid, str(self.murders[mid].get("updated_at") or ""), p),
            )

            revision = self._db_revision
            if conn.total_changes or revision is None:
                revision = json.dumps(uuid.uuid4().hex)
                conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('store_revision', ?)", (revision,))
            # SQLite is authoritative even if writing the compatibility mirror fails.
            conn.commit()
            self._db_revision = revision
            self._db_state = {
                "meta": meta_payloads,
                "plans": plan_payloads,
                "hosts": host_payloads,
                "findings": finding_payloads,
                "mandates": mandate_payloads,
                "exploration_notes": note_payloads,
                "murders": murder_payloads,
            }
            self._db_coverage = cov_payloads
            if mirror:
                snapshot = json.dumps(data, indent=1)
                # A newer commit between transactions owns the mirror. Keep the
                # write reservation through publication so it cannot race the rename.
                if self._lock_revision(conn) == revision:
                    atomic_write_text(self.path, snapshot)

    def db_stats(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            counts = {
                table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                for table in ("plans", "hosts", "coverage", "findings", "mandates", "exploration_notes", "murders")
            }
        return {"backend": "sqlite", "journal_mode": str(mode).lower(), "path": str(self.db_path), "counts": counts}

    def save(self) -> None:
        with self._lock:
            self._save_to_db(mirror=True)

    def note_hosts(self, found: list[tuple[str, str]], source: str) -> int:
        """Register an address the directory resolved, with the computer's name, WITHOUT claiming
        the host is up: a scan says that. Nothing a scan already said is changed. Returns how many
        addresses were not known at all."""
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        new = 0
        with self._lock:
            for address, name in found:
                record = self.hosts.get(address)
                if record is None:
                    record = self.hosts[address] = {
                        "address": address, "state": "unknown", "mac": "", "hostnames": [],
                        "ports": {}, "first_seen": now, "sources": [],
                    }
                    new += 1
                for value in (name, name.split(".")[0]):
                    if value and value not in record.setdefault("hostnames", []):
                        record["hostnames"].append(value)
                if source not in record.setdefault("sources", []):
                    record["sources"].append(source)
            self.save()
        return new

    def note_smb_hosts(self, found: list[dict], source: str) -> int:
        """Keep what NetExec said about hosts it connected to over SMB: their names, their domain,
        whether they require SMB signing, whether they are domain controllers. WITHOUT claiming the
        host is up (a scan says that) and without dropping anything already known. Returns how many
        records were changed.

        These are the two facts the first part of the GOAD walkthrough leans on: the domain
        controllers are the hosts with signing on, and a server without it is where a relay may be
        pointed. NetExec prints them on every run and the harness used to discard them."""
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        changed = 0
        with self._lock:
            for fact in found:
                address = str((fact or {}).get("address") or "").strip()
                if not address:
                    continue
                record = self.hosts.get(address)
                if record is None:
                    record = self.hosts[address] = {
                        "address": address, "state": "unknown", "mac": "", "hostnames": [],
                        "ports": {}, "first_seen": now, "sources": [],
                    }
                smb = dict(record.get("smb") or {})
                fresh = {"signing": bool(fact.get("signing"))}
                for key in ("name", "domain", "os"):
                    value = str(fact.get(key) or "").strip()
                    if value:
                        fresh[key] = value
                for key in ("smbv1", "dc", "ntlm", "guest", "null_auth"):
                    if fact.get(key) is not None:
                        fresh[key] = bool(fact.get(key))
                fresh["seen"] = now
                if source and source not in record.setdefault("sources", []):
                    record["sources"].append(source)
                if smb.get("signing") != fresh["signing"] or any(
                        smb.get(k) != fresh.get(k) for k in ("name", "domain", "os", "dc")):
                    changed += 1
                record["smb"] = {**smb, **fresh}
                for value in (fresh.get("name", ""), fresh.get("name", "").split(".")[0]):
                    if value and value not in record.setdefault("hostnames", []):
                        record["hostnames"].append(value)
            if found:
                self.save()
        return changed

    def upsert_hosts(
        self, hosts: list[HostResult], source: str, step: str = "", check: str = ""
    ) -> None:
        """Merge what a step reported into the host records.

        Nothing already known is dropped: new values replace old ones only when
        the tool reported something, and every sighting is added to the host's
        history, so a port that was open last week and is not today stays visible.
        """
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        seen_by = f"{source}/{step}" if step else source
        with self._lock:
            for host in hosts:
                record = self.hosts.setdefault(
                    host.address,
                    {
                        "address": host.address,
                        "state": host.state,
                        "mac": "",
                        "hostnames": [],
                        "ports": {},
                        "first_seen": now,
                        "sources": [],
                    },
                )
                record["state"] = host.state
                record["last_seen"] = now
                for field in ("mac", "mac_vendor", "reason"):
                    record[field] = getattr(host, field) or record.get(field, "")
                for field in ("rtt_ms", "distance", "uptime_seconds"):
                    if getattr(host, field) is not None:
                        record[field] = getattr(host, field)
                for field, values in (("hostnames", host.hostnames), ("os_guesses", host.os_guesses)):
                    known_values = record.setdefault(field, [])
                    known_values += [v for v in values if v not in known_values]
                if source not in record["sources"]:
                    record["sources"].append(source)
                for port in host.ports:
                    key = f"{port.port}/{port.protocol}"
                    known = record["ports"].get(key)
                    if known is None:
                        known = record["ports"][key] = {
                            "port": port.port,
                            "protocol": port.protocol,
                            "first_seen": now,
                        }
                    known["state"] = port.state
                    known["last_seen"] = now
                    for field in (
                        "reason", "service", "product", "version", "extrainfo",
                        "ostype", "devicetype", "tunnel", "method",
                    ):
                        known[field] = getattr(port, field) or known.get(field, "")
                    if port.confidence is not None:
                        known["confidence"] = port.confidence
                    cpes = known.setdefault("cpe", [])
                    cpes += [c for c in port.cpe if c not in cpes]
                    known.setdefault("scripts", {}).update(port.scripts)
                    seen = known.setdefault("sources", [])
                    if seen_by not in seen:
                        seen.append(seen_by)
                history = record.setdefault("observations", [])
                history.append(
                    {
                        "at": now,
                        "plan": source,
                        "step": step,
                        "check": check,
                        "state": host.state,
                        "open": sorted(
                            (f"{p.port}/{p.protocol}" for p in host.ports if p.state == "open"),
                            key=lambda k: int(k.split("/")[0]),
                        ),
                    }
                )
                del history[:-MAX_OBSERVATIONS]
            self.save()
