"""Engagement state backed by SQLite (WAL mode) with legacy state.json auto-migration.

`corvus.db` (SQLite WAL) is the authoritative structured store per engagement, enabling
indexed lookups, atomic transactions, and safe concurrent reads. A JSON snapshot is
also mirrored to `state.json` for backward compatibility with inspection tools and tests.
"""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import threading
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import CoverageEntry, Finding, Mandate, Plan
from .tools.nmap import HostResult


MAX_OBSERVATIONS = 500  # sightings kept per host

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
        }
        self.exploration_notes: dict[str, dict[str, Any]] = {}
        self.murders: dict[str, dict[str, Any]] = {}

        path.parent.mkdir(parents=True, exist_ok=True)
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
        data = json.loads(json_path.read_text(encoding="utf-8"))
        self.kill_switch = bool(data.get("kill_switch", False))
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
            meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
            if "kill_switch" in meta:
                self.kill_switch = bool(json.loads(meta["kill_switch"]))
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

            self.plans = {
                pid: Plan.model_validate(json.loads(payload))
                for pid, payload in conn.execute("SELECT id, payload FROM plans").fetchall()
            }
            self.hosts = {
                addr: json.loads(payload)
                for addr, payload in conn.execute("SELECT address, payload FROM hosts").fetchall()
            }
            self.coverage = [
                CoverageEntry.model_validate(json.loads(payload))
                for (payload,) in conn.execute("SELECT payload FROM coverage ORDER BY seq ASC").fetchall()
            ]
            self.findings = {
                fid: Finding.model_validate(json.loads(payload))
                for fid, payload in conn.execute("SELECT id, payload FROM findings").fetchall()
            }
            self.mandates = {
                mid: Mandate.model_validate(json.loads(payload))
                for mid, payload in conn.execute("SELECT id, payload FROM mandates").fetchall()
            }
            self.exploration_notes = {
                nid: json.loads(payload)
                for nid, payload in conn.execute("SELECT id, payload FROM exploration_notes").fetchall()
            }
            self.murders = {
                mid: json.loads(payload)
                for mid, payload in conn.execute("SELECT id, payload FROM murders").fetchall()
            }

    def _save_to_db(self) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM meta")
            conn.executemany(
                "INSERT INTO meta(key, value) VALUES (?, ?)",
                [
                    ("kill_switch", json.dumps(self.kill_switch)),
                    ("autonomy_level", json.dumps(self.autonomy_level)),
                    ("budget", json.dumps(self.budget)),
                    ("usage", json.dumps(self.usage)),
                ],
            )
            conn.execute("DELETE FROM plans")
            conn.executemany(
                "INSERT INTO plans(id, kind, status, created, payload) VALUES (?, ?, ?, ?, ?)",
                [
                    (
                        pid,
                        p.kind,
                        p.status.value,
                        p.created.isoformat(),
                        json.dumps(p.model_dump(mode="json")),
                    )
                    for pid, p in self.plans.items()
                ],
            )
            conn.execute("DELETE FROM hosts")
            conn.executemany(
                "INSERT INTO hosts(address, state, last_seen, payload) VALUES (?, ?, ?, ?)",
                [
                    (
                        addr,
                        str(h.get("state") or "unknown"),
                        str(h.get("last_seen") or h.get("first_seen") or ""),
                        json.dumps(h),
                    )
                    for addr, h in self.hosts.items()
                ],
            )
            conn.execute("DELETE FROM coverage")
            conn.executemany(
                "INSERT INTO coverage(payload) VALUES (?)",
                [(json.dumps(c.model_dump(mode="json")),) for c in self.coverage],
            )
            conn.execute("DELETE FROM findings")
            conn.executemany(
                "INSERT INTO findings(id, status, asset, payload) VALUES (?, ?, ?, ?)",
                [
                    (fid, f.status.value, f.asset, json.dumps(f.model_dump(mode="json")))
                    for fid, f in self.findings.items()
                ],
            )
            conn.execute("DELETE FROM mandates")
            conn.executemany(
                "INSERT INTO mandates(id, payload) VALUES (?, ?)",
                [(mid, json.dumps(m.model_dump(mode="json"))) for mid, m in self.mandates.items()],
            )
            conn.execute("DELETE FROM exploration_notes")
            conn.executemany(
                "INSERT INTO exploration_notes(id, asset, kind, status, updated_at, payload) VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (
                        nid,
                        str(n.get("asset") or ""),
                        str(n.get("kind") or ""),
                        str(n.get("status") or "open"),
                        str(n.get("updated_at") or ""),
                        json.dumps(n),
                    )
                    for nid, n in self.exploration_notes.items()
                ],
            )
            conn.execute("DELETE FROM murders")
            conn.executemany(
                "INSERT INTO murders(id, updated_at, payload) VALUES (?, ?, ?)",
                [
                    (mid, str(m.get("updated_at") or ""), json.dumps(m))
                    for mid, m in self.murders.items()
                ],
            )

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
            self._save_to_db()
            data = {
                "kill_switch": self.kill_switch,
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
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
            os.replace(tmp, self.path)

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
