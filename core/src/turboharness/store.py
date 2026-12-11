"""Engagement state: plans, discovered hosts, kill switch. One JSON file."""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path

from .models import CoverageEntry, Finding, Mandate, Plan
from .tools.nmap import HostResult


MAX_OBSERVATIONS = 500  # sightings kept per host


class Store:
    def __init__(self, path: Path) -> None:
        self.path = path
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
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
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

    def save(self) -> None:
        with self._lock:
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
