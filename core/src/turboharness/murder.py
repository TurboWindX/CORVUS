"""Core control plane for Murder of Crows: per-crow bearer leases, slice enforcement, and rollup.

The assistant service runs the short-lived `claude -p` worker processes (`workers.py`).
`core` owns:
  - minting and revoking ephemeral per-crow bearer tokens (`CrowTokenRegistry`),
  - binding each incoming `/mcp` request to its `CrowLease` via a ContextVar,
  - filtering `tools/list` and refusing disallowed tools or out-of-slice targets,
  - rolling finished crow spend/usage into the engagement budget (once per crow) and
    persisting murder records into `corvus.db`,
  - telling a crow, in every tool answer, how many tool calls and seconds its run has left
    (`crow_budget`). The limits are the assistant service's, and it is the one that enforces
    them; core is only where every tool answer is written, so it is where the count is shown.
"""

from __future__ import annotations

import hmac
import ipaddress
import re
import secrets
import threading
import time
import uuid
from collections.abc import Callable
from contextvars import ContextVar, Token
from dataclasses import dataclass
from typing import ClassVar
from datetime import datetime, timezone
from typing import Any


TERMINAL_CROW_STATUSES = frozenset({"done", "failed", "stopped", "capped"})
_TARGET_KEYS = frozenset(
    {
        "target",
        "targets",
        "host",
        "hosts",
        "address",
        "addresses",
        "dc_ip",
        "dc",
        "domain_controller",
        "ca_host",
        "reach_host",
        "kdc_host",
        "record_ip",
        "url",
        "relay_target",
        "target_ip",
        "asset",
        "victim",
        "listener_ip",
        "pivot_listen_addr",
    }
)
# How long a lease lives when nothing ends it (CrowTokenRegistry._deadline): the time past its
# run's own limit, and the time a crow may stay unheard of.
DEFAULT_LEASE_TTL_S = 7200.0
LEASE_GRACE_S = 600.0
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")


class MurderError(ValueError):
    pass


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _limit(limits: dict[str, Any] | None, key: str) -> int:
    """One limit out of what the assistant service reported: a positive whole number, or 0."""
    value = (limits or {}).get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    return max(0, int(value))


def _parse_network(raw: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    text = (raw or "").strip()
    if not text:
        return None
    # Handle asset form like "10.2.10.12:445/tcp"
    if ":" in text and "/" in text and text.count(":") == 1:
        text = text.split(":", 1)[0]
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


@dataclass(frozen=True)
class CrowLease:
    crow_id: str
    murder_id: str
    name: str
    addresses: tuple[str, ...]
    tools: frozenset[str]
    created_at: str
    # Whether the worker role runs on the engagement's own, verified local model. Only then may
    # this crow read the text of a share (snaffle_triage_read): on any other model that text
    # would leave the engagement, so the crow works from metadata alone.
    local_verified: bool = False
    # The limits of this crow's run, as the assistant service holds them (0: not known here, and
    # then no count is shown). Shown to the crow, never enforced from here.
    max_calls: int = 0
    max_seconds: int = 0

    # Tools no crow is ever given, whatever a task says, with the reason: {name: reason}. Filled
    # in by the module that keeps the list (workers.CROW_NEVER), so that this door knows it too.
    never_tools: ClassVar[dict[str, str]] = {}

    def allows_tool(self, tool_name: str) -> bool:
        if not tool_name or tool_name.startswith("murder_") or tool_name in NEVER_BUILT_IN:
            return False
        if tool_name in CrowLease.never_tools:
            return False
        if not self.tools:
            return True
        return tool_name in self.tools

    def allows_target(self, raw: str) -> bool:
        if not self.addresses:
            return True
        candidate = _parse_network(raw)
        if candidate is None:
            # Non-IP strings (e.g. hostnames) are refused when an IP slice is pinned
            return False
        for allowed in self.addresses:
            net = _parse_network(allowed)
            if net is not None and candidate.version == net.version and candidate.subnet_of(net):
                return True
        return False

    def check_kwargs(self, kwargs: dict[str, Any]) -> str | None:
        """Return a refusal message if any target/host argument lies outside this crow's slice."""
        if not self.addresses:
            return None
        for key, value in kwargs.items():
            if key not in _TARGET_KEYS or value is None or value == "":
                continue
            values = value if isinstance(value, (list, tuple, set)) else [value]
            for item in values:
                if not isinstance(item, str) or not item.strip():
                    continue
                if not self.allows_target(item):
                    return (
                        f"crow {self.crow_id} ({self.name}) refused: parameter {key!r} "
                        f"is outside its slice ({', '.join(self.addresses)})"
                    )
        return None


# Refused by the lease itself, whoever fills never_tools: a worker starts no murder of its own,
# reads or writes no raw depot secret, records no retest verdict, and moves no network boundary.
NEVER_BUILT_IN = (
    "murder_",
    "pivot_propose",
    "pivot_stop",
    "relay_start",
    "relay_coerce",
    "relay_stop",
    "loot_get",
    "loot_add_from_evidence",
    "finding_retest",
)


_CURRENT_CROW: ContextVar[CrowLease | None] = ContextVar("corvus_current_crow", default=None)


def current_crow() -> CrowLease | None:
    return _CURRENT_CROW.get()


def bind_crow(lease: CrowLease | None) -> Token[CrowLease | None]:
    return _CURRENT_CROW.set(lease)


def unbind_crow(tok: Token[CrowLease | None]) -> None:
    _CURRENT_CROW.reset(tok)


class CrowTokenRegistry:
    """Thread-safe ephemeral bearer token store for active and queued crows."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._lock = threading.RLock()
        self._by_token: dict[str, CrowLease] = {}
        self._token_by_crow: dict[str, str] = {}
        self._accounted_crows: set[str] = set()
        self._clock = clock
        self._calls: dict[str, int] = {}          # tool calls seen, per crow
        self._first_seen: dict[str, float] = {}   # when a crow first reached core, per crow
        # when a crow was last known to be wanted, per crow: at its minting, and each time the
        # assistant service lists it as waiting or running (reconcile_views)
        self._listed: dict[str, float] = {}

    def mint_murder(
        self,
        tasks: list[dict[str, Any]],
        valid_tools: set[str],
        *,
        murder_id: str = "",
        local_verified: bool = False,
        never: dict[str, str] | None = None,
        limits: dict[str, Any] | None = None,
    ) -> tuple[str, dict[str, str], dict[str, str], list[CrowLease]]:
        """Validate tasks and mint (murder_id, crow_ids, tokens, leases) before dispatching.

        limits: the worker role's limits as the assistant service reports them (`calls`,
        `seconds`), written on every lease so that a crow's tool answers can count them down.

        never: the tools no crow is ever given ({name: reason}, workers.CROW_NEVER). A task that
        names one is refused here, before any token exists: the assistant service refuses it too,
        but a lease minted for it would already be a token that could call the tool."""
        if not tasks or len(tasks) > 32:
            raise MurderError("tasks must contain between 1 and 32 crow tasks")
        mid = (murder_id or "").strip() or f"murder-{uuid.uuid4().hex[:8]}"
        now = _now_iso()
        max_calls, max_seconds = _limit(limits, "calls"), _limit(limits, "seconds")
        seen_names: set[str] = set()
        crow_ids: dict[str, str] = {}
        tokens: dict[str, str] = {}
        leases: list[CrowLease] = []

        for raw in tasks:
            if not isinstance(raw, dict):
                raise MurderError("each task must be an object")
            name = str(raw.get("name") or "").strip().lower()
            if not _NAME_RE.match(name):
                raise MurderError(f"invalid crow name {name!r}: use lowercase letters, digits, dashes (max 40 chars)")
            if name in seen_names:
                raise MurderError(f"duplicate crow task name {name!r}")
            seen_names.add(name)

            brief = str(raw.get("brief") or "").strip()
            if not brief:
                raise MurderError(f"task {name!r} is missing a brief")

            raw_addrs = raw.get("addresses") or []
            norm_addrs: list[str] = []
            for a in raw_addrs:
                net = _parse_network(str(a))
                if net is None:
                    raise MurderError(f"task {name!r} has invalid address/CIDR {a!r}")
                norm_addrs.append(str(net))
            norm_addrs = sorted(set(norm_addrs))

            raw_tools = raw.get("tools") or []
            norm_tools: list[str] = []
            for t in raw_tools:
                tname = str(t).strip()
                if not tname:
                    continue
                if tname.startswith("murder_"):
                    raise MurderError(f"task {name!r} cannot grant recursive tool {tname!r}")
                if never and tname in never:
                    raise MurderError(f"task {name!r}: a crow is never given {tname!r}: {never[tname]}")
                if tname not in valid_tools:
                    raise MurderError(f"task {name!r} references unknown MCP tool {tname!r}")
                norm_tools.append(tname)
            norm_tools = sorted(set(norm_tools))
            if not norm_tools and not norm_addrs:
                raise MurderError(f"task {name!r} must specify tools or addresses")

            cid = f"crow-{uuid.uuid4().hex[:8]}"
            tok = secrets.token_urlsafe(32)
            lease = CrowLease(
                crow_id=cid,
                murder_id=mid,
                name=name,
                addresses=tuple(norm_addrs),
                tools=frozenset(norm_tools),
                created_at=now,
                local_verified=bool(local_verified),
                max_calls=max_calls,
                max_seconds=max_seconds,
            )
            crow_ids[name] = cid
            tokens[name] = tok
            leases.append(lease)

        with self._lock:
            for lease in leases:
                tok = tokens[lease.name]
                self._by_token[tok] = lease
                self._token_by_crow[lease.crow_id] = tok
                self._listed[lease.crow_id] = self._clock()
        return mid, crow_ids, tokens, leases

    def _deadline(self, lease: CrowLease) -> float:
        """When a lease ends by itself. A lease is ended by the crow's end (reconcile_views) or by
        a revocation; this is for the lease nobody ends, because the assistant service restarted
        or dropped the crow before core heard of its end.

        A crow that has reached core is given its run's seconds from that first request, and a
        grace: its time limit is counted from its start, which is no later, so the lease outlives
        the run. A crow that has not reached core yet is waiting for its turn, for as long as the
        crows before it take: its lease is kept while the assistant service still lists it, and
        ends DEFAULT_LEASE_TTL_S after it was last listed."""
        first = self._first_seen.get(lease.crow_id)
        if first is None:
            return self._listed.get(lease.crow_id, 0.0) + DEFAULT_LEASE_TTL_S
        run = max(lease.max_seconds, 60) if lease.max_seconds > 0 else DEFAULT_LEASE_TTL_S
        return first + run + LEASE_GRACE_S

    def _prune_expired_locked(self) -> None:
        now = self._clock()
        expired = [lease.crow_id for lease in self._by_token.values() if now >= self._deadline(lease)]
        for cid in expired:
            self._forget(cid)
            tok = self._token_by_crow.pop(cid, None)
            if tok is not None:
                self._by_token.pop(tok, None)

    def lookup(self, token: str) -> CrowLease | None:
        if not token:
            return None
        with self._lock:
            self._prune_expired_locked()
            for stored, lease in self._by_token.items():
                if hmac.compare_digest(stored, token):
                    return lease
        return None

    def seen(self, crow_id: str) -> None:
        """A crow reached core. Its first request (its MCP session opening, before its model has
        said a word) is where its seconds are counted from: core does not start the process, and
        a crow that waited in the queue has not used any of its time."""
        with self._lock:
            self._first_seen.setdefault(crow_id, self._clock())

    def count_call(self, crow_id: str) -> None:
        """One tool call of a crow, refused or not: the assistant service counts those too."""
        with self._lock:
            self._first_seen.setdefault(crow_id, self._clock())
            self._calls[crow_id] = self._calls.get(crow_id, 0) + 1

    def budget(self, lease: CrowLease) -> dict[str, int] | None:
        """What a crow's run has left, for its tool answers: None when its limits are not known
        here. The assistant service's own count is the one that ends the run; this one starts a
        moment later (at the crow's first request, not at its start), so it is a little generous."""
        if lease.max_calls <= 0 and lease.max_seconds <= 0:
            return None
        with self._lock:
            used = self._calls.get(lease.crow_id, 0)
            first = self._first_seen.get(lease.crow_id)
        left: dict[str, int] = {}
        if lease.max_calls > 0:
            left["tool_calls_left"] = max(0, lease.max_calls - used)
        if lease.max_seconds > 0:
            elapsed = 0.0 if first is None else self._clock() - first
            left["seconds_left"] = max(0, int(lease.max_seconds - elapsed))
        return left

    def _forget(self, crow_id: str) -> None:
        self._calls.pop(crow_id, None)
        self._first_seen.pop(crow_id, None)
        self._listed.pop(crow_id, None)

    def revoke_crow(self, crow_id: str) -> bool:
        with self._lock:
            self._forget(crow_id)
            tok = self._token_by_crow.pop(crow_id, None)
            if tok is not None:
                self._by_token.pop(tok, None)
                return True
        return False

    def revoke_murder(self, murder_id: str) -> int:
        with self._lock:
            cids = [cid for cid, tok in self._token_by_crow.items() if self._by_token.get(tok) and self._by_token[tok].murder_id == murder_id]
            for cid in cids:
                self._forget(cid)
                tok = self._token_by_crow.pop(cid, None)
                if tok:
                    self._by_token.pop(tok, None)
            return len(cids)

    def revoke_all(self) -> int:
        with self._lock:
            n = len(self._token_by_crow)
            self._by_token.clear()
            self._token_by_crow.clear()
            self._calls.clear()
            self._first_seen.clear()
            self._listed.clear()
            return n

    def active_leases(self) -> list[CrowLease]:
        with self._lock:
            self._prune_expired_locked()
            return list(self._by_token.values())

    def reconcile_views(self, crow_views: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Revoke leases for any finished crow and return crows newly finished (once each). A crow
        the assistant service lists as not ended is still wanted: its lease is kept (_deadline)."""
        newly_finished: list[dict[str, Any]] = []
        with self._lock:
            for view in crow_views:
                if not isinstance(view, dict):
                    continue
                cid = str(view.get("id") or "")
                status = str(view.get("status") or "")
                if not cid:
                    continue
                if status not in TERMINAL_CROW_STATUSES:
                    if cid in self._token_by_crow:
                        self._listed[cid] = self._clock()
                    continue
                self.revoke_crow(cid)
                if cid not in self._accounted_crows:
                    self._accounted_crows.add(cid)
                    newly_finished.append(view)
        return newly_finished
