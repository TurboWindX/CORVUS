"""Governed pivot session models, kept off models.py (matching relay_models.py).

A PivotSession is a long-lived routed tunnel (Phase 1: ligolo-ng proxy inside `gate` attached to a
gate-created TUN `pivot0`). Like RelaySession, it is NOT a Plan: it lives until stopped, lost, or
killed by the kill switch / lease expiry.

Unlike RelaySession, a pivot is ALWAYS operator-only: no autonomy level or signed mandate can
auto-approve a pivot, and no crow can propose or stop one. Its `targets` are the scope-trimmed
destination CIDRs that `gate` routes and firewalls into `pivot0`; `requested_cidrs` and
`excluded_cidrs` record what was trimmed for the audit trail and approval card.
"""

from __future__ import annotations

import ipaddress
import re
import uuid
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .policy.scope import ActionClass, Partition

PLAYBOOK_PREFIX = "pivot"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _uid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


class PivotKind(str, Enum):
    ligolo = "ligolo"  # a ligolo-ng agent on the jump host calls the proxy in the gate
    ssh = "ssh"        # `ssh_tun`: an OpenSSH client in the pivot-ssh container dials the jump host


class PivotStatus(str, Enum):
    pending_approval = "pending_approval"  # proposed; waiting for direct operator approval
    waiting_agent = "waiting_agent"        # proxy listening on gate; waiting for operator's agent
    active = "active"                      # agent connected and tunnel carrying traffic on pivot*
    stopped = "stopped"                    # torn down cleanly (operator, kill switch, or lease)
    lost = "lost"                          # gate restarted or agent/proxy dropped unexpectedly
    blocked = "blocked"                    # scope denied or route collision prevented start
    failed = "failed"                      # gate failed to start the proxy/TUN


def playbook_id(kind: PivotKind = PivotKind.ligolo) -> str:
    return f"{PLAYBOOK_PREFIX}:{kind.value}"


def normalize_host_ip(value: str) -> str:
    addr = ipaddress.ip_address(value.strip())
    return str(addr)


def normalize_cidrs(values: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in values:
        net = ipaddress.ip_network(raw.strip(), strict=False)
        text = str(net)
        if text not in seen:
            seen.add(text)
            out.append(text)
    return out


def render_agent_commands(
    listen_addr: str,
    listen_port: int,
    fingerprint: str,
    *,
    reconnect: bool = False,
) -> dict[str, str]:
    """Render exact copy-pasteable ligolo-ng v0.9.x agent commands for the operator.

    `reconnect` defaults to False so the agent exits immediately when `gate` drops the proxy
    (kill switch or stop) instead of beaconing for 5 minutes.
    """
    host = f"[{listen_addr}]" if ":" in listen_addr else listen_addr
    target = f"{host}:{int(listen_port)}"
    fp = fingerprint.strip().lower()
    tail = "" if reconnect else " -reconnect=false"
    args = f"-connect {target} -accept-fingerprint {fp}{tail}"
    return {
        "linux": f"./agent {args}",
        "windows": f".\\agent.exe {args}",
    }


def manual_cleanup_hint(agent_addr: str, agent_path: str = "") -> str:
    where = f" at {agent_path}" if agent_path.strip() else ""
    return f"Stop any running ligolo-ng agent process and delete the agent binary{where} on {agent_addr}."


class PivotSession(BaseModel):
    """One governed pivot session. Persisted as metadata only (no credentials)."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: _uid("pivot"))
    kind: PivotKind = PivotKind.ligolo
    playbook: str = Field(default_factory=lambda: playbook_id(PivotKind.ligolo))
    action_class: ActionClass = ActionClass.intrusive
    status: PivotStatus = PivotStatus.pending_approval

    interface: str = ""                 # assigned by gate on start (e.g. "pivot0")
    carrier: str = ""                   # primary egress adapter or upstream pivot interface
    agent_addr: str                     # approved source IP of the connecting agent
    listen_addr: str = ""               # gate carrier IP bound by ligolo-proxy (never 0.0.0.0)
    listen_port: int = Field(default=11601, ge=1024, le=65535)
    fingerprint: str = ""               # gate TLS cert SHA-256 hex fingerprint (lowercase)
    reconnect: bool = False             # off by default for immediate kill-switch exit

    requested_cidrs: list[str] = Field(default_factory=list)
    targets: list[str] = Field(default_factory=list)         # scope-allowed CIDRs routed into pivot*
    excluded_cidrs: list[str] = Field(default_factory=list)  # trimmed by scope.yaml
    scope: list[Partition] = Field(default_factory=list)

    decided_by: str | None = None
    approved_by: str | None = None
    requested_by: str = "brain"
    created: datetime = Field(default_factory=_now)
    started_at: datetime | None = None
    stopped_at: datetime | None = None

    # Live status snapshot reported by gate (agent peer addr/name, rx/tx bytes, etc.)
    agent_info: dict = Field(default_factory=dict)
    # Optional jump-host routing snippet supplied for operator review (framed context, never auto-trusted)
    route_context: str = Field(default="", max_length=4000)
    # Optional path where the operator placed the agent binary on the jump host (for Left open)
    agent_path: str = Field(default="", max_length=300)
    agent_removed: bool = False
    note: str = ""

    # -- the ssh transport (`ssh_tun`) only
    ssh_user: str = Field(default="", max_length=64)
    ssh_port: int = Field(default=22, ge=1, le=65535)
    credential_id: str = ""             # the depot item the tunnel logs in with (no secret here)
    # The jump host's public host keys as a scan found them (type, key, fingerprint): public
    # material, on the approval card for the operator to confirm one against what they know.
    host_keys: list[dict] = Field(default_factory=list, max_length=8)
    host_key: dict = Field(default_factory=dict)  # the one the operator confirmed: the tunnel is pinned to it

    @field_validator("ssh_user")
    @classmethod
    def _ssh_user(cls, value: str) -> str:
        value = value.strip()
        if value and not re.match(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$", value):
            raise ValueError("ssh_user: a user name (letters, digits, '_', '.', '-')")
        return value

    @model_validator(mode="after")
    def _transport(self) -> PivotSession:
        if self.kind is PivotKind.ssh:
            if not (self.ssh_user and self.credential_id):
                raise ValueError("an ssh pivot names ssh_user and credential_id")
            if self.started_at is not None and not self.host_key.get("key"):
                raise ValueError("an ssh pivot that was started is pinned to the host key the operator confirmed")
        return self

    @field_validator("agent_addr")
    @classmethod
    def _agent_addr(cls, value: str) -> str:
        return normalize_host_ip(value)

    @field_validator("requested_cidrs", "targets", "excluded_cidrs")
    @classmethod
    def _cidrs(cls, values: list[str]) -> list[str]:
        return normalize_cidrs(values)

    def agent_commands(self) -> dict[str, str]:
        if self.kind is PivotKind.ssh:
            return {}  # nothing to start on the jump host: the tunnel is an SSH session from here
        if not self.listen_addr or not self.fingerprint:
            return {}
        return render_agent_commands(
            self.listen_addr,
            self.listen_port,
            self.fingerprint,
            reconnect=self.reconnect,
        )

    def cleanup_hint(self) -> str:
        if self.kind is PivotKind.ssh:
            return (f"Nothing is left on {self.agent_addr}: the tunnel was an SSH session "
                    f"({self.ssh_user}@{self.agent_addr}:{self.ssh_port}), and it is closed.")
        return manual_cleanup_hint(self.agent_addr, self.agent_path)

    def connection(self) -> str:
        """What stands between the runner and the approved CIDRs, in a line."""
        if self.kind is PivotKind.ssh:
            where = f"{self.ssh_user}@{self.agent_addr}" + (f":{self.ssh_port}" if self.ssh_port != 22 else "")
            return f"ssh {where} (host key {self.host_key.get('fingerprint', 'not confirmed')})"
        return f"ligolo-ng agent on {self.agent_addr}, calling {self.listen_addr}:{self.listen_port}"
