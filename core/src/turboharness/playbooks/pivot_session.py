"""Governed pivot session lifecycle (mirrors playbooks/relay_session.py).

Every pivot goes through:
  1. `propose_pivot()` — trims CIDRs against `scope.yaml` (recording both `requested_cidrs` and
     `targets`/`excluded_cidrs`), refuses empty results or denied `agent_addr`, queries `gate` for
     its TLS fingerprint + carrier IP so the approval card ALREADY displays the exact operator
     agent command, and routes through `autonomy.decide(session)` (always waits for operator).
  2. `approve_pivot()` — operator-only. Re-checks scope, starts the pivot on `gate` over the
     private AF_UNIX control socket, records `pivot_started` in `evidence.jsonl`.
  3. `sync_and_renew()` — reconciles live gate state (`waiting_agent` -> `active`, trims any
     newly excluded CIDRs, transitions missing sessions to `lost` on gate restart) and renews
     the short 60 s lease while `core` is healthy.
  4. `stop_pivot()` / `stop_all()` — tears down proxy, TUN, routes, and nftables rules cleanly.

The second transport, `ssh_tun` (core/src/turboharness/pivot_ssh.py), goes through the same four
steps with one more actor. The gate makes the TUN and the rules and starts nothing; the
`pivot-ssh` container runs the OpenSSH client and tun2socks, and is the only place the jump host's
login ever is: `core` reveals it at approval and puts it in one request over the private socket
between them. The proposal carries the jump host's public host keys, read by a scan that sends no
credential (`runner.keyscan`); the operator confirms one on approval, and the tunnel is pinned to
it. The pivot is "active" on the gate once pivot-ssh reports the login.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
from datetime import datetime, timezone

from ..gate_client import GateClientError
from ..pivot_models import (
    PivotKind,
    PivotSession,
    PivotStatus,
    normalize_cidrs,
    normalize_host_ip,
    playbook_id,
)
from ..policy.scope import ActionClass, Verdict

DEFAULT_LEASE_TTL_S = 60.0
CONNECT_WAIT_S = 35.0  # how long an SSH login may take before the pivot is said to have failed


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _trim_cidrs(scope_engine, cidrs: list[str]) -> tuple[list[str], list[str], list]:
    allowed_v4 = []
    allowed_v6 = []
    excluded: list[str] = []
    partitions = []
    for raw in cidrs:
        part = scope_engine.partition(raw, ActionClass.active_safe)
        partitions.append(part)
        for piece in part.pieces:
            net = ipaddress.ip_network(piece.network, strict=False)
            if piece.verdict is Verdict.allow:
                if net.version == 4:
                    allowed_v4.append(net)
                else:
                    allowed_v6.append(net)
            else:
                excluded.append(str(net))
    allowed = [str(n) for n in ipaddress.collapse_addresses(allowed_v4)] + [
        str(n) for n in ipaddress.collapse_addresses(allowed_v6)
    ]
    return allowed, excluded, partitions


def session_view(session: PivotSession) -> dict:
    """API / MCP serialization including rendered copy-pasteable agent commands and cleanup hint."""
    return {
        **session.model_dump(mode="json"),
        "agent_commands": session.agent_commands(),
        "cleanup_hint": session.cleanup_hint(),
    }


async def propose_pivot(
    harness,
    *,
    agent_addr: str,
    cidrs: list[str],
    listen_port: int = 11601,
    reconnect: bool = False,
    route_context: str = "",
    agent_path: str = "",
    transport: str = "ligolo",
    ssh_user: str = "",
    ssh_port: int = 22,
    credential_id: str = "",
    requested_by: str = "brain",
) -> PivotSession:
    """Propose a governed pivot (a ligolo-ng agent, or an SSH tunnel). Always waits for the
    operator's approval."""
    from .engine import PlaybookError

    try:
        agent_ip = normalize_host_ip(agent_addr)
        req_cidrs = normalize_cidrs(cidrs)
    except ValueError as exc:
        raise PlaybookError(f"invalid pivot target: {exc}") from exc
    if transport not in ("ligolo", "ssh"):
        raise PlaybookError("transport: ligolo or ssh")
    kind = PivotKind(transport)
    if not req_cidrs:
        raise PlaybookError("provide at least one destination CIDR to route through the pivot")
    if kind is PivotKind.ligolo and not 1024 <= int(listen_port) <= 65535:
        raise PlaybookError("listen_port must be between 1024 and 65535")
    host_keys: list[dict] = []
    if kind is PivotKind.ssh:
        host_keys = await _ssh_preflight(harness, agent_ip, ssh_user, ssh_port, credential_id)

    scope = harness.scope()
    # Jump host must not be excluded/denied by scope.yaml.
    jump_decision = scope.evaluate(agent_ip, ActionClass.intrusive)
    if jump_decision.verdict is Verdict.deny:
        raise PlaybookError(f"jump host {agent_ip} is denied by scope ({jump_decision.rule}: {jump_decision.reason})")

    # Trim destination CIDRs against scope.yaml (record requested, allowed, excluded).
    allowed, excluded, partitions = _trim_cidrs(scope, req_cidrs)
    if not allowed:
        raise PlaybookError(
            "no requested destination CIDRs are allowed by scope.yaml "
            f"(excluded/out-of-scope: {', '.join(excluded[:6])})"
        )

    # Pre-fetch gate cert fingerprint + carrier IP so the approval card shows the real command.
    carrier = ""
    listen_addr = ""
    fingerprint = ""
    with contextlib.suppress(GateClientError):
        info = await harness.gate.info()
        carrier = str(info.get("carrier") or "")
        listen_addr = str(info.get("listen_addr") or "")
        fingerprint = str(info.get("fingerprint") or "")

    session = PivotSession(
        kind=kind,
        playbook=playbook_id(kind),
        action_class=ActionClass.intrusive,
        status=PivotStatus.pending_approval,
        carrier=carrier,
        agent_addr=agent_ip,
        listen_addr=listen_addr,
        listen_port=int(listen_port) if kind is PivotKind.ligolo else 11601,  # an ssh pivot has no listener
        fingerprint=fingerprint,
        reconnect=bool(reconnect),
        ssh_user=ssh_user,
        ssh_port=int(ssh_port),
        credential_id=str(credential_id).strip(),
        host_keys=host_keys,
        requested_cidrs=req_cidrs,
        targets=allowed,
        excluded_cidrs=excluded,
        scope=partitions,
        requested_by=requested_by,
        route_context=route_context[:4000],
        agent_path=agent_path[:300],
    )

    # Always flows through shared autonomy gate (guaranteed to return None / operator-only).
    approver, note = harness.autonomy.decide(session)
    if approver is not None:
        raise PlaybookError("internal invariant violation: pivots cannot be auto-approved")
    session.note = note
    harness.pivots.add(session)
    harness.evidence.append(
        "pivot_proposed",
        {
            "pivot": session.id,
            "kind": session.kind.value,
            "agent_addr": session.agent_addr,
            "requested_cidrs": session.requested_cidrs,
            "allowed_cidrs": session.targets,
            "excluded_cidrs": session.excluded_cidrs,
            "listen_port": session.listen_port,
            "reconnect": session.reconnect,
            "fingerprint": session.fingerprint,
            "transport": session.kind.value,
            "ssh": ({"user": session.ssh_user, "port": session.ssh_port, "credential_id": session.credential_id,
                     "host_keys": [key["fingerprint"] for key in session.host_keys]} if session.kind is PivotKind.ssh else None),
            "requested_by": requested_by,
        },
        operator=requested_by,
    )
    return session


async def _ssh_preflight(harness, agent_ip: str, ssh_user: str, ssh_port: int, credential_id: str) -> list[dict]:
    """What an SSH pivot needs before there is anything to approve: the service to run it, a login
    the depot holds, and the jump host's public host keys (read by a scan that sends no
    credential, for the operator to confirm one of)."""
    from .engine import PlaybookError

    if not ssh_user.strip():
        raise PlaybookError("an ssh pivot names ssh_user: the account on the jump host")
    if not 1 <= int(ssh_port) <= 65535:
        raise PlaybookError("ssh_port must be between 1 and 65535")
    credential_id = str(credential_id).strip()
    if not getattr(harness, "pivot_ssh", None) or not getattr(harness.settings, "pivot_ctl_sock", None):
        raise PlaybookError("the pivot-ssh service is not configured (TH_PIVOT_CTL_SOCK): only ligolo pivots can be made")
    item = harness.loot.items.get(credential_id)
    if item is None:
        raise PlaybookError(f"unknown depot item: {credential_id}")
    if item.kind.value not in ("password", "key"):
        raise PlaybookError(f"the login of an ssh pivot is a password or a key, and {credential_id} is a {item.kind.value}")
    try:
        answer = await harness.runner.keyscan(agent_ip, int(ssh_port))
    except Exception as exc:
        raise PlaybookError(f"could not read the host keys of {agent_ip}:{ssh_port}: {exc}") from exc
    keys = [key for key in (answer.get("host_keys") or []) if key.get("type") and key.get("key")]
    if not keys:
        raise PlaybookError(
            f"{agent_ip}:{ssh_port} gave no host key: nothing answers there as SSH, or a firewall drops it")
    return keys


async def approve_pivot(
    harness,
    pivot_id: str,
    operator: str,
    *,
    agent_path: str | None = None,
    host_key: str | None = None,
) -> PivotSession:
    """Operator approval: re-validate scope and bring up the pivot (proxy + TUN + rules on gate;
    for the ssh transport, the tunnel in pivot-ssh). `host_key` is the fingerprint of the jump
    host's key the operator confirmed: an ssh pivot is pinned to it."""
    from .engine import PlaybookError

    session = harness.pivots.get(pivot_id)
    if session is None:
        raise PlaybookError(f"unknown pivot: {pivot_id}")
    if session.status is not PivotStatus.pending_approval:
        raise PlaybookError(f"pivot {pivot_id} is {session.status.value}, not pending_approval")
    if session.kind is PivotKind.ssh:
        return await _approve_ssh(harness, session, operator, host_key)
    if harness.store.kill_switch:
        raise PlaybookError("kill switch is engaged; release it before starting a pivot")

    # Re-evaluate scope at approval time (never grandfather stale approvals).
    scope = harness.scope()
    jump_decision = scope.evaluate(session.agent_addr, ActionClass.intrusive)
    if jump_decision.verdict is Verdict.deny:
        session.status = PivotStatus.blocked
        session.note = f"jump host {session.agent_addr} denied by scope ({jump_decision.rule})"
        harness.pivots.save()
        raise PlaybookError(session.note)
    allowed, excluded, partitions = _trim_cidrs(scope, session.requested_cidrs)
    if not allowed:
        session.status = PivotStatus.blocked
        session.note = "no requested CIDRs remain allowed by current scope.yaml"
        harness.pivots.save()
        raise PlaybookError(session.note)
    session.targets = allowed
    session.excluded_cidrs = excluded
    session.scope = partitions
    if agent_path is not None:
        session.agent_path = agent_path[:300]

    try:
        live = await harness.gate.start_pivot(
            pivot_id=session.id,
            agent_addr=session.agent_addr,
            cidrs=session.targets,
            listen_port=session.listen_port,
            lease_ttl_s=DEFAULT_LEASE_TTL_S,
        )
    except GateClientError as exc:
        session.status = PivotStatus.failed
        session.note = str(exc)
        harness.pivots.save()
        harness.evidence.append(
            "pivot_failed",
            {"pivot": session.id, "reason": str(exc)},
            operator=operator,
        )
        raise PlaybookError(f"gate refused to start pivot: {exc}") from exc

    session.interface = str(live.get("interface") or "pivot0")
    session.carrier = str(live.get("carrier") or session.carrier)
    session.listen_addr = str(live.get("listen_addr") or session.listen_addr)
    session.fingerprint = str(live.get("fingerprint") or session.fingerprint)
    session.targets = list(live.get("cidrs") or session.targets)
    session.excluded_cidrs = list(live.get("excluded_cidrs") or session.excluded_cidrs)
    session.status = PivotStatus.active if live.get("state") == "active" else PivotStatus.waiting_agent
    session.approved_by = operator
    session.decided_by = operator
    session.started_at = _now()
    session.note = "Proxy listening on gate; start the rendered agent command on the jump host."
    harness.pivots.save()
    harness.evidence.append(
        "pivot_started",
        {
            "pivot": session.id,
            "interface": session.interface,
            "carrier": session.carrier,
            "agent_addr": session.agent_addr,
            "listen_addr": session.listen_addr,
            "listen_port": session.listen_port,
            "fingerprint": session.fingerprint,
            "cidrs": session.targets,
            "excluded_cidrs": session.excluded_cidrs,
        },
        operator=operator,
    )
    return session


async def _approve_ssh(harness, session: PivotSession, operator: str, host_key: str | None) -> PivotSession:
    """Bring up an SSH tunnel: the operator's confirmed host key pins it, the gate makes its TUN and
    rules, pivot-ssh logs in, and the pivot is active once it has."""
    import time

    from .engine import PlaybookError

    confirmed = next((key for key in session.host_keys if (host_key or "").strip() == key["fingerprint"]), None)
    if confirmed is None:
        raise PlaybookError(
            "approve with host_key: the SHA256 fingerprint of the jump host's key you confirmed "
            f"({', '.join(key['fingerprint'] for key in session.host_keys[:4])})")
    scope = harness.scope()
    jump_decision = scope.evaluate(session.agent_addr, ActionClass.intrusive)
    if jump_decision.verdict is Verdict.deny:
        session.status = PivotStatus.blocked
        session.note = f"jump host {session.agent_addr} denied by scope ({jump_decision.rule})"
        harness.pivots.save()
        raise PlaybookError(session.note)
    allowed, excluded, partitions = _trim_cidrs(scope, session.requested_cidrs)
    if not allowed:
        session.status = PivotStatus.blocked
        session.note = "no requested CIDRs remain allowed by current scope.yaml"
        harness.pivots.save()
        raise PlaybookError(session.note)
    session.targets, session.excluded_cidrs, session.scope = allowed, excluded, partitions
    session.host_key = dict(confirmed)

    revealed = harness.loot.reveal([session.credential_id], operator)[0]  # the one place it is read
    if revealed.get("kind") == "password":
        password, key = str(revealed.get("value") or ""), None
    elif revealed.get("kind") == "key" and "PRIVATE KEY" in str(revealed.get("value") or "").upper():
        password, key = None, str(revealed["value"])
    else:
        session.status = PivotStatus.failed
        session.note = f"{session.credential_id} is not a password or an SSH private key"
        harness.pivots.save()
        raise PlaybookError(session.note)

    try:
        live = await harness.gate.start_pivot(
            pivot_id=session.id, agent_addr=session.agent_addr, cidrs=session.targets,
            listen_port=0, lease_ttl_s=DEFAULT_LEASE_TTL_S, transport="ssh",
        )
        await harness.pivot_ssh.start(
            pivot_id=session.id, interface=str(live.get("interface") or ""), socks_port=int(live.get("socks_port") or 0),
            host=session.agent_addr, port=session.ssh_port, user=session.ssh_user,
            password=password, key=key, host_key={"type": confirmed["type"], "key": confirmed["key"]},
        )
    except GateClientError as exc:
        with contextlib.suppress(GateClientError):
            await harness.pivot_ssh.stop(session.id)
        with contextlib.suppress(GateClientError):
            await harness.gate.stop_pivot(session.id)
        session.status = PivotStatus.failed
        session.note = f"the tunnel could not be started: {exc}"
        harness.pivots.save()
        harness.evidence.append("pivot_failed", {"pivot": session.id, "reason": str(exc)[:300]}, operator=operator)
        raise PlaybookError(session.note) from exc
    password = key = None  # nothing below needs the login again

    session.interface = str(live.get("interface") or "")
    session.carrier = str(live.get("carrier") or session.carrier)
    session.approved_by = session.decided_by = operator
    session.started_at = _now()
    session.agent_removed = True  # nothing was put on the jump host
    session.status = PivotStatus.waiting_agent
    session.note = "Logging in to the jump host..."
    harness.pivots.save()
    deadline = time.monotonic() + CONNECT_WAIT_S
    while True:
        tunnels = await harness.pivot_ssh.list_tunnels()
        tunnel = next((t for t in tunnels if t.get("id") == session.id), None)
        if tunnel is None or tunnel.get("state") == "lost":
            why = (tunnel or {}).get("problem") or "the tunnel is gone from pivot-ssh"
            await _drop_ssh(harness, session.id)
            session.status = PivotStatus.failed
            session.note = f"the SSH tunnel did not come up: {why}"
            harness.pivots.save()
            harness.evidence.append(
                "pivot_failed", {"pivot": session.id, "reason": why[:300], "tunnel_log": ((tunnel or {}).get("log") or [])[-5:]},
                operator=operator)
            raise PlaybookError(session.note)
        if tunnel.get("state") == "connected":
            break
        if time.monotonic() > deadline:
            await _drop_ssh(harness, session.id)
            session.status = PivotStatus.failed
            session.note = f"the SSH login did not finish within {int(CONNECT_WAIT_S)} s"
            harness.pivots.save()
            raise PlaybookError(session.note)
        await asyncio.sleep(0.5)
    with contextlib.suppress(GateClientError):
        await harness.gate.report_state(session.id, "active")
    session.status = PivotStatus.active
    session.note = (f"Tunnel active on {session.interface}; traffic to {', '.join(session.targets)} "
                    f"goes through {session.connection()}.")
    harness.pivots.save()
    harness.evidence.append(
        "pivot_started",
        {"pivot": session.id, "transport": "ssh", "interface": session.interface, "carrier": session.carrier,
         "via": f"{session.ssh_user}@{session.agent_addr}:{session.ssh_port}", "credential_id": session.credential_id,
         "host_key": confirmed["fingerprint"], "cidrs": session.targets, "excluded_cidrs": session.excluded_cidrs},
        operator=operator,
    )
    return session


async def _drop_ssh(harness, pivot_id: str) -> None:
    """End an SSH pivot on both sides, whatever each says."""
    with contextlib.suppress(GateClientError):
        await harness.pivot_ssh.stop(pivot_id)
    with contextlib.suppress(GateClientError):
        await harness.gate.stop_pivot(pivot_id)


def reject_pivot(harness, pivot_id: str, operator: str, reason: str = "") -> PivotSession:
    from .engine import PlaybookError

    session = harness.pivots.get(pivot_id)
    if session is None:
        raise PlaybookError(f"unknown pivot: {pivot_id}")
    if session.status is not PivotStatus.pending_approval:
        raise PlaybookError(f"pivot {pivot_id} is {session.status.value}, not pending_approval")
    session.status = PivotStatus.stopped
    session.decided_by = operator
    session.stopped_at = _now()
    session.note = reason.strip() or "rejected by operator"
    harness.pivots.save()
    harness.evidence.append(
        "pivot_rejected",
        {"pivot": session.id, "reason": session.note},
        operator=operator,
    )
    return session


async def stop_pivot(harness, pivot_id: str, operator: str, reason: str = "stopped by operator") -> PivotSession:
    from .engine import PlaybookError

    session = harness.pivots.get(pivot_id)
    if session is None:
        raise PlaybookError(f"unknown pivot: {pivot_id}")
    with contextlib.suppress(GateClientError):
        await harness.pivot_ssh.stop(pivot_id)  # the session on the jump host ends first
    with contextlib.suppress(GateClientError):
        await harness.gate.stop_pivot(pivot_id)
    if session.status not in (PivotStatus.stopped, PivotStatus.blocked):
        session.status = PivotStatus.stopped
        session.stopped_at = _now()
        session.note = reason
        harness.pivots.save()
        harness.evidence.append(
            "pivot_stopped",
            {"pivot": session.id, "interface": session.interface, "reason": reason},
            operator=operator,
        )
    return session


async def stop_all(harness, operator: str, reason: str = "kill switch") -> int:
    """Teardown all live pivots on gate and mark persisted sessions stopped."""
    with contextlib.suppress(GateClientError):
        await harness.pivot_ssh.stop_all()  # every SSH session on a jump host, before anything else
    with contextlib.suppress(GateClientError):
        await harness.gate.stop_all()
    live = harness.pivots.live()
    for session in live:
        session.status = PivotStatus.stopped
        session.stopped_at = _now()
        session.note = reason
        harness.evidence.append(
            "pivot_stopped",
            {"pivot": session.id, "interface": session.interface, "reason": reason},
            operator=operator,
        )
    if live:
        harness.pivots.save()
    return len(live)


def mark_agent_removed(harness, pivot_id: str, operator: str) -> PivotSession:
    from .engine import PlaybookError

    session = harness.pivots.get(pivot_id)
    if session is None:
        raise PlaybookError(f"unknown pivot: {pivot_id}")
    if not session.agent_removed:
        session.agent_removed = True
        harness.pivots.save()
        harness.evidence.append(
            "pivot_agent_removed",
            {"pivot": session.id, "agent_addr": session.agent_addr, "agent_path": session.agent_path},
            operator=operator,
        )
    return session


async def sync_and_renew(harness, *, renew: bool = True) -> list[PivotSession]:
    """Reconcile persisted pivot sessions with gate state and renew active leases.

    On gate restart (a persisted `waiting_agent`/`active` session is absent on gate), mark it
    `lost` cleanly so tools fail closed with "no route" and the operator sees why.

    An SSH pivot has two ends to agree: pivot-ssh reports the tunnel, and the gate is told "active"
    once it is up. A tunnel that ended takes the pivot down on the gate too; a pivot the gate no
    longer has ends the tunnel (the gate deleting the TUN already makes pivot-ssh end ssh).
    """
    live_persisted = harness.pivots.live()
    if not live_persisted:
        return harness.pivots.list()
    try:
        gate_pivots = await harness.gate.list_pivots()
    except GateClientError:
        return harness.pivots.list()

    by_id = {str(p.get("id")): p for p in gate_pivots}
    tunnels: dict[str, dict] | None = None
    if any(session.kind is PivotKind.ssh for session in live_persisted):
        try:
            tunnels = {str(t.get("id")): t for t in await harness.pivot_ssh.list_tunnels()}
        except GateClientError:
            tunnels = None  # pivot-ssh cannot be asked right now: the gate's word stands this round
    changed = False
    for session in live_persisted:
        live = by_id.get(session.id)
        if session.kind is PivotKind.ssh and tunnels is not None and live is not None:
            tunnel = tunnels.get(session.id)
            if tunnel is None or tunnel.get("state") == "lost":
                why = (tunnel or {}).get("problem") or "it is gone from pivot-ssh"
                await _drop_ssh(harness, session.id)
                session.status = PivotStatus.lost
                session.stopped_at = _now()
                session.note = f"the SSH tunnel ended: {why}"
                changed = True
                harness.evidence.append("pivot_lost", {"pivot": session.id, "interface": session.interface,
                                                        "reason": session.note}, operator="pivot-ssh")
                continue
            if tunnel.get("state") == "connected" and live.get("state") != "active":
                with contextlib.suppress(GateClientError):
                    await harness.gate.report_state(session.id, "active")
                live = {**live, "state": "active"}
            info = {"state": tunnel.get("state"), "method": tunnel.get("method"), "connected_at": tunnel.get("connected_at")}
            if info != session.agent_info:
                session.agent_info = info
                changed = True
        if live is None:
            if session.kind is PivotKind.ssh:
                with contextlib.suppress(GateClientError):
                    await harness.pivot_ssh.stop(session.id)  # its TUN is gone: no ssh session outlives the pivot
            session.status = PivotStatus.lost
            session.stopped_at = _now()
            session.note = "gate restarted or tunnel dropped; pivot is no longer active"
            changed = True
            harness.evidence.append(
                "pivot_lost",
                {"pivot": session.id, "interface": session.interface, "reason": session.note},
                operator="gate",
            )
            continue
        new_status = PivotStatus.active if live.get("state") == "active" else PivotStatus.waiting_agent
        if new_status is not session.status:
            session.status = new_status
            if new_status is PivotStatus.active:
                session.note = f"Tunnel active on {session.interface}; traffic to {', '.join(session.targets)} routed via {session.agent_addr}."
                harness.evidence.append(
                    "pivot_connected",
                    {
                        "pivot": session.id,
                        "interface": session.interface,
                        "agent_addr": session.agent_addr,
                        "agent_info": live.get("agent_info") or {},
                    },
                    operator="gate",
                )
            changed = True
        live_cidrs = list(live.get("cidrs") or [])
        if live_cidrs and live_cidrs != session.targets:
            session.targets = live_cidrs
            session.excluded_cidrs = list(live.get("excluded_cidrs") or session.excluded_cidrs)
            changed = True
        if live.get("agent_info") != session.agent_info:
            session.agent_info = dict(live.get("agent_info") or {})
            changed = True
        if renew:
            with contextlib.suppress(GateClientError):
                await harness.gate.renew_pivot(session.id, lease_ttl_s=DEFAULT_LEASE_TTL_S)
    if changed:
        harness.pivots.save()
    return harness.pivots.list()
