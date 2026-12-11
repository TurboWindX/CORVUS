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
"""

from __future__ import annotations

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
    requested_by: str = "brain",
) -> PivotSession:
    """Propose a governed ligolo-ng pivot. Always waits for direct operator approval."""
    from .engine import PlaybookError

    try:
        agent_ip = normalize_host_ip(agent_addr)
        req_cidrs = normalize_cidrs(cidrs)
    except ValueError as exc:
        raise PlaybookError(f"invalid pivot target: {exc}") from exc
    if not req_cidrs:
        raise PlaybookError("provide at least one destination CIDR to route through the pivot")
    if not 1024 <= int(listen_port) <= 65535:
        raise PlaybookError("listen_port must be between 1024 and 65535")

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
        kind=PivotKind.ligolo,
        playbook=playbook_id(PivotKind.ligolo),
        action_class=ActionClass.intrusive,
        status=PivotStatus.pending_approval,
        carrier=carrier,
        agent_addr=agent_ip,
        listen_addr=listen_addr,
        listen_port=int(listen_port),
        fingerprint=fingerprint,
        reconnect=bool(reconnect),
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
            "requested_by": requested_by,
        },
        operator=requested_by,
    )
    return session


async def approve_pivot(
    harness,
    pivot_id: str,
    operator: str,
    *,
    agent_path: str | None = None,
) -> PivotSession:
    """Operator approval: re-validate scope and bring up the pivot proxy + TUN + rules on gate."""
    from .engine import PlaybookError

    session = harness.pivots.get(pivot_id)
    if session is None:
        raise PlaybookError(f"unknown pivot: {pivot_id}")
    if session.status is not PivotStatus.pending_approval:
        raise PlaybookError(f"pivot {pivot_id} is {session.status.value}, not pending_approval")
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
    """
    live_persisted = harness.pivots.live()
    if not live_persisted:
        return harness.pivots.list()
    try:
        gate_pivots = await harness.gate.list_pivots()
    except GateClientError:
        return harness.pivots.list()

    by_id = {str(p.get("id")): p for p in gate_pivots}
    changed = False
    for session in live_persisted:
        live = by_id.get(session.id)
        if live is None:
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
