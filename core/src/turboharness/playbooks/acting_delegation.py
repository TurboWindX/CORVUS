"""The Kerberos-delegation acting config (impacket findDelegation / rbcd / getST), registered from
its own module.

Three shapes, one per operation group:
  * enum / unconstrained -- findDelegation, a read (auth_traverse). Metadata only: the delegation
    table. No depot write.
  * rbcd -- rbcd.py writes msDS-AllowedToActOnBehalfOfOtherIdentity on a victim (an AD WRITE), then
    the runner removes exactly our SID in the same job. intrusive. Same ChangeRecord + LOUD failed-
    revert hygiene as the ADCS AD-write tier: a failed auto-revert surfaces on the plan note and the
    artifact ("STILL OPEN") with the exact masked manual command; the window is never left silently
    open. No secret is produced.
  * constrained / s4u2self -- getST mints a service ticket AS a victim. intrusive. The ccache is KEY
    MATERIAL: it reaches the depot (encrypted) as a `ticket` loot ONLY inside _delegation_ingest, and
    the artifact + IngestResult carry metadata only (the impersonated principal, success), never the
    ccache bytes.
Same mask-assert on the login as every other config (enforced by _run_acting).
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import delegation, nmap
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _delegation_ingest(engine, plan, step, raw) -> IngestResult:
    """The only place a minted ccache is handled (-> depot, encrypted). enum is metadata only; rbcd
    records a ChangeRecord and surfaces a failed auto-revert loudly; getST stores the ticket and keeps
    the ccache bytes out of the artifact and the evidence log."""
    raw = raw or {}
    op = raw.get("operation") or step.acting.get("operation", "")
    dc = plan.targets[0] if plan.targets else step.acting.get("dc_ip", "")
    domain = step.acting.get("domain", "")
    origin = f"delegation:{plan.id}"
    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)

    if op in ("enum", "unconstrained"):
        rows = raw.get("delegations", [])
        (raw_dir / f"{step.id}.json").write_text(
            json.dumps({"operation": op, "delegations": rows}, indent=2), encoding="utf-8")
        body = {"operation": op, "count": len(rows), "delegations": rows}
        return IngestResult(evidence={"operation": op, "count": len(rows)}, result=body,
                            coverage_ports=f"delegation:{op}")

    if op in ("rbcd", "rbcd_remove"):
        change = raw.get("change") or {}
        if op == "rbcd_remove":
            removed = bool(raw.get("removed"))
            body = {"operation": op, "removed": removed, "delegate_from": raw.get("delegate_from"),
                    "delegate_to": raw.get("delegate_to"), "reverted": removed,
                    "error": raw.get("error")}
            (raw_dir / f"{step.id}.txt").write_text(
                f"RBCD delegation removal\napplied: {'yes' if removed else 'NO'}\n"
                + (f"error: {raw.get('error')}\n" if raw.get("error") else ""), encoding="utf-8")
            return IngestResult(evidence=dict(body), result=dict(body), coverage_ports="delegation:rbcd_remove")
        reverted = bool(raw.get("reverted"))
        revert_failed = bool(raw.get("revert_failed"))
        kept = bool(raw.get("left_open"))   # asked for: the write stays until rbcd_remove
        manual = raw.get("manual_revert") or change.get("revert_hint") or ""
        # METADATA ONLY to the artifact; no secret is produced by rbcd.
        (raw_dir / f"{step.id}.txt").write_text(
            f"RBCD delegation write\n"
            f"write: {change.get('kind', 'rbcd')} on {change.get('object', '')} "
            f"(delegate-from {change.get('value', '')})\n"
            f"applied: {'yes' if (raw.get('wrote') or raw.get('already')) else 'NO'}\n"
            f"reverted: {'yes' if reverted else 'NO -- STILL OPEN'}\n"
            + (f"left open on purpose: close it with delegation rbcd_remove\n" if kept else "")
            + (f"MANUAL REVERT REQUIRED: {manual}\n" if revert_failed else ""),
            encoding="utf-8")
        if revert_failed:
            warn = (f"WARNING: the RBCD delegation write was NOT reverted automatically -- "
                    f"{change.get('object', '')} still trusts {change.get('value', '')}. "
                    f"Close it by hand: {manual}")
            plan.note = (getattr(plan, "note", "") + " | " + warn).strip(" |")
        elif kept:
            plan.note = ((getattr(plan, "note", "") + " | ").strip(" |") +
                         f"RBCD left open on purpose: {change.get('object', '')} trusts "
                         f"{change.get('value', '')} until a delegation rbcd_remove plan runs.")
        body = {
            "operation": "rbcd", "wrote": bool(raw.get("wrote")), "already": bool(raw.get("already")),
            "delegate_from": raw.get("delegate_from"), "delegate_to": raw.get("delegate_to"),
            "change_kind": change.get("kind", ""), "change_object": change.get("object", ""),
            "reverted": reverted or kept, "revert_failed": revert_failed, "left_open": kept,
            "manual_revert": manual if (revert_failed or kept) else "",  # masked; safe to log
        }
        return IngestResult(evidence=dict(body), result=dict(body), coverage_ports="delegation:rbcd")

    if op in ("addspn", "dnstool"):
        change = raw.get("change") or {}
        reverted = bool(raw.get("reverted"))
        revert_failed = bool(raw.get("revert_failed"))
        kept = bool(raw.get("left_open"))
        manual = raw.get("manual_revert") or change.get("revert_hint") or ""
        (raw_dir / f"{step.id}.txt").write_text(
            f"{op} write\n"
            f"{change.get('kind', op)} on {change.get('object', '')}: {change.get('value', '')}\n"
            f"applied: {'yes' if raw.get('applied') else 'NO'}\n"
            f"reverted: {'yes' if reverted else 'NO -- STILL OPEN'}\n"
            + (f"left open on purpose (keep): close it with {manual}\n" if kept else "")
            + (f"MANUAL REVERT REQUIRED: {manual}\n" if revert_failed else ""),
            encoding="utf-8")
        if revert_failed:
            warn = (f"WARNING: the {change.get('kind', op)} write was NOT reverted automatically -- "
                    f"{change.get('object', '')} still carries {change.get('value', '')}. "
                    f"Close it by hand: {manual}")
            plan.note = (getattr(plan, "note", "") + " | " + warn).strip(" |")
        elif kept:
            plan.note = ((getattr(plan, "note", "") + " | ").strip(" |") +
                         f"{change.get('kind', op)} left open on purpose: {change.get('object', '')} "
                         f"carries {change.get('value', '')} until it is reverted by hand.")
        body = {"operation": op, "applied": bool(raw.get("applied")),
                "change_kind": change.get("kind", ""), "change_object": change.get("object", ""),
                "change_value": change.get("value", ""), "reverted": reverted or kept,
                "revert_failed": revert_failed, "left_open": kept,
                "manual_revert": manual if (revert_failed or kept) else "", "error": raw.get("error")}
        return IngestResult(evidence=dict(body), result=dict(body), coverage_ports=f"delegation:{op}")

    # getST: constrained / s4u2self -- a service ticket
    success = bool(raw.get("success"))
    impersonated = raw.get("impersonated") or ""
    if op == "request":   # nobody is impersonated: the ticket is for the login itself
        impersonated = step.acting.get("username", "") if success else ""
    ticket_stored = False
    if success and raw.get("ccache_b64"):
        engine.depot.add_manual(
            "ticket", raw["ccache_b64"], account=impersonated, realm=domain,
            origin=origin, tool="impacket", found_on=dc,
            note=f"service ticket for {impersonated} via {op}" + (
                f" for {step.acting.get('spn')}" if step.acting.get("spn") else ""),
        )
        ticket_stored = True
    # METADATA ONLY -- never the ccache bytes.
    (raw_dir / f"{step.id}.txt").write_text(
        f"Kerberos delegation ({op})\n"
        f"impersonated: {impersonated}\n"
        f"ticket minted: {'yes (ccache in depot)' if ticket_stored else 'no'}\n"
        f"success: {'yes' if success else 'no'}\n"
        + (f"error: {raw.get('error')}\n" if raw.get('error') else ""),
        encoding="utf-8")
    body = {"operation": op, "success": success, "impersonated": impersonated, "spn": step.acting.get("spn") or "",
            "ticket_stored": ticket_stored, "error": raw.get("error")}
    return IngestResult(
        evidence={"operation": op, "success": success, "impersonated": impersonated,
                  "ticket_stored": ticket_stored},
        result=body, coverage_ports=f"delegation:{op}")


acting.register(Acting(
    kind="delegation",
    tool="impacket",
    mode="delegation",
    coverage_check="delegation",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: delegation.DelegationSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: delegation.render_command(request),
    started_extra=lambda spec, request: {
        "argv": [delegation.BINARY[spec.operation], *delegation.build_argv(request, mask=True)],
        "credential_id": spec.credential_id,
        "operation": spec.operation.value,
    },
    run=lambda runner, request: runner.run_delegation(request),
    ingest=_delegation_ingest,
))


def create_delegation(
    engine,
    operation: str,
    dc_ip: str,
    domain: str,
    username: str,
    credential_id: str,
    *,
    target_user: str | None = None,
    include_disabled: bool = False,
    delegate_from: str | None = None,
    delegate_to: str | None = None,
    impersonate: str | None = None,
    spn: str | None = None,
    record_fqdn: str | None = None,
    record_ip: str | None = None,
    altservice: str | None = None,
    additional_ticket: str | None = None,
    force_forwardable: bool = False,
    use_ccache: bool = False,
    keep: bool = False,
    requested_by: str = "brain",
) -> Plan:
    """Kerberos delegation as a plan: enumerate delegations (read), write + auto-revert an RBCD
    attribute, or mint a service ticket via constrained/S4U2self. The DC's address is the policy
    target; the login is revealed only at run time, never written to the plan or the log. A minted
    ccache goes to the depot; an RBCD write is reverted in the same run and a failed revert is surfaced
    loudly. A free function (not an engine method) to keep tool wiring off the engine file."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "delegation" not in engine.playbooks:
        raise PlaybookError("the delegation playbook is not available")
    try:
        spec = delegation.DelegationSpec(
            operation=operation, domain=domain, username=username, dc_ip=dc_ip,
            credential_id=credential_id, use_ccache=use_ccache, target_user=target_user,
            include_disabled=include_disabled, delegate_from=delegate_from, delegate_to=delegate_to,
            keep=keep, impersonate=impersonate, spn=spn, altservice=altservice,
            record_fqdn=record_fqdn, record_ip=record_ip,
            additional_ticket=additional_ticket, force_forwardable=force_forwardable,
        )
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc

    action_class = spec.action_class()
    dc = spec.dc_ip
    scope = engine._scope()
    try:
        part = scope.partition(dc, action_class)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    allowed = part.networks(Verdict.allow) + part.networks(Verdict.ask)

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow delegation abuse against {dc}."

    step = StepState(
        id="delegation", title=f"Kerberos delegation ({spec.operation.value})", tool="impacket",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("delegation", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="delegation",
        title=f"Delegation: {spec.operation.value} via {dc}",
        kind="delegation",
        action_class=action_class,
        transport=Transport.execute,
        profile=nmap.Profile.careful,
        requested_targets=[part.target],
        targets=[str(n) for n in allowed],
        scope=[part],
        status=status,
        steps=[step],
        note=note,
        requested_by=requested_by,
        created=_now(),
    )
    engine.store.plans[plan.id] = plan
    engine.store.save()
    engine.evidence.append(
        "plan_created",
        {
            "plan": plan.id, "playbook": "delegation", "kind": "delegation",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "domain": spec.domain, "username": spec.username, "credential_id": credential_id,
            "operation": spec.operation.value, "delegate_from": spec.delegate_from,
            "delegate_to": spec.delegate_to, "impersonate": spec.impersonate, "spn": spec.spn,
            "record_fqdn": spec.record_fqdn, "record_ip": spec.record_ip,
            "action_class": action_class.value, "status": status.value,
            "scope": [part.model_dump(mode="json")],
        },
        operator=requested_by,
    )
    if status is PlanStatus.pending_approval and requested_by == "brain" and engine.autonomy is not None:
        approver, plan.autonomy = engine.autonomy.decide(plan)
        engine.store.save()
        if approver:
            engine.approve(plan.id, approver)
            engine.autonomy.used(approver, plan)
    return plan
