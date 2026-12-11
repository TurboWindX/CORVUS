"""The DACL/ACL-abuse acting config, registered from its own module.

Each operation is an AD WRITE paired with its exact inverse, reverted in the same runner job:
grant_rights (remove the ACE), grant_ownership (restore the prior owner), add_group_member (remove
the member), and targeted_kerberoast (self-reverting: it writes a temporary SPN, roasts, removes the
SPN inside the run). force_change_password is NOT offered here: it needs more than one depot secret
(the new password and, for a clean revert, the victim's prior hash), which the single-reveal acting
model cannot supply -- create_dacl refuses it with a clear message (the tool module supports it; a
multi-reveal wiring is a follow-up).

HYGIENE, structural here:
  * targeted_kerberoast's recovered $krb5tgs$ hashes are SECRETS -> depot ONLY, inside _dacl_ingest.
    The artifact and the IngestResult carry COUNTS and account names only, never a hash.
  * the ChangeRecord ops record metadata only (what was written, to which object, how to undo it). A
    FAILED auto-revert is LOUD: a WARNING on the plan note + "STILL OPEN" in the artifact + the exact
    masked manual command, so a directory write is never left silently applied.
Same mask-assert on the login as every other config (enforced by _run_acting).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import dacl, nmap
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _dacl_ingest(engine, plan, step, raw) -> IngestResult:
    """The only place the roast hashes are handled (-> depot, encrypted). The artifact + IngestResult
    get metadata only; a failed revert is surfaced loudly on the plan note + the artifact."""
    raw = raw or {}
    spec = step.acting
    op = raw.get("operation") or spec.get("operation", "")
    dc = plan.targets[0] if plan.targets else spec.get("dc_ip", "")
    domain = spec.get("domain", "")
    change = raw.get("change") or {}
    reverted = bool(raw.get("reverted"))
    revert_failed = bool(raw.get("revert_failed"))
    self_rev = bool(raw.get("self_reverting"))
    manual = raw.get("manual_revert") or change.get("revert_hint") or ""
    hashes = raw.get("hashes") or []
    kept = bool(raw.get("left_open"))    # asked for: the write stays until its inverse runs
    try:
        enum_op = dacl.DaclOperation(op)
    except ValueError:
        enum_op = None
    undone = enum_op in dacl.INVERSE and bool(raw.get("reverted"))   # an inverse that took a kept write off
    close_with = f"dacl, operation {dacl.INVERSE_OF[enum_op].value}" if kept and enum_op else ""

    names = []
    for h in hashes:
        engine.depot.add_manual(
            "hash", h["hash"], account=h.get("account", ""), realm=h.get("realm", "") or domain,
            origin=f"dacl:{plan.id}", tool="netexec", found_on=dc,
        )
        names.append(h.get("account", ""))

    # METADATA ONLY to the artifact -- never a hash.
    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)
    lines = [
        f"DACL abuse ({op})",
        f"write: {change.get('kind', '')} on {change.get('object', '')} ({change.get('value', '')})",
        f"applied: {'yes' if raw.get('setup_ok') else 'NO'}",
        f"hashes recovered: {len(hashes)} (in depot)",
        "window: " + ("closed by this run" if undone else
                      "KEPT OPEN on purpose" if kept else
                      "reverted" if (reverted or self_rev) else "NO -- STILL OPEN"),
    ]
    if kept:
        lines.append(f"to close it: {close_with}"
                     + (f", original_owner {raw.get('original_owner')}" if raw.get("original_owner") else ""))
        lines.append(f"or by hand: {manual}")
    if revert_failed:
        lines.append(f"MANUAL REVERT REQUIRED: {manual}")
    (raw_dir / f"{step.id}.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

    if revert_failed:
        warn = (f"WARNING: the DACL {op} write was NOT reverted automatically -- the directory is still "
                f"modified ({change.get('kind', '')} on {change.get('object', '')}). Close it by hand: {manual}")
        plan.note = (getattr(plan, "note", "") + " | " + warn).strip(" |")
    elif kept:
        plan.note = ((getattr(plan, "note", "") + " | ").strip(" |") +
                     f"The DACL write ({change.get('kind', '')} on {change.get('object', '')}) was KEPT on "
                     f"purpose and is still in the directory. Close it with {close_with}, the same arguments"
                     + (f" and original_owner {raw.get('original_owner')}" if raw.get("original_owner") else "")
                     + ", once the right has been used.")

    body = {
        "operation": op, "setup_ok": bool(raw.get("setup_ok")),
        "reverted": reverted or self_rev or undone, "revert_failed": revert_failed, "self_reverting": self_rev,
        "left_open": kept, "original_owner": raw.get("original_owner") or "",
        "change_kind": change.get("kind", ""), "change_object": change.get("object", ""),
        "hashes_found": len(hashes), "manual_revert": manual if (revert_failed or kept) else "",
    }
    return IngestResult(evidence=dict(body), result=dict(body), coverage_ports=f"dacl:{op}")


acting.register(Acting(
    kind="dacl",
    tool="impacket",
    mode="dacl",
    coverage_check="dacl",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: dacl.DaclSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(login=secret),
    masked_command=lambda request: dacl.render_command(request),
    started_extra=lambda spec, request: {
        "argv": dacl.build_setup_argv(request, mask=True),  # login masked
        "credential_id": spec.credential_id,
        "operation": spec.operation.value,
        "target": spec.target,
    },
    run=lambda runner, request: runner.run_dacl(request),
    ingest=_dacl_ingest,
))


def create_dacl(
    engine,
    operation: str,
    dc_ip: str,
    domain: str,
    username: str,
    credential_id: str,
    target: str,
    *,
    use_ldaps: bool = True,
    principal: str | None = None,
    right: str | None = None,
    rights_guid: str | None = None,
    mask: str | None = None,
    ace_type: str = "allowed",
    new_owner: str | None = None,
    group: str | None = None,
    changepw_protocol: str = "smb-samr",
    keep: bool = False,
    original_owner: str | None = None,
    requested_by: str = "brain",
) -> Plan:
    """DACL/ACL abuse as a plan: with one login, write an ACE / ownership / group membership over a
    victim object (or a self-reverting targeted Kerberoast), then revert it in the same run -- unless
    keep=True is asked for grant_rights, grant_ownership or add_group_member, in which case the write
    stays and the operation that undoes it (remove_rights, restore_ownership, remove_group_member)
    is a plan of its own. The DC's address is the policy target. The login is revealed only at run time, never written to the plan or
    the log. Intrusive; scope, the autonomy ceiling and operator approval gate it. force_change_password
    is NOT available here (it needs more than one depot secret)."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if operation == "force_change_password":
        raise PlaybookError(
            "force_change_password is not yet available via the acting layer (it needs more than one "
            "depot secret: the new password and the victim's prior hash); use grant_rights / "
            "grant_ownership / add_group_member / targeted_kerberoast"
        )
    if "dacl" not in engine.playbooks:
        raise PlaybookError("the dacl playbook is not available")
    try:
        spec = dacl.DaclSpec(
            operation=operation, domain=domain, username=username, credential_id=credential_id,
            dc_ip=dc_ip, target=target, use_ldaps=use_ldaps, principal=principal, right=right,
            rights_guid=rights_guid, mask=mask, ace_type=ace_type, new_owner=new_owner, group=group,
            changepw_protocol=changepw_protocol, keep=keep, original_owner=original_owner,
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
        status, note = PlanStatus.blocked, f"The scope policy does not allow a DACL write against {dc}."

    step = StepState(
        id="dacl", title=f"DACL abuse ({spec.operation.value})", tool="impacket",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("dacl", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="dacl",
        title=f"DACL abuse: {spec.operation.value} on {spec.target} via {dc}",
        kind="dacl",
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
            "plan": plan.id, "playbook": "dacl", "kind": "dacl",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "domain": spec.domain, "username": spec.username, "credential_id": credential_id,
            "operation": spec.operation.value, "target": spec.target,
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
