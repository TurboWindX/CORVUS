"""The intrusive password-spray acting config, registered from its own module.

Operator-initiated and guard-gated. Like Kerberoast this lives off the engine and off the safe
built-ins: the Acting descriptor registers on import, and create_spray builds the plan as a free
function. The lockout GUARD is not here and not in create_spray — it is structural in the runner's
run_spray, below the approval gate, so a mandate that auto-approves the intrusive class still
cannot spray without the runner first proving the single-attempt budget is safe.

Hygiene, structural as everywhere: _run_acting logs only the IngestResult below — a count of
accounts that authenticated and their names, never the candidate secret. A spray hit means the
candidate (already a depot item) also works for that account, so _spray_ingest records a depot
credential per validated account; it re-reveals the candidate from the depot to do so, keeping
the value local to the depot write (whose evidence event carries metadata only, not the value).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import nmap, spray
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _spray_ingest(engine, plan, step, valid_accounts) -> IngestResult:
    """The only place a spray result is handled. Each account that authenticated gets a depot
    credential: the candidate (the credential_id named on the plan) is now a working login for
    that account too. The candidate value is re-revealed from the depot and used only for the
    depot writes; it never enters the IngestResult, which carries counts and names only.

    What a spray proves is recorded on each item: status `valid`, and that it worked on the host
    that answered, over the protocol sprayed. Until it was, such items stayed `untested` with
    nothing in `works_on`, so the directory saw no held account and a campaign did not count a
    login it had won."""
    cid = step.acting["credential_id"]
    revealed = engine.depot.reveal([cid], f"spray-ingest:{plan.id}")[0]
    kind = revealed.get("kind", "")
    value = revealed.get("value", "")
    hash_type = revealed.get("hash_type", "") if kind == "hash" else ""
    realm = step.acting.get("domain", "")
    # the host that authenticated the accounts: the domain controller, else the plan's target
    host = str(step.acting.get("domain_controller", "") or (plan.targets[0] if plan.targets else ""))
    service = str(getattr(step.acting.get("protocol", "smb"), "value", None) or step.acting.get("protocol", "smb"))

    stored: list[str] = []
    for account in valid_accounts:
        engine.depot.add_records(
            [{
                "kind": kind, "value": value, "account": account, "realm": realm, "hash_type": hash_type,
                "found_on": [host] if host else [],
                "works_on": [{"asset": host, "service": service}] if host else [],
                "valid": True,  # the spray itself showed that it works
            }],
            origin=f"spray:{plan.id}", tool="netexec", found_on=host,
        )
        stored.append(account)

    raw = engine.raw_dir / plan.id
    raw.mkdir(parents=True, exist_ok=True)
    (raw / f"{step.id}.txt").write_text(
        "spray valid accounts:\n" + "\n".join(stored) + "\n", encoding="utf-8",
    )
    safe = sorted(set(a for a in stored if a))
    body = {"valid": len(stored), "accounts": safe}
    # What the runner's lockout governor let through, when it said (a real runner always does):
    # how many accounts were tried and how many it held back. A spray in which none was tried
    # found nothing because it looked at nothing, and must not read as "no account reuses it".
    records = getattr(engine, "lockout_records", {}).get(plan.id) or []
    untested = ""
    if records:
        tried = sum(len(record.get("sent") or []) for record in records)
        skipped = [skip for record in records for skip in record.get("skipped") or []]
        body.update(tried=tried, skipped=len(skipped))
        if tried == 0 and skipped:
            free = sorted(str(skip["free_at"]) for skip in skipped if skip.get("free_at"))
            untested = (f"Nothing was sprayed: the lockout governor held back all {len(skipped)} accounts "
                        f"({skipped[0].get('why')})." + (f" The first is free again at {free[0]}." if free else ""))
    return IngestResult(evidence=dict(body), result=dict(body), coverage_ports="spray", untested=untested)


acting.register(Acting(
    kind="spray",
    tool="netexec",
    mode="spray",
    coverage_check="spray",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: spray.SpraySpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: spray.render_command(request),
    started_extra=lambda spec, request: {
        "argv": spray.build_argv(request, userfile="users.txt", mask=True),  # candidate starred
        "credential_id": spec.credential_id,
        "accounts": len(spec.users),
    },
    run=lambda runner, request: runner.run_spray(request),
    ingest=_spray_ingest,
))


def _reader_for(engine, domain: str, candidate_id: str) -> str | None:
    """A depot login already seen to work in this domain (a password or an NT hash, status valid),
    for the runner's lockout governor to ask the directory what it counts against each account.
    It is named on the plan by its depot id, revealed at run time, and never sprayed. None when
    the depot holds no such login: the governor then goes by its own ledger alone."""
    depot = getattr(engine, "depot", None)
    wanted = domain.strip().rstrip(".").lower()
    for item in list(getattr(depot, "items", {}).values()) if depot is not None else []:
        if item.id == candidate_id or not item.account or getattr(item.status, "value", "") != "valid":
            continue
        if item.realm.strip().rstrip(".").lower() != wanted or item.account.endswith("$"):
            continue
        kind = getattr(item.kind, "value", "")
        if kind == "password" or (kind == "hash" and item.hash_type == "nt"):
            return item.id
    return None


def create_spray(
    engine,
    domain_controller_ip: str,
    domain: str,
    users: list[str],
    credential_id: str,
    protocol: str = "smb",
    requested_by: str = "brain",
) -> Plan:
    """Password spray as a plan: try one candidate (a depot item) against a list of accounts via
    the DC, keeping the accounts that authenticate as new depot credentials. The DC's address is
    the policy target. Intrusive, so scope, the autonomy ceiling and operator approval gate it —
    and the runner's lockout guard gates the execution below all of those. The candidate is
    revealed only at run time, never written to the plan or the log.

    A free function, not an engine method, so the intrusive tier stays off the engine file."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "spray" not in engine.playbooks:
        raise PlaybookError("the spray playbook is not available")
    try:
        spec = spray.SpraySpec(
            domain=domain, domain_controller=domain_controller_ip,
            protocol=spray.Protocol(protocol), users=users, credential_id=credential_id,
            reader_id=_reader_for(engine, domain, credential_id),
        )
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc

    action_class = spec.action_class()
    dc = spec.domain_controller
    scope = engine._scope()
    try:
        part = scope.partition(dc, action_class)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    # Intrusive on an in-scope host is an ASK (approval is the gate); only a wholly denied
    # target blocks the plan. The lockout guard is a further, structural gate in the runner.
    allowed = part.networks(Verdict.allow) + part.networks(Verdict.ask)

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow spraying {dc}."

    step = StepState(
        id="spray", title="Password spray (one candidate, many accounts)", tool="netexec",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("spray", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="spray",
        title=f"Password spray: {len(spec.users)} accounts via {dc}",
        kind="spray",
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
            "plan": plan.id, "playbook": "spray", "kind": "spray",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "domain": spec.domain, "accounts": len(spec.users), "credential_id": credential_id,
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
