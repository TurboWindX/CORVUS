"""Child-to-forest trust abuse (raiseChild.py) acting config.

From Domain Admin in a child domain, escalate to Enterprise Admin in the forest root by walking the
inter-realm trust: raiseChild reads the child krbtgt, forges a golden ticket with Enterprise Admins
in ExtraSids, and replicates the target account out of the forest root. ONE run turns a child
compromise into the whole forest. Dump path ONLY; -target-exec is refused at the tool layer.

HYGIENE, structural:
  * The child DA login is revealed at run time, masked in every logged command.
  * The dumped hashes (child/parent krbtgt + target account NT) reach the depot ONLY via ingest
    (encrypted). The artifact + IngestResult get account names, realm and counts — never a hash.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import nmap, trust_abuse
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _trust_abuse_ingest(engine, plan, step, raw) -> IngestResult:
    """The only place the dumped hashes are handled. Each NT hash goes to the depot (encrypted);
    the artifact + IngestResult get accounts, realm and counts only."""
    domain = step.acting.get("domain", "")
    dumped = raw.get("dumped", []) if isinstance(raw, dict) else []
    ea = raw.get("enterprise_admin", False) if isinstance(raw, dict) else False

    ticket = raw.get("ticket_b64") if isinstance(raw, dict) else None
    if ticket:
        # the golden ticket raiseChild saves (-w): a forest-root TGT, a working login until it
        # expires. It used to ride all the way here and be dropped.
        engine.depot.add_manual(
            "ticket", ticket, account=raw.get("target", "") or "Administrator",
            realm=raw.get("forest", "") or "", label=raw.get("ticket_name", ""),
            origin=f"trust_abuse:{plan.id}", tool="raiseChild.py",
            note="golden ticket for the forest root, forged by raiseChild",
        )

    accounts, stored = [], 0
    for entry in dumped:
        account = entry.get("account", "")
        realm = entry.get("realm", "") or domain
        nt = entry.get("nt_hash", "")
        if nt:
            engine.depot.add_manual(
                "hash", nt, account=account, realm=realm, hash_type="nt",
                origin=f"trust_abuse:{plan.id}", tool="raiseChild.py",
                note=f"trust abuse dump (RID {entry.get('rid', '')})",
            )
            stored += 1
        accounts.append(account)

    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / f"{step.id}.json").write_text(
        json.dumps({"domain": domain, "accounts": accounts, "hashes_found": stored,
                    "enterprise_admin": ea, "forest": raw.get("forest", "") if isinstance(raw, dict) else "",
                    "golden_ticket": bool(ticket)}, indent=2),
        encoding="utf-8",
    )
    return IngestResult(
        evidence={"domain": domain, "accounts": accounts, "hashes_found": stored,
                  "enterprise_admin": ea, "forest": raw.get("forest", "") if isinstance(raw, dict) else "",
                  "golden_ticket": bool(ticket)},
        result={"domain": domain, "accounts": accounts, "hashes_found": stored,
                "enterprise_admin": ea,
                "forest": raw.get("forest", "") if isinstance(raw, dict) else "",
                "golden_ticket": bool(ticket)},
        coverage_ports="trust_abuse",
    )


acting.register(Acting(
    kind="trust_abuse",
    tool="raiseChild.py",
    mode="trust_abuse",
    coverage_check="trust_abuse",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: trust_abuse.TrustAbuseSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: trust_abuse.render_command(request),
    started_extra=lambda spec, request: {
        "argv": trust_abuse.build_argv(request, mask=True),
        "credential_id": spec.credential_id,
        "domain": spec.domain,
        "target_rid": spec.target_rid,
    },
    run=lambda runner, request: runner.run_trust_abuse(request),
    ingest=_trust_abuse_ingest,
))


def create_trust_abuse(
    engine,
    domain: str,
    username: str,
    credential_id: str,
    *,
    target_rid: str = "500",
    dc_ip: str | None = None,
    requested_by: str = "brain",
) -> Plan:
    """Child-to-forest escalation as a plan. The child DA login is revealed at run time; the dumped
    hashes go to the depot. dc_ip is the policy target (scope + egress); raiseChild discovers the DC
    from the domain. Intrusive; operator-initiated."""
    from .engine import PlaybookError

    if "trust_abuse" not in engine.playbooks:
        raise PlaybookError("the trust_abuse playbook is not available")
    try:
        spec = trust_abuse.TrustAbuseSpec(
            domain=domain, username=username, credential_id=credential_id,
            target_rid=target_rid, dc_ip=dc_ip,
        )
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc

    action_class = spec.action_class()
    target = dc_ip or domain
    scope = engine._scope()
    try:
        part = scope.partition(target, action_class)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    allowed = part.networks(Verdict.allow) + part.networks(Verdict.ask)

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow trust abuse against {target}."

    step = StepState(
        id="trust_abuse", title=f"Trust escalation: {domain} -> forest root (RID {target_rid})",
        tool="raiseChild.py", targets_from="plan.targets",
        acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("trust_abuse", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="trust_abuse",
        title=f"Trust abuse: {domain} -> forest root",
        kind="trust_abuse",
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
            "plan": plan.id, "playbook": "trust_abuse", "kind": "trust_abuse",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "domain": spec.domain, "username": spec.username, "credential_id": credential_id,
            "target_rid": spec.target_rid,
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
