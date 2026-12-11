"""The intrusive Kerberoast acting config, registered from its own module.

Operator-initiated: Kerberoasting is an active credential attack (intrusive action class), so
it is deliberately kept out of acting_configs.py (the safe built-ins) and off the engine. It
registers its Acting descriptor on import, and create_kerberoast builds the plan without a new
engine method, so the whole intrusive tool lives here. Importing this module (the /api and MCP
entries do) registers the descriptor before any plan runs.

The hygiene guarantee is still structural, not local discipline: _run_acting logs only the
IngestResult returned below, which carries hash COUNTS and account names — never a $krb5tgs$
value. The tgs hashes reach the depot only inside _kerberoast_ingest; the revealed login is
masked by build_argv(mask=True)/render_command, which _run_acting's mask-assert enforces.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import kerberoast, nmap
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _kerberoast_ingest(engine, plan, step, hashes) -> IngestResult:
    """The only place the raw TGS hashes are handled: each goes to the depot (hash_type="" so
    identify_hash classifies the krb5tgs etype, account/realm), and only counts + account names
    are returned for the evidence log and the GUI. No $krb5tgs$ value leaves this function."""
    found_on = plan.targets[0] if plan.targets else step.acting.get("domain_controller", "")
    accounts: list[str] = []
    for item in hashes:
        engine.depot.add_manual(
            "hash", item["hash"], account=item.get("account", ""), realm=item.get("realm", ""),
            hash_type="", origin=f"kerberoast:{plan.id}", tool="netexec", found_on=found_on,
        )
        accounts.append(item.get("account", ""))
    raw = engine.raw_dir / plan.id
    raw.mkdir(parents=True, exist_ok=True)
    (raw / f"{step.id}.txt").write_text(
        "kerberoast accounts:\n" + "\n".join(accounts) + "\n", encoding="utf-8",
    )
    safe = sorted(set(a for a in accounts if a))
    body = {"hashes": len(hashes), "accounts": safe}
    return IngestResult(evidence=dict(body), result=dict(body), coverage_ports="kerberoast")


acting.register(Acting(
    kind="kerberoast",
    tool="netexec",
    mode="kerberoast",
    coverage_check="kerberoast",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: kerberoast.KerberoastSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: kerberoast.render_command(request),
    started_extra=lambda spec, request: {
        "argv": kerberoast.build_argv(request, mask=True),  # secret starred
        "credential_id": spec.credential_id,
    },
    run=lambda runner, request: runner.run_kerberoast(request),
    ingest=_kerberoast_ingest,
))


def create_kerberoast(
    engine,
    domain_controller_ip: str,
    domain: str,
    username: str,
    credential_id: str,
    requested_by: str = "brain",
) -> Plan:
    """Kerberoast as a plan: authenticate to the DC with a depot credential and request a TGS for
    every SPN account, keeping the crackable hashes. The DC's address is the policy target, so
    scope, the autonomy level/mandate and the egress lock govern it like a scan. Intrusive: it is
    gated accordingly. The credential is revealed only at run time, never written to plan or log.

    A free function (not an engine method) so the intrusive tier stays off the engine file; it
    uses only the engine's public surface. PlaybookError is raised via the engine's own class."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "kerberoast" not in engine.playbooks:
        raise PlaybookError("the kerberoast playbook is not available")
    try:
        spec = kerberoast.KerberoastSpec(
            domain=domain, username=username, credential_id=credential_id,
            domain_controller=domain_controller_ip,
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
    # Intrusive on an in-scope host is an ASK, not a plain allow: the scope policy permits it
    # only with approval. So ask-verdict networks are valid targets here (the autonomy ceiling
    # or the operator supplies the approval); only a wholly denied target blocks the plan.
    allowed = part.networks(Verdict.allow) + part.networks(Verdict.ask)

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow roasting {dc}."

    step = StepState(
        id="roast", title="Kerberoast (SPN-ticket roasting)", tool="netexec",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("kerberoast", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="kerberoast",
        title=f"Kerberoast: {spec.domain} via {dc}",
        kind="kerberoast",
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
            "plan": plan.id, "playbook": "kerberoast", "kind": "kerberoast",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "domain": spec.domain, "username": spec.username, "credential_id": credential_id,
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
