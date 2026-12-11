"""Zerologon vulnerability check (nxc -M zerologon) acting config — DETECTION ONLY.

Unauthenticated check: probes the DC's Netlogon RPC with an all-zero challenge. CHECK ONLY; the
destructive exploit (password reset) is refused at the tool layer. No secret is recovered, no depot
write. Registered with reveal=True so an optional SMB login (for labs refusing null sessions) can
be revealed from the depot by `credential_id`; a null-session check names no credential and reveals
nothing.

HYGIENE: metadata only. When an optional connection login is supplied, its secret stays in the depot
(`credential_id` on the spec) and is revealed only at run time, masked in every logged command.
"""

from __future__ import annotations

import logging
import json
import uuid
from datetime import datetime, timezone

from ..mission import count_campaign
from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import nmap, zerologon
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _zerologon_ingest(engine, plan, step, raw) -> IngestResult:
    """Metadata only — the check is unauthenticated and recovers no secret."""
    host = step.acting.get("host", "")
    result = raw if isinstance(raw, dict) else {}
    vulnerable = result.get("vulnerable", False)
    detail = result.get("detail", "")

    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / f"{step.id}.json").write_text(
        json.dumps({"host": host, "vulnerable": vulnerable, "detail": detail}, indent=2),
        encoding="utf-8",
    )
    evidence = {"host": host, "vulnerable": vulnerable, "detail": detail}
    return IngestResult(evidence=evidence, result=evidence, coverage_ports="zerologon")


acting.register(Acting(
    kind="zerologon",
    tool="nxc",
    mode="zerologon",
    coverage_check="zerologon",
    reveal=True,  # only when the plan names a credential: the null-session check names none
    needs_directory=False,
    spec_of=lambda step: zerologon.ZerologonSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: zerologon.render_command(request),
    started_extra=lambda spec, request: {"argv": zerologon.build_argv(request, mask=True), "host": spec.host},
    run=lambda runner, request: runner.run_zerologon(request),
    ingest=_zerologon_ingest,
))


def create_zerologon(
    engine,
    host: str,
    *,
    username: str = "",
    domain: str = "",
    credential_id: str | None = None,
    requested_by: str = "brain",
) -> Plan:
    """Zerologon vulnerability check as a plan: a null session by default, or an optional SMB login
    taken from the depot (credential_id) where null sessions are refused. host is the policy target.
    Intrusive (up to 2000 Netlogon auth probes); operator-initiated."""
    from .engine import PlaybookError

    if "zerologon" not in engine.playbooks:
        raise PlaybookError("the zerologon playbook is not available")
    try:
        spec = zerologon.ZerologonSpec(
            host=host, username=username, domain=domain, credential_id=credential_id,
        )
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc

    action_class = spec.action_class()
    target = host
    scope = engine._scope()
    try:
        part = scope.partition(target, action_class)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    allowed = part.networks(Verdict.allow) + part.networks(Verdict.ask)

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow a Zerologon check against {target}."

    step = StepState(
        id="zerologon", title=f"Zerologon check on {host}", tool="nxc",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("zerologon", spec)
    # whatever the status: a plan a mandate approved at once says it too. The record is never a
    # reason to refuse a plan, so a count that fails is left unsaid -- and the failure is logged.
    try:
        where = count_campaign(engine.store, engine.depot, engine.directory)
    except Exception as exc:  # noqa: BLE001
        where = None
        logging.getLogger(__name__).warning("the assessment loop could not be counted: %s", type(exc).__name__)
    if where is not None and not where["targeted_checks"]["allowed"]:
        note = ((note + " | ").strip(" |") + "Proposed before its turn: "
                + where["targeted_checks"]["why"] + ".")
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="zerologon",
        title=f"Zerologon check: {host}",
        kind="zerologon",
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
            "plan": plan.id, "playbook": "zerologon", "kind": "zerologon",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "host": spec.host,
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
