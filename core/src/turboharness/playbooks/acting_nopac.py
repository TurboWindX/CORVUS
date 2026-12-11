"""noPac vulnerability check (nxc -M nopac) acting config.

Authenticated check: compares TGT-with-PAC vs TGT-without-PAC sizes to determine if the DC is
vulnerable to CVE-2021-42278/42287. CHECK ONLY; no exploit, no ticket, no depot write. The result
is metadata (vulnerable yes/no + TGT sizes).

HYGIENE: the authenticating login is revealed at run time and masked. The result is metadata only
— no secret is recovered, so ingest writes nothing to the depot.
"""

from __future__ import annotations

import logging
import json
import uuid
from datetime import datetime, timezone

from ..mission import count_campaign
from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import nmap, nopac
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _nopac_ingest(engine, plan, step, raw) -> IngestResult:
    """Metadata only — the check recovers no secret."""
    dc_ip = step.acting.get("dc_ip", "")
    result = raw if isinstance(raw, dict) else {}
    vulnerable = result.get("vulnerable", False)
    detail = result.get("detail", "")

    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / f"{step.id}.json").write_text(
        json.dumps({"dc_ip": dc_ip, "vulnerable": vulnerable, "detail": detail,
                    "tgt_with_pac": result.get("tgt_with_pac"),
                    "tgt_without_pac": result.get("tgt_without_pac")}, indent=2),
        encoding="utf-8",
    )
    evidence = {"dc_ip": dc_ip, "vulnerable": vulnerable, "detail": detail}
    return IngestResult(
        evidence=evidence,
        result={**evidence, "tgt_with_pac": result.get("tgt_with_pac"),
                "tgt_without_pac": result.get("tgt_without_pac")},
        coverage_ports="nopac",
    )


acting.register(Acting(
    kind="nopac",
    tool="nxc",
    mode="nopac",
    coverage_check="nopac",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: nopac.NopacSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: nopac.render_command(request),
    started_extra=lambda spec, request: {
        "argv": nopac.build_argv(request, mask=True),
        "credential_id": spec.credential_id,
        "dc_ip": spec.dc_ip,
    },
    run=lambda runner, request: runner.run_nopac(request),
    ingest=_nopac_ingest,
))


def create_nopac(
    engine,
    domain: str,
    username: str,
    dc_ip: str,
    credential_id: str,
    *,
    requested_by: str = "brain",
) -> Plan:
    """noPac vulnerability check as a plan. The authenticating login is revealed at run time.
    dc_ip is both the target and the policy gate. Intrusive; operator-initiated."""
    from .engine import PlaybookError

    if "nopac" not in engine.playbooks:
        raise PlaybookError("the nopac playbook is not available")
    try:
        spec = nopac.NopacSpec(
            domain=domain, username=username, dc_ip=dc_ip, credential_id=credential_id,
        )
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc

    action_class = spec.action_class()
    target = dc_ip
    scope = engine._scope()
    try:
        part = scope.partition(target, action_class)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    allowed = part.networks(Verdict.allow) + part.networks(Verdict.ask)

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow a noPac check against {target}."

    step = StepState(
        id="nopac", title=f"noPac check on {dc_ip}", tool="nxc",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("nopac", spec)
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
        playbook="nopac",
        title=f"noPac check: {dc_ip}",
        kind="nopac",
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
            "plan": plan.id, "playbook": "nopac", "kind": "nopac",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "domain": spec.domain, "username": spec.username, "credential_id": credential_id,
            "dc_ip": spec.dc_ip,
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
