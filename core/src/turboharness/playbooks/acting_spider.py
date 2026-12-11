"""The Snaffler-style SMB share-spider acting config (spider_plus), registered from its own module.

auth_traverse, and the gentlest config of the set: a read-only share crawl that downloads nothing.
Hygiene follows certipy's, not enum's — the output is file METADATA (share, path, size, a severity
label), never file contents, so there is no secret to protect. The findings are recorded on the
plan and in the evidence log like certipy's ESC findings, with the paths sanitised. The login used
to read the shares is a depot credential, revealed at run time and masked in every logged command.

No depot write: the spider surfaces WHERE interesting files are so the operator can pull them by
hand; it does not exfiltrate their contents. Kept in its own module like the others.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import nmap, spider
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _spider_ingest(engine, plan, step, findings) -> IngestResult:
    """Record the interesting-file findings. Every field here is metadata (paths/sizes/severity),
    already sanitised by parse_spider; no file contents are handled, so nothing is a secret and
    there is no depot write. A high/medium count goes to the evidence log; the full (bounded) list
    goes to the plan result for the operator to act on."""
    high = sum(1 for f in findings if f.get("severity") == "high")
    medium = sum(1 for f in findings if f.get("severity") == "medium")
    raw = engine.raw_dir / plan.id
    raw.mkdir(parents=True, exist_ok=True)
    lines = [f"[{f.get('severity')}] {f.get('share')}\\{f.get('path')} ({f.get('label')})" for f in findings]
    (raw / f"{step.id}.txt").write_text("interesting files:\n" + "\n".join(lines) + "\n", encoding="utf-8")
    return IngestResult(
        evidence={"interesting": len(findings), "high": high, "medium": medium},
        result={"interesting": len(findings), "high": high, "medium": medium, "files": findings},
        coverage_ports="spider",
    )


acting.register(Acting(
    kind="spider",
    tool="netexec",
    mode="spider",
    coverage_check="spider",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: spider.SpiderSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: spider.render_command(request),
    started_extra=lambda spec, request: {
        "argv": spider.build_argv(request, output_folder="<out>", mask=True),  # secret masked
        "credential_id": spec.credential_id,
    },
    run=lambda runner, request: runner.run_spider(request),
    ingest=_spider_ingest,
))


def create_spider(
    engine,
    target: str,
    domain: str,
    username: str,
    credential_id: str,
    requested_by: str = "brain",
) -> Plan:
    """Snaffler-style share crawl as a plan: as a held account, list every readable share on a host
    and classify the interesting files, so the operator sees the keystores/keys/configs worth
    pulling. The host's address is the policy target. auth_traverse (a read-only crawl), gated like
    certipy find; the credential is revealed only at run time, never written to the plan or log.

    A free function, not an engine method, to keep the config off the engine file."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "spider" not in engine.playbooks:
        raise PlaybookError("the spider playbook is not available")
    try:
        spec = spider.SpiderSpec(domain=domain, username=username, target=target, credential_id=credential_id)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc

    action_class = spec.action_class()
    scope = engine._scope()
    try:
        part = scope.partition(target, action_class)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    allowed = part.networks(Verdict.allow)

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow crawling shares on {target}."

    step = StepState(
        id="spider", title="SMB share spider (Snaffler-style)", tool="netexec",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("spider", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="spider",
        title=f"SMB share spider: {target}",
        kind="spider",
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
            "plan": plan.id, "playbook": "spider", "kind": "spider",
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
