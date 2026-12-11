"""resolve: give the collected computers their addresses, as a plan (The Hacker Recipes
ad/movement/recon/dns; MITRE ATT&CK T1018, Remote System Discovery).

A scan covers the ranges in scope. The directory knows every computer of the domain by name, in
every subnet. This asks the domain controller's DNS for those names, so that what was collected can
be compared with what was scanned: the computers never port-scanned come out as addresses to scan,
and the ones outside the engagement's scope are said to the operator.

Nothing here is a secret. The names are the client's data (validated hard before they reach a
command line: tools/resolver.py) and the addresses are what its DNS answered.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import nmap, resolver
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _resolve_ingest(engine, plan, step, raw) -> IngestResult:
    """The only place the runner's answer is handled: addresses into the directory, the host list
    told of them (without being told they are up: a scan says that), and the plan, the artifact
    and the evidence log given counts and addresses."""
    from ..service import computers_vs_scope  # local import: the service imports this package

    raw = raw if isinstance(raw, dict) else {}
    addresses = resolver.safe_addresses(raw.get("addresses"))
    record = engine.directory.set_addresses(addresses, operator=f"resolve:{plan.id}")
    ad = engine.directory
    known = {
        str(item.get("dns") or item["name"]).strip().lower().rstrip("."): sid
        for sid, item in ad.data["objects"].items() if item["t"] == "computer"
    }
    new_hosts = engine.store.note_hosts(
        [(rows[0], name) for name, rows in addresses.items() if name.lower() in known],
        source=f"resolve:{plan.id}",
    )
    resolved = {sid: item["address"] for sid, item in ad.data["objects"].items() if item.get("address")}
    summary = {
        "asked": len(step.acting.get("names", [])),
        "resolved": record["matched"],
        "not_found": len(raw.get("not_found") or []),
        "nothing_answered": bool(raw.get("nothing_answered")),
        "hosts_new": new_hosts,
        **computers_vs_scope(ad, engine.store, engine._scope(), lambda sid: resolved.get(sid, "")),
    }
    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / f"{step.id}.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    if summary["nothing_answered"]:
        plan.note = (plan.note + " | " if plan.note else "") + (
            f"Nothing answered for any of the {summary['asked']} names: {step.acting.get('dc_ip')} did not "
            "answer on port 53, or its DNS knows none of them")
    return IngestResult(evidence=dict(summary), result=dict(summary), coverage_ports="resolve")


acting.register(Acting(
    kind="resolve",
    tool="nmap",
    mode="resolve",
    coverage_check="resolve",
    reveal=False,
    needs_directory=True,
    spec_of=lambda step: resolver.ResolveSpec(**step.acting),
    build_request=lambda spec, **_: spec.to_request(),
    masked_command=lambda request: resolver.render_command(request),
    started_extra=lambda spec, request: {"nameserver": request.nameserver, "names": len(request.names)},
    run=lambda runner, request: runner.run_resolve(request),
    ingest=_resolve_ingest,
))


def create_resolve(
    engine,
    dc_ip: str,
    *,
    refresh: bool = False,
    names: list[str] | None = None,
    requested_by: str = "brain",
) -> Plan:
    """Resolve the collected computers' names against a domain controller's DNS, as a plan. With
    no names it takes every computer that has no address yet. The DC is the policy target: it is
    the only thing asked. Enumeration, so active_safe: a mandate may cover it."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "resolve" not in engine.playbooks:
        raise PlaybookError("the resolve playbook is not available")
    if engine.directory is None or not engine.directory.loaded:
        raise PlaybookError("resolve needs a directory collection first: collect_directory, or feed one in")
    wanted = [str(name) for name in names] if names else engine.directory.computers_to_resolve(refresh)
    kept, skipped = [], []
    for name in wanted:
        if not resolver.valid_name(name):
            skipped.append(name)
        elif name.lower() not in kept:
            kept.append(name.lower())
    if not kept:
        raise PlaybookError(
            "nothing to resolve: " + (
                "every collected computer already has an address (refresh to ask again)"
                if not names and not skipped else f"none of the {len(skipped)} names is a computer name"))
    if len(kept) > resolver.MAX_NAMES:
        kept = kept[:resolver.MAX_NAMES]
    try:
        spec = resolver.ResolveSpec(dc_ip=dc_ip, names=kept)
    except ValueError as exc:
        raise PlaybookError(str(exc).replace("Value error, ", "")) from exc

    action_class = spec.action_class()
    scope = engine._scope()
    try:
        part = scope.partition(spec.dc_ip, action_class)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    allowed = part.networks(Verdict.allow) + part.networks(Verdict.ask)

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow asking {spec.dc_ip}."
    if skipped:
        note = (note + " | " if note else "") + f"{len(skipped)} names were not asked: not computer names"

    step = StepState(
        id="resolve", title=f"Resolve {len(kept)} computer names (DNS of {spec.dc_ip})", tool="nmap",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("resolve", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="resolve",
        title=f"Resolve {len(kept)} computer names via {spec.dc_ip}",
        kind="resolve",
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
            "plan": plan.id, "playbook": "resolve", "kind": "resolve",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "names": len(kept), "refresh": bool(refresh),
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
