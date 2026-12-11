"""The acting configs for two third-party tools the runner image carries: adidnsdump (a domain's DNS
records, a read) and pyGPOAbuse (a scheduled task written into a GPO, a write with its removal).
What each really runs is in `tools/dnsrecords.py` and `tools/gpoabuse.py`, read off the pinned
sources in the image.

HYGIENE, structural here:
  * No secret is recovered by either. The login (a password or an NT hash) is revealed from the
    depot at run time, masked in every logged command.
  * DNS records are the directory's own text: all of them go to the plan's result (bounded), their
    counts to the evidence log.
  * The GPO write stays: the ledger's change record names the file written on SYSVOL and the task
    in it, and carries the masked command that removes it. What the command did on the targets is
    not undone by that removal: the plan says so, with the command itself.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import ActionClass, Verdict
from ..tools import dnsrecords, gpoabuse, nmap
from . import acting
from .acting import Acting, IngestResult

TITLES = {
    "dns_records": "DNS: the domain's records (adidnsdump)",
    ("gpo_abuse", "add"): "GPO: write an immediate scheduled task",
    ("gpo_abuse", "cleanup"): "GPO: remove the scheduled task that was written",
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _raw_dir(engine, plan):
    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)
    return raw_dir


def _dns_ingest(engine, plan, step, raw) -> IngestResult:
    raw = raw or {}
    records = [r for r in (raw.get("records") or []) if isinstance(r, dict)][:dnsrecords.MAX_RECORDS]
    by_type = {str(k): int(v) for k, v in (raw.get("by_type") or {}).items() if isinstance(v, int)}
    body = {"records": records, "count": len(records), "by_type": by_type,
            "hidden": int(raw.get("hidden") or 0), "error": raw.get("error")}
    if not records:
        body["came_back_empty"] = "DNS records"
    spec = step.acting
    (_raw_dir(engine, plan) / f"{step.id}.csv").write_text(
        "type,name,value\n" + "".join(f"{r.get('type', '')},{r.get('name', '')},{r.get('value', '')}\n"
                                      for r in records), encoding="utf-8")
    return IngestResult(
        evidence={"count": len(records), "by_type": by_type, "hidden": body["hidden"],
                  "zone": spec.get("zone") or ("forest" if spec.get("forest") else spec.get("domain", "")),
                  "error": raw.get("error")},
        result=body, coverage_ports="dns_records")


def _gpo_ingest(engine, plan, step, raw) -> IngestResult:
    raw = raw or {}
    spec = step.acting
    op = spec.get("operation", "")
    gpo = spec.get("gpo_id") or spec.get("gpo_name") or ""
    if op == "cleanup":
        removed = bool(raw.get("removed"))
        body = {"operation": "cleanup", "removed": removed, "gpo": gpo, "error": raw.get("error")}
        (_raw_dir(engine, plan) / f"{step.id}.txt").write_text(
            f"GPO scheduled task removal (pygpoabuse --cleanup)\nGPO: {gpo}\nscope: {spec.get('scope', 'computer')}\n"
            f"removed: {'yes' if removed else 'NO'}\n" + (f"error: {raw.get('error')}\n" if raw.get("error") else ""),
            encoding="utf-8")
        if removed:
            plan.note = ((getattr(plan, "note", "") + " | ").strip(" |") +
                         f"The scheduled task file written into the GPO {gpo} is removed. What the task's command "
                         "did on the hosts that applied it is NOT undone by this: check each of them.")
        return IngestResult(evidence=dict(body), result=dict(body), coverage_ports="gpo_abuse:cleanup")

    created = bool(raw.get("created"))
    task = str(raw.get("task") or "")
    body = {"operation": "add", "created": created, "task": task, "gpo": gpo,
            "scope": spec.get("scope", "computer"), "left_open": created, "error": raw.get("error")}
    if raw.get("change"):
        body["change"] = {k: v for k, v in raw["change"].items() if k in ("kind", "object", "value", "reverted")}
    if raw.get("manual_revert"):
        body["manual_revert"] = raw["manual_revert"]
    (_raw_dir(engine, plan) / f"{step.id}.txt").write_text(
        f"GPO scheduled task (pygpoabuse)\nGPO: {gpo}\nscope: {body['scope']}\ntask: {task}\n"
        f"command it runs: {spec.get('command', '')}\nwritten: {'yes' if created else 'NO'}\n"
        f"to remove the task: {raw.get('manual_revert') or '-'}\n"
        + (f"error: {raw.get('error')}\n" if raw.get("error") else ""), encoding="utf-8")
    if created:
        plan.note = ((getattr(plan, "note", "") + " | ").strip(" |") +
                     f"Changed, and left so on purpose: an immediate scheduled task, {task}, is in the GPO {gpo}'s "
                     f"ScheduledTasks.xml on SYSVOL ({body['scope']} policy). It runs when the policy is next applied, "
                     f"on every {'computer' if body['scope'] == 'computer' else 'user session'} the GPO reaches. "
                     f"Take it out as soon as it has served: gpo_abuse with operation cleanup, the same arguments. "
                     f"That removes the task and NOT what the command did on those hosts: undo this by hand there -- "
                     f"{spec.get('command', '')}")
    return IngestResult(evidence={k: v for k, v in body.items() if k != "manual_revert"},
                        result=body, coverage_ports="gpo_abuse:add")


def _registered(kind: str, tool: str, spec_of, render, extra, run, ingest):
    return Acting(
        kind=kind, tool=tool, mode=kind, coverage_check=kind, reveal=True, needs_directory=False,
        spec_of=spec_of, build_request=lambda spec, **secret: spec.to_request(**secret),
        masked_command=lambda request, render=render: render(request),
        started_extra=extra, run=run, ingest=ingest)


acting.register(_registered(
    "dns_records", "adidnsdump", lambda step: dnsrecords.DnsRecordsSpec(**step.acting),
    dnsrecords.render_dns_command,
    lambda spec, request: {"argv": dnsrecords.build_dns_argv(request, mask=True), "credential_id": spec.credential_id},
    lambda runner, request: runner.run_dns_records(request), _dns_ingest))
acting.register(_registered(
    "gpo_abuse", "pygpoabuse", lambda step: gpoabuse.GpoAbuseSpec(**step.acting),
    gpoabuse.render_gpo_command,
    lambda spec, request: {"argv": gpoabuse.build_gpo_argv(request, mask=True),  # the login masked, the command shown
                           "credential_id": spec.credential_id, "operation": spec.operation.value},
    lambda runner, request: runner.run_gpo_abuse(request), _gpo_ingest))


def _create(engine, kind: str, spec, title: str, extra_evidence: dict, requested_by: str) -> Plan:
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if kind not in engine.playbooks:
        raise PlaybookError(f"the {kind} playbook is not available")
    action_class = spec.action_class()
    scope = engine._scope()
    try:
        part = scope.partition(spec.dc_ip, action_class)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    allowed = part.networks(Verdict.allow) + part.networks(Verdict.ask)
    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow that against {spec.dc_ip}."
    step = StepState(id=kind, title=title, tool="netexec" if kind == "dns_records" else "pygpoabuse",
                     targets_from="plan.targets", acting=spec.model_dump(mode="json"))
    if status is PlanStatus.pending_approval:
        step.command = engine.preview(kind, spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}", playbook=kind, title=title, kind=kind,
        action_class=action_class, transport=Transport.execute, profile=nmap.Profile.careful,
        requested_targets=[part.target], targets=[str(n) for n in allowed], scope=[part],
        status=status, steps=[step], note=note, requested_by=requested_by, created=_now())
    engine.store.plans[plan.id] = plan
    engine.store.save()
    engine.evidence.append(
        "plan_created",
        {"plan": plan.id, "playbook": kind, "kind": kind, "requested": plan.requested_targets,
         "allowed": plan.targets, "username": spec.username, "credential_id": spec.credential_id,
         "dc_ip": spec.dc_ip, "action_class": action_class.value, "status": status.value,
         "scope": [part.model_dump(mode="json")], **extra_evidence},
        operator=requested_by)
    if status is PlanStatus.pending_approval and requested_by == "brain" and engine.autonomy is not None:
        approver, plan.autonomy = engine.autonomy.decide(plan)
        engine.store.save()
        if approver:
            engine.approve(plan.id, approver)
            engine.autonomy.used(approver, plan)
    return plan


def create_dns_records(engine, dc_ip: str, domain: str, username: str, credential_id: str, *,
                       zone: str | None = None, forest: bool = False, resolve: bool = False,
                       srv: bool = False, include_tombstoned: bool = False,
                       requested_by: str = "brain") -> Plan:
    """The domain's DNS records as a plan: an LDAP read as the login, on the domain controller (the
    policy target). A free function to keep tool wiring off the engine file."""
    from .engine import PlaybookError

    try:
        spec = dnsrecords.DnsRecordsSpec(dc_ip=dc_ip, domain=domain, username=username, zone=zone,
                                         forest=forest, resolve=resolve, srv=srv,
                                         include_tombstoned=include_tombstoned, credential_id=credential_id)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    where = f"the forest's zones" if forest else (f"zone {zone}" if zone else f"the domain's zone")
    return _create(engine, "dns_records", spec, f"DNS records, {where} ({domain})",
                   {"zone": zone, "forest": forest, "resolve": resolve}, requested_by)


def create_gpo_abuse(engine, operation: str, dc_ip: str, domain: str, username: str, credential_id: str, *,
                     gpo_id: str | None = None, gpo_name: str | None = None, scope: str = "computer",
                     command: str | None = None, taskname: str | None = None, description: str = "",
                     powershell: bool = False, ldaps: bool = False, requested_by: str = "brain") -> Plan:
    """A GPO write, or its removal, as a plan. The domain controller is the policy target (SYSVOL is
    written there). A free function to keep tool wiring off the engine file."""
    from .engine import PlaybookError

    try:
        spec = gpoabuse.GpoAbuseSpec(operation=operation, dc_ip=dc_ip, domain=domain, username=username,
                                     gpo_id=gpo_id, gpo_name=gpo_name, scope=scope, command=command,
                                     taskname=taskname, description=description, powershell=powershell,
                                     ldaps=ldaps, credential_id=credential_id)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    title = TITLES[("gpo_abuse", operation)] + f" (GPO {gpo_id or gpo_name})"
    return _create(engine, "gpo_abuse", spec, title,
                   {"gpo": gpo_id or gpo_name, "scope": scope, "command": command if operation == "add" else None},
                   requested_by)


__all__ = ["create_dns_records", "create_gpo_abuse", "ActionClass"]
