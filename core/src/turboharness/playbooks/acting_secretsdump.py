"""secretsdump: the SAM and LSA secrets of a host as a plan (The Hacker Recipes
ad/movement/credentials/dumping/sam-and-lsa-secrets; MITRE ATT&CK T1003.002 and T1003.004).

With a login that is administrator on the host: the local accounts' hashes (the machine account's
among them), the LSA secrets (DPAPI system keys, NL$KM, service-account and autologon passwords) and
the cached domain logons (DCC2). Two backends, the two the recipe lists -- NetExec's --sam --lsa and
impacket's secretsdump.py (which, on a domain controller, also dumps NTDS.DIT; see the tool module).

HYGIENE: the runner parses the dump inside the job's workspace and returns records. The only place
those are handled is _secretsdump_ingest: each goes to the depot (encrypted), and the artifact on
disk, the plan and the evidence log get counts and account names only.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import nmap, secretsdump
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _secretsdump_ingest(engine, plan, step, raw) -> IngestResult:
    """The only place the dumped records are handled. Each goes to the depot with the kind, hash
    type, tags and RID the parser gave it; the artifact + IngestResult carry counts and account
    names only. The counts are counted here, off the records: the metadata in the job's result is
    a convenience for the operator, not something this relies on."""
    raw = raw if isinstance(raw, dict) else {}
    records = raw.get("records") or []
    host = raw.get("host") or (plan.targets[0] if plan.targets else step.acting.get("host", ""))
    backend = raw.get("backend") or step.acting.get("backend", "nxc")
    method = raw.get("method", "")
    warnings = [str(warning) for warning in raw.get("warnings") or []]

    counts: dict[str, int] = {}
    accounts: set[str] = set()
    for record in records:
        label = "/".join(part for part in (record.get("kind", ""), record.get("hash_type", "")) if part)
        counts[label] = counts.get(label, 0) + 1
        if record.get("account"):
            accounts.add(record["account"])
    stored = engine.depot.add_records(
        records, origin=f"secretsdump:{plan.id}",
        tool="netexec" if backend == "nxc" else "secretsdump.py", found_on=host,
        note=f"SAM/LSA dump of {host} ({backend}{', ' + method if method else ''})",
    )

    summary = {"backend": backend, "method": method, "host": host,
               "sections": [str(name) for name in raw.get("sections") or []],
               "counts": counts, "accounts": sorted(accounts), "records_found": len(records),
               "added": stored["added"], "merged": stored["merged"], "warnings": len(warnings)}
    # METADATA ONLY to the artifact -- never a dumped secret. The records are in the depot and
    # nowhere else on disk.
    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / f"{step.id}.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    if warnings:
        # Part of the dump failed after another part succeeded (the usual case: SAM and LSA dumped,
        # then NTDS on a domain controller). What was recovered is kept; what failed is said.
        plan.note = (plan.note + " | WARNING: part of the dump failed: " + " | ".join(warnings)[:600]).strip(" |")
    return IngestResult(evidence=dict(summary), result=dict(summary),
                        coverage_ports=f"secretsdump:{backend}")


acting.register(Acting(
    kind="secretsdump",
    tool="secretsdump",
    mode="secretsdump",
    coverage_check="secretsdump",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: secretsdump.SecretsDumpSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: secretsdump.render_command(request),
    started_extra=lambda spec, request: {
        "argv": secretsdump.build_argv(request, mask=True),  # login masked
        "credential_id": spec.credential_id, "ticket_id": spec.ticket_id,
        "backend": spec.backend.value,
        "host": spec.host,
    },
    run=lambda runner, request: runner.run_secretsdump(request),
    ingest=_secretsdump_ingest,
))


def create_secretsdump(
    engine,
    host: str,
    username: str,
    credential_id: str,
    *,
    domain: str | None = None,
    local_auth: bool = False,
    backend: str = "nxc",
    method: str = "regdump",
    ticket_id: str | None = None,
    dc_ip: str | None = None,
    hostname: str | None = None,
    requested_by: str = "brain",
) -> Plan:
    """Dump the SAM and LSA secrets of a host as a plan. The host is the policy target. The login is
    a depot item (a credential, or a Kerberos ticket: pass-the-ticket, with the impacket backend),
    revealed only at run time and never written to the plan or the log; everything the dump yields
    goes to the depot. Intrusive; scope, the autonomy ceiling and operator approval gate it."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "secretsdump" not in engine.playbooks:
        raise PlaybookError("the secretsdump playbook is not available")
    if bool(credential_id) == bool(ticket_id):
        raise PlaybookError("secretsdump needs exactly one of: credential_id (a depot login), ticket_id (a Kerberos ticket)")
    try:
        spec = secretsdump.SecretsDumpSpec(
            host=host, username=username, credential_id=credential_id, domain=domain,
            local_auth=local_auth, backend=backend, method=method,
            ticket_id=ticket_id, dc_ip=dc_ip, hostname=hostname,
        )
    except ValueError as exc:
        raise PlaybookError(str(exc).replace("Value error, ", "")) from exc

    action_class = spec.action_class()
    target = spec.host
    scope = engine._scope()
    try:
        part = scope.partition(target, action_class)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    allowed = part.networks(Verdict.allow) + part.networks(Verdict.ask)

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow a SAM/LSA dump against {target}."

    how = spec.backend.value + (f", {spec.method.value}" if spec.backend is secretsdump.Backend.nxc else "")
    step = StepState(
        id="secretsdump", title=f"SAM/LSA dump ({how})", tool="secretsdump",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("secretsdump", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="secretsdump",
        title=f"SAM/LSA dump: {target} ({how})",
        kind="secretsdump",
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
            "plan": plan.id, "playbook": "secretsdump", "kind": "secretsdump",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "host": spec.host, "username": spec.username, "credential_id": credential_id,
            "ticket_id": ticket_id, "dc_ip": spec.dc_ip, "hostname": spec.hostname,
            "backend": spec.backend.value, "method": spec.method.value,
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
