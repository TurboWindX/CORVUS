"""read_files: read the files worth reading off a host's shares and take the credentials out of
them, as a plan (The Hacker Recipes ad/movement/credentials/dumping/network-shares and local-files;
MITRE ATT&CK T1135 in service of T1552).

`spider` lists the interesting files of a host and downloads nothing. This reads the ones that are
text and small: scripts, unattend and answer files, configuration files, the files named for
passwords. What is found goes to the depot as UNTESTED passwords, each with the account it names
when the line named one: `spray` with that account says whether it opens anything.

HYGIENE: the only place a recovered candidate is handled is _read_files_ingest. It goes to the
depot; the plan, the artifact and the evidence log get counts, file names and account names. A
file's text never leaves the runner's job.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import fileread, nmap
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def candidates(engine, host: str) -> list[dict]:
    """What the spider found on a host and is worth reading, best first: read off the finished
    spider plans' results (metadata only). Newest finding first when two plans found the same
    file; a file already read by a finished read_files plan is left out."""
    found: dict[tuple, dict] = {}
    for plan in sorted(engine.store.plans.values(), key=lambda p: p.created, reverse=True):
        if plan.kind == "spider" and plan.status is PlanStatus.done:
            for finding in (plan.steps[0].result or {}).get("files") or []:
                if finding.get("host") == host and fileread.worth_reading(finding):
                    key = (str(finding.get("share", "")).lower(), str(finding.get("path", "")).lower())
                    found.setdefault(key, {"share": finding["share"], "path": finding["path"],
                                           "severity": finding.get("severity", ""), "size": finding.get("size", ""),
                                           "label": finding.get("label", "")})
    done = set()
    for plan in engine.store.plans.values():
        if plan.kind == "read_files" and plan.status in (PlanStatus.done, PlanStatus.running, PlanStatus.approved):
            for file in (plan.steps[0].acting or {}).get("files") or []:
                done.add((str(file.get("share", "")).lower(), str(file.get("path", "")).lower()))
    rows = [row for key, row in found.items() if key not in done]
    rows.sort(key=lambda row: (row["severity"] != "high", row["share"].lower(), row["path"].lower()))
    return rows


def _read_files_ingest(engine, plan, step, raw) -> IngestResult:
    """The only place the candidates are handled. Each goes to the depot as an untested password,
    with the account and the file it was read from; the artifact and the IngestResult carry
    counts, file names and account names only."""
    raw = raw if isinstance(raw, dict) else {}
    records = [record for record in raw.get("records") or [] if isinstance(record, dict)]
    host = raw.get("host") or (plan.steps[0].acting or {}).get("host", "")
    files = [{key: str(row.get(key, ""))[:400] for key in ("share", "path", "status", "note")}
             for row in raw.get("files") or [] if isinstance(row, dict)]
    stored = {"added": 0, "merged": 0}
    if records:
        stored = engine.depot.add_records(
            records, origin=f"read_files:{plan.id}", tool=fileread.TOOL, found_on=host,
            note=f"read off {host}'s shares; untested until a spray or a login says it works",
        )
    accounts: set[str] = set()
    for record in records:
        if record.get("account"):
            accounts.add(f"{record['realm']}\\{record['account']}" if record.get("realm") else str(record["account"]))
    summary = {
        "host": host, "files": files, "counts": {str(k): int(v) for k, v in (raw.get("counts") or {}).items()},
        "read": len([row for row in files if row["status"] == "read"]),
        "credentials": len(records), "accounts": sorted(accounts)[:200],
        "added": stored["added"], "merged": stored["merged"],
        "guest": bool(raw.get("guest")),
    }
    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / f"{step.id}.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    if summary["guest"]:
        plan.note = (plan.note + " | " if plan.note else "") + (
            "the login fell back to the guest account: only what a guest can read was read")
    return IngestResult(evidence=dict(summary), result=dict(summary), coverage_ports="read_files")


acting.register(Acting(
    kind="read_files",
    tool=fileread.TOOL,
    mode="read_files",
    coverage_check="read_files",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: fileread.FileReadSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: fileread.render_command(request),
    started_extra=lambda spec, request: {
        "files": [{"share": file.share, "path": file.path} for file in request.files],  # names only
        "credential_id": spec.credential_id, "ticket_id": spec.ticket_id,
        "host": request.host,
    },
    run=lambda runner, request: runner.run_fileread(request),
    ingest=_read_files_ingest,
))


def create_read_files(
    engine,
    host: str,
    username: str,
    credential_id: str | None = None,
    *,
    ticket_id: str | None = None,
    domain: str | None = None,
    local_auth: bool = False,
    files: list[dict] | None = None,
    dc_ip: str | None = None,
    hostname: str | None = None,
    requested_by: str = "brain",
) -> Plan:
    """Read files off a host's shares as a plan. With no files, the ones the spider found on that
    host that are worth reading. The host is the policy target. The login is a depot item (a
    credential, or a Kerberos ticket), revealed at run time and never written to the plan or the
    log. An authenticated read: scope, the autonomy ceiling and operator approval gate it."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "read_files" not in engine.playbooks:
        raise PlaybookError("the read_files playbook is not available")
    if bool(credential_id) == bool(ticket_id):
        raise PlaybookError("read_files needs exactly one of: credential_id (a depot login), ticket_id (a Kerberos ticket)")
    try:
        if files:
            chosen = [fileread.ShareFile(share=str(row.get("share", "")), path=str(row.get("path", ""))) for row in files]
            left_out = 0
        else:
            worth = candidates(engine, host)
            chosen = [fileread.ShareFile(share=row["share"], path=row["path"]) for row in worth[:fileread.MAX_FILES]]
            left_out = max(len(worth) - len(chosen), 0)
    except ValueError as exc:
        raise PlaybookError(str(exc).replace("Value error, ", "")) from exc
    if not chosen:
        raise PlaybookError(
            f"nothing to read on {host}: run spider on it first (it lists the interesting files), "
            "or name the files")
    try:
        spec = fileread.FileReadSpec(
            host=host, username=username, credential_id=credential_id, ticket_id=ticket_id, domain=domain,
            local_auth=local_auth, files=chosen, dc_ip=dc_ip, hostname=hostname,
        )
    except ValueError as exc:
        raise PlaybookError(str(exc).replace("Value error, ", "")) from exc

    action_class = spec.action_class()
    scope = engine._scope()
    try:
        part = scope.partition(host, action_class)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    allowed = part.networks(Verdict.allow) + part.networks(Verdict.ask)

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow reading shares on {host}."
    if left_out:
        note = (note + " | " if note else "") + (
            f"{left_out} more files the spider found are not in this plan (the most per plan is "
            f"{fileread.MAX_FILES}): run it again when this one ends.")

    step = StepState(
        id="read_files", title=f"Read {len(chosen)} files off the shares", tool=fileread.TOOL,
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("read_files", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="read_files",
        title=f"Read {len(chosen)} files off the shares of {host}",
        kind="read_files",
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
            "plan": plan.id, "playbook": "read_files", "kind": "read_files",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "host": spec.host, "username": spec.username, "credential_id": credential_id, "ticket_id": ticket_id,
            "files": [{"share": file.share, "path": file.path} for file in spec.files],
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
