"""The pull-file acting config (CORVUS's own pull of named files off a share), registered from its own module.

auth_traverse, like snaffle and read_files: nothing is written to the hosts. The plan names files
by path on the shares of one or more hosts, with the login the snaffle plan takes; the job pulls
each one into its hold on the runner, a chunk at a time, and the core takes each from there and
seals it into the depot as a file of its own.

WHAT IS ON THE PLAN AND WHAT IS NOT. The plan carries the paths (the operator approves exactly
what will be taken, on the card) and the login's depot id. The job's result carries one row a
file -- name, host, share, path, size, digest, and what became of it -- and never a byte. The
engine takes the files before this ingest runs (engine._take_files): a row comes to the ingest
with `file_kept` and either `loot_id` or `file_why`. So the depot gets a file here only through
that call; this ingest writes no file, only the plan's result and the evidence entry.

THE RESULT: `taken` is the number of files taken into the depot, and it is what the engine reads
to know a plan came back with none of what it went for (`_came_back_empty`): a pull that took
nothing ends done, with that said on its face and the reasons beside it.

BOUNDS, in plain words. No maximum per file, anywhere. What bounds a pull: the paths the plan
names (at most 50); the engagement's file quota, which the core checks before it fetches a file
and the job is told of beforehand (`file_budget_bytes`: a file that would take the run past it is
never read, and its row says the numbers); the runner's disk (a file it cannot take, with 2 GiB
kept in reserve, is never read, and its row says the numbers); and the job's own timeout.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import nmap, pullfile, snaffle
from . import acting
from .acting import Acting, IngestResult

ROW_KEYS = ("host", "share", "path", "name", "sha256")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _pullfile_ingest(engine, plan, step, result) -> IngestResult:
    """The only place a pull's result is handled. The rows arrive with what became of each file
    (`file_kept`, and `loot_id` or `file_why`) from the engine's call, which sealed the files
    into the depot before this. The plan and the evidence log get names, sizes, digests and the
    reasons; a file's content passes nowhere near here."""
    result = result if isinstance(result, dict) else {}
    rows = [row for row in (result.get("files") or []) if isinstance(row, dict)]
    shown: list[dict] = []
    for row in rows:
        kept = bool(row.get("file_kept"))
        size = row.get("size") if kept else row.get("listed")
        shown.append({
            **{key: snaffle._clean(str(row.get(key) or ""), 500) for key in ROW_KEYS},
            "size": size if isinstance(size, int) else None,
            "status": snaffle._clean(str(row.get("status") or ""), 20),
            "file_kept": kept,
            "file_why": snaffle._clean(str(row.get("file_why") or row.get("why") or ""), 300),
            **({"loot_id": str(row.get("loot_id") or "")} if kept else {}),
        })
    taken = [row for row in shown if row["file_kept"]]
    body = {
        "hosts": sorted({row["host"] for row in shown if row["host"]}),
        "files": len(shown), "taken": len(taken), "not_taken": len(shown) - len(taken),
        "bytes": sum(row["size"] or 0 for row in taken),
    }
    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)
    # the plan's result: the counts, and the rows (`rows`: a file's name, where from, size, digest
    # and what became of it -- never its content)
    (raw_dir / f"{step.id}.json").write_text(json.dumps({**body, "rows": shown}, indent=2), encoding="utf-8")
    return IngestResult(evidence=body, result={**body, "rows": shown}, coverage_ports="pullfile")


acting.register(Acting(
    kind="pullfile",
    tool=pullfile.TOOL,
    mode="pull files",
    coverage_check="pullfile",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: pullfile.PullSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: pullfile.render_command(request),
    started_extra=lambda spec, request: {
        "argv": pullfile.render_command(request),  # the login is masked
        "credential_id": spec.login.credential_id,
        "file_budget_bytes": request.file_budget_bytes,     # what the engagement's quota left when the run began
    },
    run=lambda runner, request: runner.run_pullfile(request),
    ingest=_pullfile_ingest,
))


def create_pullfile(
    engine,
    hosts: list[str],
    files: list[str],
    username: str | None = None,
    credential_id: str | None = None,
    ticket_id: str | None = None,
    domain: str | None = None,
    *,
    protocol: str = "smb",
    nfs_uid: int = 0,
    nfs_gid: int = 0,
    nfs_gids: list[int] | None = None,
    nfs_privport: bool = True,
    domain_controller: str | None = None,
    hostnames: dict[str, str] | None = None,
    timeout_s: int = snaffle.TIMEOUT_S,
    requested_by: str = "brain",
) -> Plan:
    """Pull named files off the shares of one or more hosts, as a plan. The hosts are the policy
    targets; `files` are the paths, `share\\path` each (over SMB a share's name and the file's
    path under it; over NFS an export's path and the file's), on every host, at most 50: they are
    on the plan, and the operator approves exactly what will be taken. The login is one depot
    item -- `credential_id` or `ticket_id` -- revealed at run time and never written to the plan
    or the log, on the snaffle plan's terms (an AES key or a ticket is a Kerberos login, and
    needs `domain_controller` and `hostnames`; `protocol: nfs` takes no login).
    Each file is streamed into the job's hold, sealed into the depot by the engine as a file of
    its own, and bound by the engagement's file quota and the runner's disk: one that either
    cannot take is not taken, and its row says the number. The plan ends done however many were
    taken; `taken` in its result says how many (the engine marks a plan that took none).
    Scope, the autonomy ceiling and operator approval gate it."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "pullfile" not in engine.playbooks:
        raise PlaybookError("the pullfile playbook is not available")
    try:
        login = snaffle.SnaffleSpec(
            hosts=hosts, username=username, credential_id=credential_id, ticket_id=ticket_id, domain=domain,
            domain_controller=domain_controller, hostnames=hostnames,
            protocol=protocol, nfs_uid=nfs_uid, nfs_gid=nfs_gid, nfs_gids=nfs_gids, nfs_privport=nfs_privport,
        )
        spec = pullfile.PullSpec(login=login, files=files, timeout_s=timeout_s)
    except ValueError as exc:
        raise PlaybookError(str(exc).replace("Value error, ", "")) from exc

    action_class = spec.action_class()
    scope = engine._scope()
    partitions, allowed, requested = [], [], []
    for host in spec.hosts:
        try:
            part = scope.partition(host, action_class)
        except ValueError as exc:
            raise PlaybookError(str(exc)) from exc
        partitions.append(part)
        allowed += [str(net) for net in part.networks(Verdict.allow) + part.networks(Verdict.ask)]
        requested.append(part.target)

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow reading shares on {', '.join(spec.hosts)}."
    step = StepState(
        id="pullfile", title=f"Pull {len(spec.files)} file{'s' if len(spec.files) > 1 else ''} off {len(spec.hosts)} host{'s' if len(spec.hosts) > 1 else ''}",
        tool=pullfile.TOOL, targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("pullfile", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="pullfile",
        title=f"Pull {len(spec.files)} file{'s' if len(spec.files) > 1 else ''} off {', '.join(spec.hosts)}",
        kind="pullfile",
        action_class=action_class,
        transport=Transport.execute,
        profile=nmap.Profile.careful,
        requested_targets=requested,
        targets=allowed,
        scope=partitions,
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
            "plan": plan.id, "playbook": "pullfile", "kind": "pullfile",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "hosts": spec.hosts, "username": spec.login.username, "credential_id": credential_id, "ticket_id": ticket_id,
            "files": list(spec.files),          # the paths the operator approves: on record as they are
            "action_class": action_class.value, "status": status.value,
            "kerberos": bool(ticket_id or (engine.depot and credential_id in engine.depot.items
                                           and engine.depot.items[credential_id].kind.value == "key")),
            "domain_controller": spec.login.domain_controller, "hostnames": spec.login.hostnames or {},
            "protocol": spec.login.protocol,
            # what AUTH_SYS asserts over NFS: no secret, so it is on record like the command is
            "nfs": ({"uid": spec.login.nfs_uid, "gid": spec.login.nfs_gid, "gids": spec.login.nfs_gids,
                     "privport": spec.login.nfs_privport} if spec.login.protocol == "nfs" else None),
            "scope": [part.model_dump(mode="json") for part in partitions],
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
