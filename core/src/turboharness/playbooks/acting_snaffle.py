"""The mass share-classification acting config (CORVUS's own share classifier), registered from its own module.

auth_traverse, like spider and read_files: nothing is written to the hosts. `spider` lists the
interesting files of one host and `read_files` reads the ones that are text; `snaffle` walks every
readable share of one or more hosts with Snaffler's own classifiers and looks inside the files
that match.

HYGIENE, in two parts, and this is the only place the result is handled:
  * A hit's METADATA -- host, share, path, triage, rule, size -- is the plan's result and the
    evidence entry, with the depot id of the item below.
  * The TEXT AROUND A MATCH is the client's data and a secret carrier (a password in a script). It
    goes to the depot, sealed, as a `file` item and nowhere else: not into the IngestResult, the
    plan, the store or the log.
The login is a depot item (a password or an NT hash), revealed at run time and masked in what is
recorded.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import nmap, snaffle
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _snaffle_ingest(engine, plan, step, result) -> IngestResult:
    """The only place a snaffle result is handled. The records (the text around each match) go to
    the depot; the plan and the evidence log get the hits' metadata, each with its depot id."""
    result = result if isinstance(result, dict) else {}
    hits = [hit for hit in (result.get("hits") or []) if isinstance(hit, dict)]
    records = [record for record in (result.get("records") or []) if isinstance(record, dict)]
    ids: list[str] = []
    if records:
        stored = engine.depot.add_records(
            records, origin=f"snaffle:{plan.id}", tool=snaffle.TOOL, with_ids=True,
            note="Snaffler hit: the text around the rule's match; untrusted, read from a share",
        )
        ids = [str(loot_id) for loot_id in (stored.get("ids") or [])]
    shown = []
    for number, hit in enumerate(hits):
        row = {key: hit.get(key) for key in ("host", "share", "path", "triage", "rule", "size", "last_write", "manual_pull")}
        if number < len(ids):
            row["loot_id"] = ids[number]
        shown.append(row)
    counts = {str(key): int(value) for key, value in (result.get("counts") or {}).items()}
    hosts = sorted({str(hit.get("host")) for hit in shown})
    body = {
        "hosts": hosts, "hits": len(shown), "counts": counts, "total": int(result.get("total") or 0),
        "eligible": int(result.get("eligible") or 0), "truncated": bool(result.get("truncated")),
    }
    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / f"{step.id}.json").write_text(json.dumps({**body, "files": shown}, indent=2), encoding="utf-8")
    return IngestResult(evidence=body, result={**body, "files": shown}, coverage_ports="snaffle")


acting.register(Acting(
    kind="snaffle",
    tool=snaffle.TOOL,
    mode="snaffle",
    coverage_check="snaffle",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: snaffle.SnaffleSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: snaffle.render_command(request),
    started_extra=lambda spec, request: {
        "argv": snaffle.render_command(request),  # the login is masked
        "credential_id": spec.credential_id,
    },
    run=lambda runner, request: runner.run_snaffle(request),
    ingest=_snaffle_ingest,
))


def create_snaffle(
    engine,
    hosts: list[str],
    username: str | None = None,
    credential_id: str | None = None,
    *,
    protocol: str = "smb",
    nfs_uid: int = 0,
    nfs_gid: int = 0,
    nfs_gids: list[int] | None = None,
    nfs_privport: bool = True,
    ticket_id: str | None = None,
    domain: str | None = None,
    min_triage: str = "yellow",
    shares: list[str] | None = None,
    domain_controller: str | None = None,
    hostnames: dict[str, str] | None = None,
    requested_by: str = "brain",
) -> Plan:
    """Classify the shares of one or more hosts with Snaffler's rule set, as a plan. The hosts are
    the policy targets. The login is one depot item -- `credential_id` (a password, an NT hash or
    an AES key) or `ticket_id` (a Kerberos ticket) -- revealed at run time and never written to the
    plan or the log. An AES key or a ticket is a Kerberos login, and needs `domain_controller` (the
    DC's address, which the job asks as the KDC) and `hostnames` (each host's DNS name). With
    `protocol: nfs`, there is no login at all: the exports are walked with CORVUS's own NFSv3
    client, AUTH_SYS asserts the uid and gids given (`nfs_uid`, `nfs_gid`, `nfs_gids`, 0 and 0 by
    default) and authenticates nothing; the plan keeps the SMB plan's class (auth_traverse), since
    the same files are exposed. With `shares`, only those are walked (over NFS, the exports' paths).
    Scope, the autonomy ceiling and operator approval gate it."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "snaffle" not in engine.playbooks:
        raise PlaybookError("the snaffle playbook is not available")
    try:
        spec = snaffle.SnaffleSpec(
            hosts=hosts, username=username, credential_id=credential_id, ticket_id=ticket_id, domain=domain,
            min_triage=min_triage, shares=shares, domain_controller=domain_controller, hostnames=hostnames,
            protocol=protocol, nfs_uid=nfs_uid, nfs_gid=nfs_gid, nfs_gids=nfs_gids, nfs_privport=nfs_privport,
        )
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
        id="snaffle", title=f"Classify the shares of {len(spec.hosts)} host{'s' if len(spec.hosts) > 1 else ''}",
        tool=snaffle.TOOL, targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("snaffle", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="snaffle",
        title=f"Classify the shares of {', '.join(spec.hosts)}",
        kind="snaffle",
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
            "plan": plan.id, "playbook": "snaffle", "kind": "snaffle",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "hosts": spec.hosts, "username": spec.username, "credential_id": credential_id, "ticket_id": ticket_id,
            "min_triage": spec.min_triage, "shares": spec.shares or [], "action_class": action_class.value, "status": status.value,
            "kerberos": bool(ticket_id or (engine.depot and credential_id in engine.depot.items
                                           and engine.depot.items[credential_id].kind.value == "key")),
            "domain_controller": spec.domain_controller, "hostnames": spec.hostnames or {},
            "protocol": spec.protocol,
            # what AUTH_SYS asserts over NFS: no secret, so it is on record like the command is
            "nfs": ({"uid": spec.nfs_uid, "gid": spec.nfs_gid, "gids": spec.nfs_gids,
                     "privport": spec.nfs_privport} if spec.protocol == "nfs" else None),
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
