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
from ..policy.scope import ActionClass, Verdict
from ..tools import nmap, snaffle
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _snaffle_ingest(engine, plan, step, result) -> IngestResult:
    """The only place a snaffle result is handled. The records (the text around each match) and,
    when the plan asked for it, the files themselves go to the depot; the plan and the evidence
    log get the hits' metadata, each with its depot id -- and, for a kept file, the depot id of
    the file. A kept file's bytes are the client's data, like the text around a match: they exist
    in the depot, sealed, and in no other place the core writes."""
    result = result if isinstance(result, dict) else {}
    hits = [hit for hit in (result.get("hits") or []) if isinstance(hit, dict)]
    records = [record for record in (result.get("records") or []) if isinstance(record, dict)]
    files = [file for file in (result.get("files") or []) if isinstance(file, dict)]
    ids: list[str] = []
    if records:
        stored = engine.depot.add_records(
            records, origin=f"snaffle:{plan.id}", tool=snaffle.TOOL, with_ids=True,
            note="Snaffler hit: the text around the rule's match; untrusted, read from a share",
        )
        ids = [str(loot_id) for loot_id in (stored.get("ids") or [])]
    # A kept file never passes through here as bytes: the engine took each one from the runner's
    # hold and sealed it into the depot before this ingest (engine._take_files), and the row in
    # `files` says what became of it -- `file_kept` and `loot_id` when it was taken, `file_why`
    # when it was not (over the engagement's quota, the runner would not serve it, the digest did
    # not match). The hit whose file it is says the same, with the depot id.
    files_by_id = {str(row.get("id") or ""): row for row in files if isinstance(row, dict)}
    taken = sum(1 for row in files if row.get("file_kept"))
    shown = []
    for number, hit in enumerate(hits):
        row = {key: hit.get(key) for key in ("host", "share", "path", "triage", "rule", "size", "last_write", "manual_pull")}
        if number < len(ids):
            row["loot_id"] = ids[number]
        kept = files_by_id.get(str(hit.get("file_id") or "")) if hit.get("file_kept") else None
        if kept is not None:
            row["file_kept"] = bool(kept.get("file_kept"))
            row["file_why"] = snaffle._clean(str(kept.get("file_why") or ""), 200)
            if kept.get("file_kept"):
                row["file_loot_id"] = str(kept.get("loot_id") or "")
        elif "file_kept" in hit:
            row["file_kept"] = False
            row["file_why"] = snaffle._clean(str(hit.get("file_why") or ""), 200)
        shown.append(row)
    counts = {str(key): int(value) for key, value in (result.get("counts") or {}).items()}
    hosts = sorted({str(hit.get("host")) for hit in shown})
    body = {
        "hosts": hosts, "hits": len(shown), "counts": counts, "total": int(result.get("total") or 0),
        "eligible": int(result.get("eligible") or 0), "truncated": bool(result.get("truncated")),
    }
    if "file_counts" in result:
        # how many hit files were kept, and why the others were not (counts only: no path, no text)
        body["kept_files"] = taken
        body["file_counts"] = {str(key): int(value) for key, value in (result.get("file_counts") or {}).items()}
    # a dry run opened no file: said on the result, so nothing downstream expects text around a match
    if result.get("dry_run"):
        body["dry_run"] = True
    listed = result.get("listed") if isinstance(result.get("listed"), dict) else None
    rows = [row for row in (listed.get("listing") or []) if isinstance(row, dict)] if listed is not None else []
    shares = [share for _, share in sorted((listed.get("shares") or {}).items()) if isinstance(share, dict)] \
        if listed is not None else []
    if listed is not None:
        # the listing (file_list): names, sizes and times, which the hit lines carry too -- so the
        # rows are the plan's, bounded where the job bounded them. The evidence log gets the counts:
        # every row was counted there, also past the bound.
        body["listed"] = {"rows": int(listed.get("rows") or 0), "kept": len(rows), "cut": bool(listed.get("cut")),
                          "shares": len(shares), "truncated": int(listed.get("rows") or 0) > len(rows)}
    rules = result.get("rules") if isinstance(result.get("rules"), dict) else None
    if rules is not None:
        # whose rules ran: the operator's own (mode, how many files, their rules' names), so that a
        # reader of the hits knows which rule names are not Snaffler's
        body["rules"] = {"mode": snaffle._clean(str(rules.get("mode") or ""), 20), "files": int(rules.get("files") or 0),
                         "names": [snaffle._clean(str(name), 80) for name in (rules.get("names") or [])][:400]}
    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)
    written = {**body, "files": shown}
    if listed is not None:
        written.update(listing=rows, listing_shares=shares)
    (raw_dir / f"{step.id}.json").write_text(json.dumps(written, indent=2), encoding="utf-8")
    return IngestResult(evidence=body, result=written, coverage_ports="snaffle")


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
        "keep_files": spec.keep_files,
        "user_names": len(spec.user_names or []),
        "dry_run": spec.dry_run, "file_list": spec.file_list, "timeout_s": spec.timeout_s,
        "dfs_paths": len(spec.dfs_paths or []),
        "rule_mode": spec.rule_mode if spec.rule_files else None, "rule_files": len(spec.rule_files or []),
    },
    run=lambda runner, request: runner.run_snaffle(request),
    ingest=_snaffle_ingest,
))


def create_snaffle(
    engine,
    hosts: list[str] | None = None,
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
    dfs_paths: list[str] | None = None,
    hosts_from_directory: bool = False,
    keep_files: bool = False,
    keep_max_files: int = snaffle.KEEP_FILES,
    user_names: list[str] | None = None,
    user_names_from_directory: bool = False,
    dry_run: bool = False,
    file_list: bool = False,
    timeout_s: int = snaffle.TIMEOUT_S,
    rule_files: list | None = None,
    rule_mode: str = "add",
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
    `keep_files` keeps the files a rule hit, at most `keep_max_files` of them and of any size
    (Snaffler.exe caps a kept file at 10 MB; here nothing does). The job streams each into its
    hold on the runner, says it in its result as metadata, and the engine takes it from there and
    seals it into the depot as a file of its own, tied to its hit (`file_loot_id`). What bounds
    it: the runner's disk (a file it cannot take is a row that says so) and the engagement's file
    quota, which the engine enforces before it fetches a file (a file over it is not fetched,
    and its row says why).
    `user_names` are account names looked for in files' text (Snaffler's -u); with
    `user_names_from_directory` they are the ones Snaffler's tests pick from the directory the
    engagement has collected, if there is one.
    `dry_run` opens no file: the shares are walked and every file is judged by its name, extension
    and path alone, so no byte of any file leaves the host (it keeps none and looks for no account
    name). `file_list` adds a row for every share, folder and file the walk saw, hit or not: the
    plan carries the first thousand (names, sizes, times) and counts every one, per share.
    `timeout_s` is the wait on one connection, in seconds (30 by default).
    `rule_files` are the operator's own rule files ([{name, text}], Snaffler's rule-file form),
    `rule_mode` "add" (laid over Snaffler's default set; a rule with a default's name takes its
    place) or "replace" (they are the whole set, as Snaffler's -p). They are the operator's to
    give: the plan is refused them when the assistant asks for it (requested_by "brain"). They are
    read and checked whole when the plan is made -- by the classifier's own reader, against what
    the classifier implements -- so nothing is asked of any host before a rule that would not
    act is refused, the file and the key named. They are not Snaffler's rules and CORVUS does not
    vouch for them; their text is on the plan, for the operator to approve what they see.
    Scope, the autonomy ceiling and operator approval gate it."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "snaffle" not in engine.playbooks:
        raise PlaybookError("the snaffle playbook is not available")
    if rule_files and requested_by == "brain":
        raise PlaybookError("rule_files are the operator's own rules: the assistant cannot give them to a plan")
    if user_names_from_directory:
        if user_names:
            raise PlaybookError("give user_names, or user_names_from_directory, not both")
        directory = getattr(engine, "directory", None)
        if directory is None or not directory.loaded:
            raise PlaybookError("user_names_from_directory needs a collected directory: collect one first")
        user_names = directory.interesting_users()["users"]
        if not user_names:
            raise PlaybookError("the collected directory has no account Snaffler's tests pick (adminCount, a password that never expires, no pre-authentication, delegation, or a service-like name)")
    requested_hosts = list(hosts or [])
    discovered: list[dict] = []
    discovery_note = ""
    if hosts_from_directory:
        if protocol == "nfs":
            raise PlaybookError("hosts_from_directory discovers SMB file servers: it goes with protocol smb")
        directory = getattr(engine, "directory", None)
        if directory is None or not directory.loaded:
            raise PlaybookError("hosts_from_directory needs a collected directory: collect one first")
        candidates = [row for row in directory.file_servers() if row.get("address")]
        if not candidates:
            raise PlaybookError("the collected directory has no file-server candidate with an address: "
                               "resolve the collected computers first (resolve), or name the hosts")
        action_class_for_discovery = snaffle.NFS_ACTION_CLASS if protocol == "nfs" else snaffle.ACTION_CLASS
        scope_for_discovery = engine._scope()
        in_scope: list[dict] = []
        for row in candidates:
            try:
                part = scope_for_discovery.partition(row["address"], action_class_for_discovery)
            except ValueError:
                continue
            if part.networks(Verdict.allow) + part.networks(Verdict.ask):
                if row["address"].lower() not in {seen["address"].lower() for seen in in_scope}:
                    in_scope.append(row)
        if not in_scope and not requested_hosts:
            raise PlaybookError("no file-server candidate from the collected directory is in the scope policy: "
                               "nothing to walk (name the hosts to walk them anyway)")
        take = max(snaffle.MAX_HOSTS - len(requested_hosts), 0)
        discovered = in_scope[:take]
        dropped = len(in_scope) - len(discovered)
        discovery_note = ("%d file-server candidate%s from the collected directory, %d in scope"
                          % (len(candidates), "" if len(candidates) == 1 else "s", len(in_scope)))
        if dropped > 0:
            discovery_note += "; %d not added (a plan walks %d hosts at most)" % (dropped, snaffle.MAX_HOSTS)
        # A discovered host's DNS name comes from the directory: a Kerberos ticket names the host by
        # it, and a DFS referral's target name is matched through it. A row without one is not walked.
        if (ticket_id is not None or (engine.depot and credential_id in engine.depot.items
                                      and engine.depot.items[credential_id].kind.value == "key")) or dfs_paths:
            hostnames = dict(hostnames or {})
            for row in discovered:
                if row.get("dns"):
                    hostnames[row["address"]] = row["dns"]
            hostnames = hostnames or None
    merged = list(dict.fromkeys([*requested_hosts, *(row["address"] for row in discovered)]))
    if len(merged) > snaffle.MAX_HOSTS:
        raise PlaybookError("a snaffle plan walks %d hosts at most: %d were named and discovered"
                           % (snaffle.MAX_HOSTS, len(merged)))
    if not merged:
        raise PlaybookError("name at least one host, or collect a directory and set hosts_from_directory")
    try:
        spec = snaffle.SnaffleSpec(
            hosts=merged, username=username, credential_id=credential_id, ticket_id=ticket_id, domain=domain,
            min_triage=min_triage, shares=shares, dfs_paths=dfs_paths,
            domain_controller=domain_controller, hostnames=hostnames,
            protocol=protocol, nfs_uid=nfs_uid, nfs_gid=nfs_gid, nfs_gids=nfs_gids, nfs_privport=nfs_privport,
            keep_files=keep_files, keep_max_files=keep_max_files, user_names=user_names,
            dry_run=dry_run, file_list=file_list, timeout_s=timeout_s,
            rule_files=[snaffle.RuleFile(**file) if isinstance(file, dict) else file for file in rule_files] if rule_files else None,
            rule_mode=rule_mode,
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
    if status is PlanStatus.pending_approval and spec.domain_controller:
        try:
            dc_part = scope.partition(spec.domain_controller, ActionClass.auth_traverse)
        except ValueError as exc:
            raise PlaybookError(str(exc)) from exc
        partitions.append(dc_part)
        if not (dc_part.networks(Verdict.allow) + dc_part.networks(Verdict.ask)):
            allowed = []
            status, note = (
                PlanStatus.blocked,
                f"The scope policy does not allow Kerberos auth to {spec.domain_controller}.",
            )
    if spec.rule_files:
        # on the approval card: whose rules these are and which, so the operator approves what they see
        whose = snaffle.rule_summary(spec)
        note = (note + " | " if note else "") + (
            "The operator's own rule files, not Snaffler's: %d file%s, %s Snaffler's default set (%s: %s)." % (
                whose["files"], "s" if whose["files"] > 1 else "", "replacing" if spec.rule_mode == "replace" else "laid over",
                "rules" if len(whose["names"]) > 1 else "rule", ", ".join(whose["names"])[:300]))
    if discovery_note:
        note = (note + " | " if note else "") + discovery_note + "."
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
            "dfs_paths": spec.dfs_paths or [],
            "hosts_from_directory": bool(hosts_from_directory),
            "discovered": len(discovered),
            "kerberos": bool(ticket_id or (engine.depot and credential_id in engine.depot.items
                                           and engine.depot.items[credential_id].kind.value == "key")),
            "domain_controller": spec.domain_controller, "hostnames": spec.hostnames or {},
            "protocol": spec.protocol,
            "keep_files": spec.keep_files, "keep_max_files": spec.keep_max_files if spec.keep_files else 0,
            "user_names": len(spec.user_names or []), "user_names_from_directory": user_names_from_directory,
            "dry_run": spec.dry_run, "file_list": spec.file_list, "timeout_s": spec.timeout_s,
            # the operator's own rules: the mode, each file's name and digest, and the rules among them
            "rules": snaffle.rule_summary(spec) or None,
            "rule_mode": spec.rule_mode if spec.rule_files else None, "rule_files": len(spec.rule_files or []),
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
