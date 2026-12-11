"""The DCSync acting config (NTDS dump over DRSUAPI), registered from its own module.

The highest-impact config in the set: one run returns every NT hash in the domain, krbtgt included.
Operator-initiated, intrusive, gated like Kerberoast (the operator chose: a standing intrusive
mandate may auto-approve it, same as the other intrusive configs).

HYGIENE HERE HAS NO ROOM FOR ERROR, and it is structural:
  * The NT hashes reach the depot ONLY inside _dcsync_ingest (encrypted store).
  * The raw_dir artifact holds ACCOUNT NAMES ONLY — never a hash. A raw_dir dump of the whole
    domain's hashes would be the single worst hygiene bug in this tool; that is why the write
    below is names-only and says so.
  * The IngestResult the engine logs carries COUNTS and account names only — never a hash, never
    krbtgt's key. The raw runner output never reaches the evidence log.
Same mask-assert on the privileged login as every other config (enforced by _run_acting).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import dcsync, nmap
from . import acting
from .acting import Acting, IngestResult

NAMES_IN_RESULT = 500  # the plan result carries a bounded sample of account names, for the GUI


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _dcsync_ingest(engine, plan, step, hashes) -> IngestResult:
    """The only place the dumped NT hashes are handled. Each goes to the depot as an NT hash for
    its account (hash_type="nt"); the artifact on disk gets the account NAMES ONLY, and the
    IngestResult gets counts + names only. No NT hash is written to raw_dir or returned here."""
    found_on = plan.targets[0] if plan.targets else step.acting.get("domain_controller", "")
    names: list[str] = []
    for item in hashes:
        engine.depot.add_manual(
            "hash", item["nt_hash"], account=item.get("account", ""), realm=item.get("realm", ""),
            hash_type="nt", origin=f"dcsync:{plan.id}", tool="netexec", found_on=found_on,
        )
        names.append(item.get("account", ""))

    # CRITICAL: ACCOUNT NAMES ONLY to the artifact. The NT hashes are in the depot (encrypted) and
    # nowhere else on disk. Writing the hashes here would dump the whole domain's secrets to a file.
    raw = engine.raw_dir / plan.id
    raw.mkdir(parents=True, exist_ok=True)
    (raw / f"{step.id}.txt").write_text(
        "dcsync accounts (names only, hashes are in the depot):\n" + "\n".join(names) + "\n",
        encoding="utf-8",
    )

    safe = sorted(set(n for n in names if n))
    krbtgt = any(n.lower() == "krbtgt" for n in names)
    return IngestResult(
        evidence={"accounts": len(hashes), "krbtgt": krbtgt},
        result={"accounts": len(hashes), "krbtgt": krbtgt, "names": safe[:NAMES_IN_RESULT]},
        coverage_ports="dcsync",
    )


acting.register(Acting(
    kind="dcsync",
    tool="netexec",
    mode="dcsync",
    coverage_check="dcsync",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: dcsync.DcsyncSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: dcsync.render_command(request),
    started_extra=lambda spec, request: {
        "argv": dcsync.build_argv(request, mask=True),  # privileged login masked
        "credential_id": spec.credential_id,
        "just_user": spec.just_user,
    },
    run=lambda runner, request: runner.run_dcsync(request),
    ingest=_dcsync_ingest,
))


def create_dcsync(
    engine,
    domain_controller_ip: str,
    domain: str,
    username: str,
    credential_id: str,
    just_user: str | None = None,
    enabled_only: bool = False,
    requested_by: str = "brain",
) -> Plan:
    """DCSync as a plan: with a privileged (replication-capable) login, replicate the domain's
    account secrets from the DC, keeping the NT hashes in the depot. The DC's address is the policy
    target. Intrusive and the highest blast radius of the set, so scope, the autonomy ceiling and
    operator approval gate it. just_user scopes the dump to one account (e.g. krbtgt) to shrink the
    blast radius. The login is revealed only at run time, never written to the plan or the log.

    A free function, not an engine method, to keep the intrusive tier off the engine file."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "dcsync" not in engine.playbooks:
        raise PlaybookError("the dcsync playbook is not available")
    try:
        spec = dcsync.DcsyncSpec(
            domain=domain, username=username, domain_controller=domain_controller_ip,
            credential_id=credential_id, just_user=just_user, enabled_only=enabled_only,
        )
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc

    action_class = spec.action_class()
    dc = spec.domain_controller
    scope = engine._scope()
    try:
        part = scope.partition(dc, action_class)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    # Intrusive on an in-scope host is an ASK (approval is the gate); only a wholly denied target
    # blocks the plan.
    allowed = part.networks(Verdict.allow) + part.networks(Verdict.ask)

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow a DCSync against {dc}."

    scope_label = f" ({spec.just_user} only)" if spec.just_user else " (whole domain)"
    step = StepState(
        id="dcsync", title="DCSync (NTDS replication)", tool="netexec",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("dcsync", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="dcsync",
        title=f"DCSync: {spec.domain} via {dc}{scope_label}",
        kind="dcsync",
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
            "plan": plan.id, "playbook": "dcsync", "kind": "dcsync",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "domain": spec.domain, "username": spec.username, "credential_id": credential_id,
            "just_user": spec.just_user, "enabled_only": spec.enabled_only,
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
