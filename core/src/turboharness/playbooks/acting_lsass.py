"""The LSASS-dump acting config (NetExec lsassy/nanodump/procdump/handlekatz), registered from its
own module.

Credentialed credential-theft: with a privileged login, dump LSASS on a host and parse it remotely,
recovering the logon credentials cached in memory (NT hashes, any cleartext, and cached Kerberos
tickets). action_class is intrusive -- it touches LSASS on the target -- so it is gated like
DCSync/Kerberoast: operator approval, or a standing intrusive mandate. No AD write, so no revert.

HYGIENE, structural here:
  * Every recovered credential is a SECRET. The NT hashes, plaintexts, and cached Kerberos tickets
    reach the depot ONLY inside _lsass_ingest (encrypted store): a plaintext lands as `password`
    loot, an NT hash as `hash` loot (hash_type "nt"), and a cached ccache as `ticket` loot, each
    tagged with the account and host.
  * The artifact on disk and the IngestResult the engine logs carry METADATA ONLY -- the method, the
    account names and the counts -- never a recovered hash or password. The raw runner output never
    reaches the evidence log. Same mask-assert on the login as every config (enforced by _run_acting).
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import lsass, nmap
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _lsass_ingest(engine, plan, step, raw) -> IngestResult:
    """The only place the recovered credentials and cached tickets are handled. Each NT hash /
    plaintext password / Kerberos ticket goes to the depot (encrypted); the artifact + IngestResult
    get the method, account names and counts only."""
    found_on = plan.targets[0] if plan.targets else step.acting.get("host", "")
    method = step.acting.get("method", "")
    creds = raw if isinstance(raw, list) else []

    accounts, tickets, stored = [], [], 0
    for c in creds:
        account = c.get("account", "")
        realm = c.get("realm", "") or step.acting.get("domain", "") or ""
        if c.get("ticket_b64"):
            # a Kerberos ticket cached in LSASS: a working login until it expires (pass-the-ticket)
            engine.depot.add_manual(
                "ticket", c["ticket_b64"], account=account, realm=realm,
                origin=f"lsass:{plan.id}", tool="netexec", found_on=found_on,
                label=c.get("ticket_name", ""), note=f"Kerberos ticket cached in LSASS ({method})",
            )
            tickets.append(account or c.get("ticket_name", ""))
            stored += 1
            continue
        if c.get("nt_hash"):
            engine.depot.add_manual(
                "hash", c["nt_hash"], account=account, realm=realm, hash_type="nt",
                origin=f"lsass:{plan.id}", tool="netexec", found_on=found_on,
                note=f"LSASS dump ({method})",
            )
            stored += 1
        elif c.get("password"):
            engine.depot.add_manual(
                "password", c["password"], account=account, realm=realm,
                origin=f"lsass:{plan.id}", tool="netexec", found_on=found_on,
                note=f"LSASS dump ({method})",
            )
            stored += 1
        accounts.append(account)

    # METADATA ONLY to the artifact -- never a recovered secret. The credentials are in the depot and
    # nowhere else on disk.
    summary = {"method": method, "host": found_on, "accounts": accounts,
               "credentials_found": stored - len(tickets), "tickets": tickets}
    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / f"{step.id}.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return IngestResult(evidence=dict(summary), result=dict(summary), coverage_ports=f"lsass:{method}")


acting.register(Acting(
    kind="lsass",
    tool="netexec",
    mode="lsass",
    coverage_check="lsass",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: lsass.LsassSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: lsass.render_command(request),
    started_extra=lambda spec, request: {
        "argv": lsass.build_argv(request, mask=True),  # login masked
        "credential_id": spec.credential_id,
        "method": spec.method.value,
        "host": spec.host,
    },
    run=lambda runner, request: runner.run_lsass(request),
    ingest=_lsass_ingest,
))


def create_lsass(
    engine,
    host: str,
    domain: str | None,
    username: str,
    credential_id: str,
    *,
    method: str = "lsassy",
    local_auth: bool = False,
    requested_by: str = "brain",
) -> Plan:
    """LSASS credential dump as a plan: with one privileged login, dump LSASS on a host and recover the
    logon credentials and cached Kerberos tickets. The host is the policy target. The login is revealed
    only at run time, never written to the plan or the log; every recovered hash / plaintext / ticket
    goes to the depot. Intrusive; operator-initiated. A free function (not an engine method) to keep
    tool wiring off the engine file."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "lsass" not in engine.playbooks:
        raise PlaybookError("the lsass playbook is not available")
    try:
        spec = lsass.LsassSpec(
            host=host, username=username, domain=domain, local_auth=local_auth,
            method=method, credential_id=credential_id,
        )
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc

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
        status, note = PlanStatus.blocked, f"The scope policy does not allow an LSASS dump against {target}."

    step = StepState(
        id="lsass", title=f"LSASS dump ({spec.method.value})", tool="netexec",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("lsass", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="lsass",
        title=f"LSASS dump: {spec.method.value} on {target}",
        kind="lsass",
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
            "plan": plan.id, "playbook": "lsass", "kind": "lsass",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "domain": spec.domain, "username": spec.username, "credential_id": credential_id,
            "method": spec.method.value, "host": spec.host,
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
