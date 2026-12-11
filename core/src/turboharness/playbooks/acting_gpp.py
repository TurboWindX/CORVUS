"""The GPP credential-hunt acting config (gpp_password + gpp_autologin), registered from its own
module.

auth_traverse, not intrusive: reading and decrypting Group Policy Preferences secrets from SYSVOL
is an authenticated read that changes nothing. But the output is plaintext credentials, so hygiene
follows the enum/Kerberoast model, not certipy's: the secrets arrive in the run result, go to the
depot in _gpp_ingest, and only counts and account names reach the evidence log. The login used to
read SYSVOL is a depot credential, revealed at run time and masked in every logged command.

Kept off the engine and off acting_configs.py (which c6 owns) in its own module, registering on
import, for the same no-collision reason as the intrusive configs — even though this one is safe.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import gpp, nmap
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _gpp_ingest(engine, plan, step, creds) -> IngestResult:
    """The only place a found GPP credential is handled. Each plaintext credential (it arrives in
    the run result, like an AS-REP hash) goes to the depot as a working password for its account;
    only the count and the account names reach the IngestResult and so the evidence log."""
    found_on = plan.targets[0] if plan.targets else step.acting.get("dc_ip", "")
    accounts: list[str] = []
    for cred in creds:
        account = cred.get("account", "")
        engine.depot.add_manual(
            "password", cred["password"], account=account, realm=cred.get("realm", ""),
            origin=f"gpp:{plan.id}", tool="netexec", found_on=found_on,
            note=f"found via {cred.get('source', 'gpp')}",
        )
        accounts.append(account)
    raw = engine.raw_dir / plan.id
    raw.mkdir(parents=True, exist_ok=True)
    (raw / f"{step.id}.txt").write_text(
        "gpp credentials for accounts:\n" + "\n".join(accounts) + "\n", encoding="utf-8",
    )
    safe = sorted(set(a for a in accounts if a))
    body = {"found": len(creds), "accounts": safe}
    return IngestResult(evidence=dict(body), result=dict(body), coverage_ports="gpp")


acting.register(Acting(
    kind="gpp",
    tool="netexec",
    mode="gpp",
    coverage_check="gpp",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: gpp.GppSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: gpp.render_command(request),
    started_extra=lambda spec, request: {
        "argv": gpp.build_argv(request, spec.modules[0], mask=True),  # secret masked
        "credential_id": spec.credential_id,
        "modules": [m.value for m in spec.modules],
    },
    run=lambda runner, request: runner.run_gpp(request),
    ingest=_gpp_ingest,
))


def create_gpp(
    engine,
    dc_ip: str,
    domain: str,
    username: str,
    credential_id: str,
    modules: list[str] | None = None,
    requested_by: str = "brain",
) -> Plan:
    """GPP credential hunt as a plan: as a held account, read SYSVOL for GPP passwords and
    autologon credentials, keeping any found in the depot. The DC's address is the policy target.
    auth_traverse (an authenticated read), so scope and the autonomy ceiling gate it like
    certipy find; the credential is revealed only at run time, never written to the plan or log.

    A free function, not an engine method, to keep the config off the engine file."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "gpp" not in engine.playbooks:
        raise PlaybookError("the gpp playbook is not available")
    try:
        mods = [gpp.Module(m) for m in modules] if modules else [gpp.Module.password, gpp.Module.autologin]
        spec = gpp.GppSpec(
            domain=domain, username=username, dc_ip=dc_ip,
            credential_id=credential_id, modules=mods,
        )
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc

    action_class = spec.action_class()
    scope = engine._scope()
    try:
        part = scope.partition(dc_ip, action_class)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    allowed = part.networks(Verdict.allow)

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow reading GPP from {dc_ip}."

    step = StepState(
        id="gpp", title="GPP credential hunt (SYSVOL cpassword + autologon)", tool="netexec",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("gpp", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="gpp",
        title=f"GPP credential hunt: {spec.domain} via {dc_ip}",
        kind="gpp",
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
            "plan": plan.id, "playbook": "gpp", "kind": "gpp",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "domain": spec.domain, "username": spec.username, "credential_id": credential_id,
            "modules": [m.value for m in spec.modules],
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
