"""The certificate-login acting config (certipy auth on a depot certificate), registered from its own module.

Pass-the-certificate: the certificate the depot holds is the login. certipy authenticates with it
over PKINIT against the DC and recovers the account's NT hash and a ticket-granting ticket.

HYGIENE, structural here:
  * The certificate (the secret) is revealed only in the engine, rides the runner request as
    `certificate_b64`, and never appears on a plan, a command or a log line.
  * What the run recovers -- the NT hash and the TGT -- reaches the depot ONLY inside
    _certlogin_ingest (encrypted store). The artifact and the IngestResult carry the account name
    and two booleans.
Same mask-assert on the secret as every other config (enforced by _run_acting).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import certlogin, nmap
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _certlogin_ingest(engine, plan, step, raw) -> IngestResult:
    """The only place what the certificate gave is handled (-> depot, encrypted)."""
    raw = raw or {}
    dc = plan.targets[0] if plan.targets else step.acting.get("dc_ip", "")
    domain = step.acting.get("domain", "")
    upn = str(raw.get("upn") or "")
    account, _, realm = upn.partition("@")
    realm, origin = (realm or domain), f"cert_auth:{plan.id}"
    hash_stored = ticket_stored = False
    if raw.get("nt_hash"):
        engine.depot.add_manual(
            "hash", raw["nt_hash"], account=account or upn, realm=realm, hash_type="nt",
            origin=origin, tool="certipy", found_on=dc,
            note="NT hash recovered by authenticating with a certificate (UnPAC-the-hash)",
        )
        hash_stored = True
    if raw.get("ccache_b64"):
        engine.depot.add_manual(
            "ticket", raw["ccache_b64"], account=account or upn, realm=realm,
            origin=origin, tool="certipy", found_on=dc,
            label=str(raw.get("ccache_name") or ""),
            note="ticket-granting ticket obtained with a certificate (a login until it expires)",
        )
        ticket_stored = True
    body = {"account": upn, "hash_stored": hash_stored, "ticket_stored": ticket_stored,
            "error": raw.get("error")}
    return IngestResult(evidence=dict(body), result=dict(body), coverage_ports="cert_auth")


acting.register(Acting(
    kind="cert_auth",
    tool="certipy",
    mode="cert_auth",
    coverage_check="cert_auth",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: certlogin.CertLoginSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(secret["certificate_b64"]),
    masked_command=lambda request: certlogin.render_command(request),
    started_extra=lambda spec, request: {
        "argv": certlogin.build_argv(request),
        "certificate_id": spec.certificate_id,
    },
    run=lambda runner, request: runner.run_cert_auth(request),
    ingest=_certlogin_ingest,
))


def create_cert_auth(
    engine,
    dc_ip: str,
    certificate_id: str,
    *,
    domain: str | None = None,
    username: str | None = None,
    requested_by: str = "brain",
) -> Plan:
    """A certificate login as a plan: authenticate with a certificate the depot holds and store the
    NT hash and the ticket-granting ticket it gives. The DC's address is the policy target. The
    certificate is revealed only at run time. A read-class action: it changes nothing anywhere.
    A free function to keep tool wiring off the engine file."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "cert_auth" not in engine.playbooks:
        raise PlaybookError("the cert_auth playbook is not available")
    try:
        spec = certlogin.CertLoginSpec(dc_ip=dc_ip, certificate_id=certificate_id, domain=domain,
                                       username=username)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc

    action_class = spec.action_class()
    dc = spec.dc_ip
    scope = engine._scope()
    try:
        part = scope.partition(dc, action_class)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    allowed = part.networks(Verdict.allow) + part.networks(Verdict.ask)

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow a certificate login against {dc}."

    step = StepState(
        id="cert_auth", title="Authenticate with a certificate (certipy auth)", tool="certipy",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("cert_auth", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="cert_auth",
        title=f"Certificate login: depot item {spec.certificate_id} via {dc}",
        kind="cert_auth",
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
            "plan": plan.id, "playbook": "cert_auth", "kind": "cert_auth",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "certificate_id": spec.certificate_id, "username": spec.username,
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
