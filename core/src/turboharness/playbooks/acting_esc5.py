"""The ESC5 acting config (certipy ca -backup and forge: the golden certificate), registered from
its own module.

With a login that is administrator on the host a certificate authority runs on, take the CA's
certificate and private key and forge a certificate for an account of the domain. What the run does
on the host, and the three commands, are in `tools/esc5.py`, read off the installed certipy.

HYGIENE, structural here:
  * Two certificates come back, both KEY MATERIAL: the CA's key and the forged one. They reach the
    depot (encrypted) ONLY in _esc5_ingest. The artifact, the evidence log and the result carry
    names and outcomes: which CA, which account, whether each is in the depot.
  * The backup is code execution on the CA host (a service the tool creates, starts twice and
    deletes; files under C:\\Windows\\Tasks). The ledger's change record says so, with what to
    remove if the tool's own clean-up did not finish.
  * Same mask-assert on the login as every other config (enforced by _run_acting).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import esc5, nmap
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _esc5_ingest(engine, plan, step, raw) -> IngestResult:
    """The only place the two certificates are handled (-> depot, encrypted). Names and outcomes
    everywhere else."""
    raw = raw or {}
    spec = step.acting
    domain, dc, ca, upn = spec.get("domain", ""), spec.get("ca_host", ""), spec.get("ca", ""), spec.get("upn", "")
    origin = f"esc5:{plan.id}"
    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)

    key_stored = forged_stored = False
    if raw.get("backed_up") and raw.get("ca_key_b64"):
        engine.depot.add_manual(
            "certificate", raw["ca_key_b64"], account=f"{ca} (CA key)", realm=domain, origin=origin,
            tool="certipy", found_on=dc,
            note=f"the certificate and private key of the certificate authority {ca}, taken by this plan "
                 "(ESC5): while that key is valid a certificate can be forged for any account of the domain. "
                 "Not a login: cert_auth does not use it. The fix is to renew the CA's key pair.")
        key_stored = True
    if raw.get("forged") and raw.get("forged_b64"):
        engine.depot.add_manual(
            "certificate", raw["forged_b64"], account=upn.split("@")[0], realm=domain, origin=origin,
            tool="certipy", found_on=dc,
            note=f"a certificate for {upn} forged with the {ca}'s key (ESC5): cert_auth on it gives the "
                 "account's NT hash and a ticket-granting ticket")
        forged_stored = True
    change = raw.get("change") or {}
    left = list(esc5.HOST_WRITES) if not raw.get("cleaned_up") else []
    body = {"ca": ca, "ca_host": spec.get("ca_host", ""), "upn": upn,
            "backed_up": bool(raw.get("backed_up")), "template": raw.get("template", ""),
            "forged": bool(raw.get("forged")), "ca_key_stored": key_stored, "forged_stored": forged_stored,
            "cleaned_up": bool(raw.get("cleaned_up")), "left_on_host": left,
            "manual_revert": "" if raw.get("cleaned_up") else esc5.HOST_CLEANUP,
            "change": {k: v for k, v in change.items() if k in ("kind", "object", "value", "reverted")},
            "error": raw.get("error")}
    (raw_dir / f"{step.id}.txt").write_text(
        f"ESC5, the golden certificate (certipy ca -backup, req, forge)\nCA: {ca} on {spec.get('ca_host', '')}\n"
        f"certificate forged for: {upn}\n"
        f"CA key in the depot: {'yes' if key_stored else 'no'} | forged certificate in the depot: "
        f"{'yes' if forged_stored else 'no'}\n"
        f"the tool's own clean-up on the host ran: {'yes' if raw.get('cleaned_up') else 'NOT SEEN'}\n"
        f"written on the host: {'; '.join(esc5.HOST_WRITES)}\n"
        f"if anything is left: {esc5.HOST_CLEANUP}\n"
        + (f"error: {raw.get('error')}\n" if raw.get("error") else ""), encoding="utf-8")
    if key_stored:
        plan.note = ((getattr(plan, "note", "") + " | ").strip(" |") +
                     f"The private key of the certificate authority {ca} is in the depot. While that key is "
                     f"valid a certificate can be forged for any account of the domain: propose it as a "
                     f"finding, and say in the report that the CA's key pair has to be renewed. "
                     + (f"Next: cert_auth on {upn}'s certificate. " if forged_stored else "")
                     + ("" if raw.get("cleaned_up") else
                        "The tool's own clean-up on the CA host was not seen to finish: " + esc5.HOST_CLEANUP + "."))
    return IngestResult(evidence=dict(body), result=dict(body), coverage_ports="esc5")


acting.register(Acting(
    kind="esc5",
    tool="certipy",
    mode="esc5",
    coverage_check="esc5",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: esc5.Esc5Spec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: esc5.render_command(request),
    started_extra=lambda spec, request: {
        "argv": esc5.build_backup_argv(request, mask=True),  # the login masked; this is the first of three
        "credential_id": spec.credential_id,
        "ca": spec.ca,
        "ca_host": spec.ca_host,
    },
    run=lambda runner, request: runner.run_esc5(request),
    ingest=_esc5_ingest,
))


def create_esc5(
    engine,
    ca: str,
    ca_host: str,
    dc_ip: str,
    domain: str,
    username: str,
    upn: str,
    credential_id: str,
    *,
    template: str = "User",
    timeout: int = 10,
    requested_by: str = "brain",
) -> Plan:
    """ESC5 as a plan: back the certificate authority up from its host, and forge a certificate for
    `upn`. The CA host is the policy target (it is written to); the domain controller is a second
    one. The login is revealed only at run time. Intrusive: code execution on the CA host. A free
    function to keep tool wiring off the engine file."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "esc5" not in engine.playbooks:
        raise PlaybookError("the esc5 playbook is not available")
    try:
        spec = esc5.Esc5Spec(ca=ca, ca_host=ca_host, dc_ip=dc_ip, domain=domain, username=username,
                             upn=upn, template=template, timeout=timeout, credential_id=credential_id)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc

    action_class = spec.action_class()
    scope = engine._scope()
    try:
        part = scope.partition(spec.ca_host, action_class)
        other = scope.partition(spec.dc_ip, action_class)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    allowed = part.networks(Verdict.allow) + part.networks(Verdict.ask)

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow that against {spec.ca_host}."
    elif not (other.networks(Verdict.allow) + other.networks(Verdict.ask)):
        status, note = PlanStatus.blocked, (
            f"The scope policy does not allow asking the domain controller {spec.dc_ip} for the login.")

    step = StepState(
        id="esc5", title=f"Golden certificate: the {spec.ca}'s key, then a certificate for {spec.upn}",
        tool="certipy", targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("esc5", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="esc5",
        title=f"ESC5: back up the {spec.ca} and forge a certificate for {spec.upn}",
        kind="esc5",
        action_class=action_class,
        transport=Transport.execute,
        profile=nmap.Profile.careful,
        requested_targets=[part.target, other.target],
        targets=allowed + [str(n) for n in other.networks(Verdict.allow) + other.networks(Verdict.ask)],
        scope=[part, other],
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
            "plan": plan.id, "playbook": "esc5", "kind": "esc5",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "username": spec.username, "credential_id": credential_id, "ca": spec.ca,
            "ca_host": spec.ca_host, "dc_ip": spec.dc_ip, "upn": spec.upn, "template": spec.template,
            "action_class": action_class.value, "status": status.value,
            "scope": [p.model_dump(mode="json") for p in plan.scope],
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
