"""The over-pass-the-hash acting config (impacket getTGT.py), registered from its own module.

With an account's NT hash or AES key, ask for a ticket-granting ticket and keep it: from then on the
account logs in over Kerberos (pass-the-ticket) with no NTLM logon at all.

HYGIENE, structural here: the ticket is the secret. The runner reads the credential cache out of its
own workspace and sends it to the core as base64 on the job; it reaches the depot ONLY inside
_gettgt_ingest (encrypted store). The artifact and the IngestResult carry the account name and a
boolean. The account's own secret (the hash or key the ticket was asked with) is revealed only in the
engine and starred in every logged command (enforced by _run_acting).
"""

from __future__ import annotations

import base64
import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import gettgt, lsass, nmap
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _gettgt_ingest(engine, plan, step, raw) -> IngestResult:
    """The only place the ticket is handled (-> depot, encrypted)."""
    raw = raw or {}
    spec = step.acting
    dc = plan.targets[0] if plan.targets else spec.get("dc_ip", "")
    account, realm = spec.get("username", ""), spec.get("domain", "")
    stored = False
    if raw.get("saved") and raw.get("ccache_b64"):
        try:   # the ticket says who it is for: trust the file over what was asked
            who, where = lsass.ccache_client(base64.b64decode(raw["ccache_b64"]))
            account, realm = who or account, where or realm
        except Exception:  # an unreadable cache is still the ticket that was asked for
            pass
        engine.depot.add_manual(
            "ticket", raw["ccache_b64"], account=account, realm=realm,
            origin=f"gettgt:{plan.id}", tool="impacket", found_on=dc,
            label=str(raw.get("ccache_name") or ""),
            note="ticket-granting ticket asked for with the account's hash or key (a login until it expires)",
        )
        stored = True
    body = {"account": account, "ticket_stored": stored, "error": raw.get("error")}
    return IngestResult(evidence=dict(body), result=dict(body), coverage_ports="gettgt")


acting.register(Acting(
    kind="gettgt",
    tool="impacket",
    mode="gettgt",
    coverage_check="gettgt",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: gettgt.GetTgtSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: gettgt.render_command(request),
    started_extra=lambda spec, request: {
        "argv": [gettgt.BINARY, *gettgt.build_argv(request, mask=True)],  # the account's secret masked
        "credential_id": spec.credential_id,
    },
    run=lambda runner, request: runner.run_gettgt(request),
    ingest=_gettgt_ingest,
))


def create_gettgt(
    engine,
    dc_ip: str,
    domain: str,
    username: str,
    credential_id: str,
    *,
    requested_by: str = "brain",
) -> Plan:
    """Ask for a ticket-granting ticket as a plan: with an account's hash or key held in the depot,
    getTGT.py obtains the ticket, which goes to the depot. The DC's address is the policy target.
    The account's secret is revealed only at run time. A read-class action: it changes nothing
    anywhere. A free function to keep tool wiring off the engine file."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "gettgt" not in engine.playbooks:
        raise PlaybookError("the gettgt playbook is not available")
    try:
        spec = gettgt.GetTgtSpec(dc_ip=dc_ip, domain=domain, username=username, credential_id=credential_id)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc

    action_class = spec.action_class()
    scope = engine._scope()
    try:
        part = scope.partition(spec.dc_ip, action_class)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    allowed = part.networks(Verdict.allow) + part.networks(Verdict.ask)

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow a ticket request against {spec.dc_ip}."

    step = StepState(
        id="gettgt", title="Ask for a ticket-granting ticket (getTGT.py)", tool="impacket",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("gettgt", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="gettgt",
        title=f"Ticket-granting ticket: {spec.username}@{spec.domain} via {spec.dc_ip}",
        kind="gettgt",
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
            "plan": plan.id, "playbook": "gettgt", "kind": "gettgt",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "domain": spec.domain, "username": spec.username, "credential_id": credential_id,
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
