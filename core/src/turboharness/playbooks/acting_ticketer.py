"""Kerberos ticket forging (ticketer.py) acting config — golden/silver/trust and diamond/sapphire.

With a stolen signing key (krbtgt NT for golden, service-account key for silver, a trust key for
trust), forge a ticket and deposit the ccache in the depot as a `ticket` loot item. Those three are
offline: no network round-trip, and dc_ip is a policy-only field — it gates scope/egress but
ticketer.py never sends packets.

Diamond and sapphire are the request-based kinds (impacket -request): a valid account's real ticket
is asked of the KDC first (so dc_ip is also the -dc-ip the tool contacts), then its PAC is replaced
and re-signed with the signing key. Sapphire takes the PAC of a powerful account through
S4U2self+U2U (-impersonate) and needs both the NT hash and the AES key. Classified intrusive either
way (it creates usable credentials).

HYGIENE, structural:
  * The signing key(s) and, for diamond/sapphire, the requester's login (KEY MATERIAL INPUT) are
    revealed at run time, masked in every logged command, and passed verbatim only to exec — never
    on disk outside the subprocess argv.
  * The forged ccache (KEY MATERIAL OUTPUT) is read by the runner, base64-encoded, returned to the
    core for the depot, then SHREDDED from the workdir. Only the ticket name and kind reach the
    artifact and evidence log — never the ccache bytes or a secret.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import nmap, ticketer
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _ticketer_ingest(engine, plan, step, raw) -> IngestResult:
    """The only place the forged ccache is handled. It enters the depot as `ticket` loot (encrypted);
    the artifact + IngestResult get the kind, username and ccache name only."""
    kind = step.acting.get("kind", "")
    username = step.acting.get("username", "")
    domain = step.acting.get("domain", "")
    ccache_b64 = raw.get("ccache_b64") if isinstance(raw, dict) else None
    ccache_name = raw.get("ccache_name", "") if isinstance(raw, dict) else ""
    saved = False

    if ccache_b64:
        engine.depot.add_manual(
            "ticket", ccache_b64, account=username, realm=domain,
            origin=f"ticketer:{plan.id}", tool="ticketer.py",
            note=f"{kind} ticket forged for {username}",
        )
        saved = True

    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / f"{step.id}.json").write_text(
        json.dumps({"kind": kind, "username": username, "ccache_name": ccache_name,
                    "saved": saved}, indent=2),
        encoding="utf-8",
    )
    return IngestResult(
        evidence={"kind": kind, "username": username, "ccache_name": ccache_name, "saved": saved},
        result={"kind": kind, "username": username, "ccache_name": ccache_name, "saved": saved},
        coverage_ports=f"ticketer:{kind}",
    )


acting.register(Acting(
    kind="ticketer",
    tool="ticketer.py",
    mode="ticketer",
    coverage_check="ticketer",
    reveal=False,
    reveal_many=True,  # the online kinds name up to three items: the signing key(s) and the login
    needs_directory=False,
    spec_of=lambda step: ticketer.TicketerSpec(**step.acting),
    build_request=lambda spec, revealed: ticketer.from_depot(spec, revealed),
    masked_command=lambda request: ticketer.render_command(request),
    started_extra=lambda spec, request: {
        "argv": ticketer.build_argv(request, mask=True),
        "credential_id": spec.credential_id,
        "key_ids": list(spec.key_ids),
        "login_id": spec.login_id,
        "kind": spec.kind.value,
        "username": spec.username,
    },
    run=lambda runner, request: runner.run_ticketer(request),
    ingest=_ticketer_ingest,
))


def create_ticketer(
    engine,
    kind: str,
    domain: str,
    domain_sid: str,
    username: str,
    credential_id: str | None = None,
    *,
    key_ids: list[str] | None = None,
    login_id: str | None = None,
    auth_user: str | None = None,
    impersonate: str | None = None,
    spn: str | None = None,
    extra_sid: str | None = None,
    groups: list[str] | None = None,
    user_id: int | None = None,
    dc_ip: str | None = None,
    requested_by: str = "brain",
) -> Plan:
    """Forge a Kerberos ticket as a plan. Offline kinds (golden/silver/trust) name one signing-key
    item as credential_id. Diamond/sapphire name their signing key(s) as key_ids and the valid
    login they request a real ticket with as login_id; their dc_ip is also the controller contacted.
    Secrets are revealed at run time; the forged ccache goes to the depot. Intrusive;
    operator-initiated."""
    from .engine import PlaybookError

    if "ticketer" not in engine.playbooks:
        raise PlaybookError("the ticketer playbook is not available")
    try:
        spec = ticketer.TicketerSpec(
            kind=kind, domain=domain, domain_sid=domain_sid, username=username,
            credential_id=credential_id, key_ids=list(key_ids or []), login_id=login_id,
            auth_user=auth_user, impersonate=impersonate,
            spn=spn, extra_sid=extra_sid, groups=list(groups or []), user_id=user_id,
            dc_ip=dc_ip,
        )
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc

    action_class = spec.action_class()
    target = dc_ip or domain
    scope = engine._scope()
    try:
        part = scope.partition(target, action_class)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    allowed = part.networks(Verdict.allow) + part.networks(Verdict.ask)

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow ticket forging against {target}."

    step = StepState(
        id="ticketer", title=f"Forge {spec.kind.value} ticket for {username}", tool="ticketer.py",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("ticketer", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="ticketer",
        title=f"Forge {spec.kind.value} ticket: {username}@{domain}",
        kind="ticketer",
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
            "plan": plan.id, "playbook": "ticketer", "kind": "ticketer",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "domain": spec.domain, "username": spec.username, "credential_id": credential_id,
            "ticket_kind": spec.kind.value,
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
