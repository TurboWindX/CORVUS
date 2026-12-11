"""The coercion acting config (NetExec coerce_plus on its own), registered from its own module.

Make a host authenticate toward a host of ours. The relay session already does this to drive a
victim into its own listener; this plan does it toward any address in scope, which is what the
unconstrained-delegation route needs: a domain controller is made to authenticate to the computer
that delegates without constraint, and that computer caches the controller's ticket in memory, where
`lsass` finds it (The Hacker Recipes, kerberos/delegations/unconstrained: "From the compromised
computer").

The request, the argument vector and the parser are the relay's own (`tools/relay.py`): one
implementation of coerce_plus, gated twice. HYGIENE: a coercion produces no secret; the job result is
metadata (which methods the victim was open to, how many succeeded). The login that triggers it is
masked in every logged command, as everywhere (enforced by _run_acting).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import nmap, relay
from . import acting
from .acting import Acting, IngestResult

_WORD = __import__("re").compile(r"^[A-Za-z]+$")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _coerce_ingest(engine, plan, step, raw) -> IngestResult:
    """Metadata only: the victim, the listener, the method, and what the tool said worked. The tool's
    own lines about the target stay out of the result; a method name is kept only if it is a word."""
    raw = raw or {}
    spec = step.acting
    vulnerable = sorted({w for w in (raw.get("vulnerable") or []) if isinstance(w, str) and _WORD.match(w)})
    exploited = sum(1 for e in (raw.get("exploited") or []) if isinstance(e, str) and e.strip())
    body = {
        "victim": spec.get("victim", ""), "listener": spec.get("listener_ip", ""),
        "method": spec.get("method", ""), "sent": bool(raw.get("sent")),
        "vulnerable": vulnerable, "exploited": exploited,
    }
    return IngestResult(evidence=dict(body), result=dict(body), coverage_ports="coerce")


acting.register(Acting(
    kind="coerce",
    tool="netexec",
    mode="coerce",
    coverage_check="coerce",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: relay.CoerceSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: relay.render_coerce_command(request),
    started_extra=lambda spec, request: {
        "argv": relay.build_coerce_argv(request, mask=True),  # login masked
        "credential_id": spec.credential_id,
        "victim": spec.victim,
        "listener": spec.listener_ip,
    },
    run=lambda runner, request: runner.run_coerce(request),
    ingest=_coerce_ingest,
))


def create_coerce(
    engine,
    victim: str,
    listener_ip: str,
    domain: str,
    username: str,
    credential_id: str,
    *,
    method: str = "All",
    requested_by: str = "brain",
) -> Plan:
    """An authentication coercion as a plan: make `victim` authenticate toward `listener_ip` with one
    NetExec coerce_plus method, logged in as a held account. The victim is the host that is contacted
    (the policy target); the listener is where it is made to talk, so it has to be in scope too. The
    login is revealed only at run time. Intrusive. A free function to keep tool wiring off the engine
    file."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "coerce" not in engine.playbooks:
        raise PlaybookError("the coerce playbook is not available")
    try:
        spec = relay.CoerceSpec(
            victim=victim, listener_ip=listener_ip, method=method, domain=domain,
            username=username, credential_id=credential_id,
        )
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc

    action_class = spec.action_class()
    scope = engine._scope()
    parts, blocked = [], []
    for what, address in (("the victim", spec.victim), ("the listener", spec.listener_ip)):
        try:
            part = scope.partition(address, action_class)
        except ValueError as exc:
            raise PlaybookError(str(exc)) from exc
        parts.append(part)
        if not (part.networks(Verdict.allow) + part.networks(Verdict.ask)):
            blocked.append(("against the victim " if what == "the victim" else "toward the listener ") + address)

    status, note = PlanStatus.pending_approval, ""
    if blocked:
        status, note = PlanStatus.blocked, "The scope policy does not allow a coercion " + " and ".join(blocked) + "."
    allowed = sorted({str(n) for part in parts for n in part.networks(Verdict.allow) + part.networks(Verdict.ask)})

    step = StepState(
        id="coerce", title=f"Coerce {spec.victim} toward {spec.listener_ip} ({spec.method.value})",
        tool="netexec", targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("coerce", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="coerce",
        title=f"Coercion: {spec.victim} toward {spec.listener_ip}",
        kind="coerce",
        action_class=action_class,
        transport=Transport.execute,
        profile=nmap.Profile.careful,
        requested_targets=[parts[0].target],
        targets=allowed,
        scope=parts,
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
            "plan": plan.id, "playbook": "coerce", "kind": "coerce",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "domain": spec.domain, "username": spec.username, "credential_id": credential_id,
            "victim": spec.victim, "listener": spec.listener_ip, "method": spec.method.value,
            "action_class": action_class.value, "status": status.value,
            "scope": [part.model_dump(mode="json") for part in parts],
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
