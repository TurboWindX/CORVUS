"""The MSSQL acting config (NetExec mssql modules), registered from its own module.

SQL Server in an Active Directory domain: what a login is on the instance, the linked servers it
reaches, and -- where a route needs it -- sysadmin, xp_cmdshell and commands on the server or on a
linked one. The operations and what each one really runs are in `tools/mssql.py`, read off the
installed NetExec.

HYGIENE, structural here:
  * No secret is recovered. What a command printed is the TARGET's text: the full output goes to
    the engagement-local artifact, the evidence log gets its length only, and the GUI gets a
    bounded sample -- exactly as remote_exec does it.
  * The coercion (operation coerce) makes the server's service account authenticate toward a
    listener of ours: it produces nothing here either. What that authentication is worth is the
    listener's business (a relay session started first). The listener is a second address of the
    plan, in scope or the plan is blocked, as the standalone coercion's is.
  * The three writes that stay (privesc, enable_cmdshell, link_enable_cmdshell) are said on the
    plan: they are a role granted and a server option switched, and the plan names what undoes them.
Same mask-assert on the login as every other config (enforced by _run_acting).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import mssql, nmap
from . import acting
from .acting import Acting, IngestResult

TITLES = {
    mssql.Operation.logins: "SQL Server logins", mssql.Operation.links: "SQL Server linked servers",
    mssql.Operation.priv: "SQL Server privileges", mssql.Operation.privesc: "SQL Server: make the login sysadmin",
    mssql.Operation.rollback: "SQL Server: take the sysadmin role back off",
    mssql.Operation.enable_cmdshell: "SQL Server: switch xp_cmdshell on",
    mssql.Operation.disable_cmdshell: "SQL Server: switch xp_cmdshell off",
    mssql.Operation.exec: "Command on the SQL Server (xp_cmdshell)",
    mssql.Operation.link_enable_cmdshell: "Linked server: switch xp_cmdshell on",
    mssql.Operation.link_disable_cmdshell: "Linked server: switch xp_cmdshell off",
    mssql.Operation.link_exec: "Command on a linked server (xp_cmdshell)",
    mssql.Operation.coerce: "SQL Server: make its service account authenticate to a listener",
}

# the operations with a second address that has to be in scope: what it is, and where it is on the spec
_SECOND_ADDRESS = {mssql.Operation.coerce: ("the listener", "listener_ip")}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _mssql_ingest(engine, plan, step, raw) -> IngestResult:
    """What the run left. A command's output is the target's text: the artifact keeps all of it, the
    evidence log none of it. A write that stays is said on the plan."""
    raw = raw or {}
    spec = step.acting
    op = spec.get("operation", "")
    host = spec.get("host", "")
    body: dict = {k: v for k, v in raw.items() if k != "output"}
    result: dict = dict(body)
    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)
    lines = [f"MSSQL {op} on {host} (as {spec.get('username', '')})"]
    if raw.get("output"):
        # FULL output ONLY to the artifact (engagement-local): it may hold a secret incidentally.
        # The evidence log gets its length; the GUI gets a bounded sample.
        lines += ["--- output ---", str(raw["output"])]
        body["output_bytes"] = len(str(raw["output"]))
        result.update(output=str(raw["output"])[:mssql.OUTPUT_SAMPLE], output_bytes=body["output_bytes"])
    (raw_dir / f"{step.id}.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    undone_by = {"privesc": "rollback", "enable_cmdshell": "disable_cmdshell",
                 "link_enable_cmdshell": "link_disable_cmdshell"}
    ok = not raw.get("error")
    if op in undone_by and ok:
        what = {"privesc": f"the login {spec.get('username', '')} was made a sysadmin of {host}",
                "enable_cmdshell": f"xp_cmdshell was switched on at {host}",
                "link_enable_cmdshell": f"xp_cmdshell was switched on at the linked server "
                                        f"{spec.get('linked_server', '')} (through {host})"}[op]
        plan.note = ((getattr(plan, "note", "") + " | ").strip(" |") +
                     f"Changed, and left so on purpose: {what}. Take it back off once it has been "
                     f"used: mssql with operation {undone_by[op]}, the same arguments.")
        body["left_so"] = True
        result["left_so"] = True
    return IngestResult(evidence=body, result=result, coverage_ports=f"mssql:{op}")


acting.register(Acting(
    kind="mssql",
    tool="netexec",
    mode="mssql",
    coverage_check="mssql",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: mssql.MssqlSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: mssql.render_command(request),
    started_extra=lambda spec, request: {
        "argv": mssql.build_argv(request, mask=True),  # login masked; the command shown as it is
        "credential_id": spec.credential_id,
        "operation": spec.operation.value,
        "listener": spec.listener_ip or "",
    },
    run=lambda runner, request: runner.run_mssql(request),
    ingest=_mssql_ingest,
))


def create_mssql(
    engine,
    operation: str,
    host: str,
    username: str,
    credential_id: str,
    *,
    port: int = 1433,
    domain: str | None = None,
    local_auth: bool = False,
    kdc_host: str | None = None,
    linked_server: str | None = None,
    command: str | None = None,
    listener_ip: str | None = None,
    requested_by: str = "brain",
) -> Plan:
    """A SQL Server operation as a plan. The SQL Server host is the policy target; a coercion has a
    second one, the listener the server is made to talk to. The login is revealed only at run time,
    never written to the plan or the log. The three read operations are auth_traverse; everything
    else is intrusive. A free function to keep tool wiring off the engine file."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "mssql" not in engine.playbooks:
        raise PlaybookError("the mssql playbook is not available")
    try:
        spec = mssql.MssqlSpec(
            operation=operation, host=host, username=username, credential_id=credential_id, port=port,
            domain=domain, local_auth=local_auth, kdc_host=kdc_host, linked_server=linked_server,
            command=command, listener_ip=listener_ip,
        )
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc

    action_class = spec.action_class()
    scope = engine._scope()
    try:
        part = scope.partition(spec.host, action_class)
        # a coercion's listener: the server is made to talk to it, so it is in scope or the plan is blocked
        second = (_SECOND_ADDRESS[spec.operation] if spec.operation in _SECOND_ADDRESS else None)
        other = (scope.partition(getattr(spec, second[1]), action_class)
                 if second else None)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    allowed = part.networks(Verdict.allow) + part.networks(Verdict.ask)

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow that against {spec.host}."
    elif other is not None and not (other.networks(Verdict.allow) + other.networks(Verdict.ask)):
        status, note = PlanStatus.blocked, (
            f"The scope policy does not allow pointing the server at the listener {spec.listener_ip}.")

    step = StepState(
        id="mssql", title=TITLES.get(spec.operation, spec.operation.value), tool="netexec",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("mssql", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="mssql",
        title=f"{TITLES.get(spec.operation, spec.operation.value)} on {spec.host}",
        kind="mssql",
        action_class=action_class,
        transport=Transport.execute,
        profile=nmap.Profile.careful,
        requested_targets=[part.target] + ([other.target] if other is not None else []),
        targets=allowed + ([str(n) for n in other.networks(Verdict.allow) + other.networks(Verdict.ask)]
                           if other is not None else []),
        scope=[part] + ([other] if other is not None else []),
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
            "plan": plan.id, "playbook": "mssql", "kind": "mssql",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "username": spec.username, "credential_id": credential_id, "host": spec.host,
            "operation": spec.operation.value, "linked_server": spec.linked_server,
            "listener": spec.listener_ip,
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
