"""The remote-command-execution acting config, registered from its own module.

Credentialed lateral movement: run ONE operator-supplied command on a host with recovered creds, via
an impacket example (psexec/smbexec/wmiexec/atexec/dcomexec) or NetExec (nxc smb/wmi/winrm -x). The
command reaches the tool as a single argv element (or one stdin line for smbexec), never a host-side
shell string -- the structural guard lives in the tool module. action_class is intrusive, so it is
gated like DCSync/Kerberoast: operator approval, or a standing intrusive mandate.

HYGIENE, structural here:
  * The command's stdout is DATA. It may hold a secret incidentally (whoami /all, a config dump), so it
    is NEVER placed in the evidence log. The FULL stdout is written only to the engagement-local
    artifact (raw_dir), the same place DCSync writes its account names.
  * The IngestResult the engine logs (evidence) carries the method, host, pwn state and the output
    length ONLY -- never the stdout. The GUI result carries a bounded stdout sample for triage.
  * No depot write: command output is not loot by itself (the operator lifts anything worth keeping
    into the depot deliberately). Same mask-assert on the login as every config (enforced by
    _run_acting): the login secret is revealed only at run time and starred in the logged command.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import ActionClass, Verdict
from ..tools import nmap, remote_exec
from . import acting
from .acting import Acting, IngestResult

STDOUT_SAMPLE = 4000  # the GUI result carries a bounded stdout sample; the artifact holds all of it


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _remote_exec_ingest(engine, plan, step, raw) -> IngestResult:
    """The only place the command output is handled. The FULL stdout goes to the engagement-local
    artifact; the evidence log gets method/host/pwn/length only (never the stdout); the GUI gets a
    bounded sample. No depot write."""
    raw = raw or {}
    method = raw.get("method", step.acting.get("method", ""))
    host = raw.get("host", step.acting.get("host", ""))
    stdout = raw.get("stdout") or ""
    pwned = bool(raw.get("pwned"))
    succeeded = bool(raw.get("succeeded"))

    # FULL stdout ONLY to the artifact (engagement-local). It may hold a secret incidentally, so it
    # never reaches the evidence log below.
    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / f"{step.id}.txt").write_text(
        f"remote exec: {method} on {host} (pwned={pwned}, succeeded={succeeded})\n"
        f"command: {step.acting.get('command', '')}\n"
        f"--- stdout ---\n{stdout}\n",
        encoding="utf-8",
    )

    return IngestResult(
        evidence={"method": method, "host": host, "pwned": pwned, "succeeded": succeeded,
                  "output_bytes": len(stdout)},
        result={"method": method, "host": host, "pwned": pwned, "succeeded": succeeded,
                "stdout": stdout[:STDOUT_SAMPLE]},
        coverage_ports=f"exec:{method}",
    )


acting.register(Acting(
    kind="remote_exec",
    tool="impacket",
    mode="remote_exec",
    coverage_check="remote_exec",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: remote_exec.RemoteExecSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: remote_exec.render_command(request),
    started_extra=lambda spec, request: {
        "argv": remote_exec.build_argv(request, mask=True),  # login masked
        "credential_id": spec.credential_id, "ticket_id": spec.ticket_id,
        "method": spec.method.value,
        "host": spec.host,
    },
    run=lambda runner, request: runner.run_remote_exec(request),
    ingest=_remote_exec_ingest,
))


def create_remote_exec(
    engine,
    host: str,
    domain: str | None,
    username: str,
    credential_id: str | None,
    method: str,
    command: str,
    *,
    shell: str = "cmd",
    local_auth: bool = False,
    nxc_exec_method: str | None = None,
    ticket_id: str | None = None,
    dc_ip: str | None = None,
    hostname: str | None = None,
    requested_by: str = "brain",
) -> Plan:
    """Credentialed remote command execution as a plan: run one command on a host with a recovered
    login, or with a Kerberos ticket the depot holds (ticket_id: pass-the-ticket, which also needs
    the domain controller's address and the host's DNS name). The host is the policy target. The
    login or the ticket is revealed only at run time, never written to the plan or the log; the
    command output goes only to the engagement-local artifact, never the evidence log. Intrusive;
    operator-initiated. A free function (not an engine method) to keep tool wiring off the engine
    file."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "remote_exec" not in engine.playbooks:
        raise PlaybookError("the remote_exec playbook is not available")
    if bool(credential_id) == bool(ticket_id):
        raise PlaybookError("remote_exec needs exactly one of: credential_id (a depot login), ticket_id (a Kerberos ticket)")
    try:
        spec = remote_exec.RemoteExecSpec(
            method=method, host=host, username=username, domain=domain, local_auth=local_auth,
            command=command, shell=shell, nxc_exec_method=nxc_exec_method,
            credential_id=credential_id, ticket_id=ticket_id, dc_ip=dc_ip, hostname=hostname,
        )
    except ValueError as exc:
        raise PlaybookError(str(exc).replace("Value error, ", "")) from exc

    action_class = spec.action_class()
    target = spec.host
    scope = engine._scope()
    try:
        part = scope.partition(target, action_class)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    parts = [part]
    allowed = part.networks(Verdict.allow) + part.networks(Verdict.ask)

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow remote exec against {target}."
    if status is PlanStatus.pending_approval and spec.dc_ip:
        try:
            dc_part = scope.partition(spec.dc_ip, ActionClass.auth_traverse)
        except ValueError as exc:
            raise PlaybookError(str(exc)) from exc
        parts.append(dc_part)
        if not (dc_part.networks(Verdict.allow) + dc_part.networks(Verdict.ask)):
            allowed = []
            status, note = (
                PlanStatus.blocked,
                f"The scope policy does not allow Kerberos auth to {spec.dc_ip}.",
            )

    step = StepState(
        id="remote_exec", title=f"Remote exec ({spec.method.value})", tool="impacket",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("remote_exec", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="remote_exec",
        title=f"Remote exec: {spec.method.value} on {target}",
        kind="remote_exec",
        action_class=action_class,
        transport=Transport.execute,
        profile=nmap.Profile.careful,
        requested_targets=[part.target],
        targets=[str(n) for n in allowed],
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
            "plan": plan.id, "playbook": "remote_exec", "kind": "remote_exec",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "domain": spec.domain, "username": spec.username, "credential_id": credential_id,
            "ticket_id": ticket_id, "dc_ip": spec.dc_ip, "hostname": spec.hostname,
            "method": spec.method.value, "host": spec.host,
            "action_class": action_class.value, "status": status.value,
            "scope": [p.model_dump(mode="json") for p in parts],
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
