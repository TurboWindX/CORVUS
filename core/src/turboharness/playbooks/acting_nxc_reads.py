"""The nxc_reads acting config (read-only NetExec pre2k / webdav / timeroast), registered from its
own module.

Three cheap reads:
  * pre2k      (nxc ldap -M pre2k)      pre-created computer accounts + TGT check (secrets -> depot)
  * webdav     (nxc smb  -M webdav)     whether WebClient runs on the host (metadata only)
  * timeroast  (nxc smb  -M timeroast)  SNTP-MS hashes of computer/trust accounts (secrets -> depot)

HYGIENE, structural here:
  * pre2k passwords / .ccache TGTs and timeroast `$sntp-ms$` hashes reach the depot ONLY inside
    _nxc_reads_ingest (encrypted store).
  * The artifact on disk and the IngestResult the engine logs carry METADATA ONLY (module name,
    account names, RIDs, counts, enabled flag) -- never a password, ticket or hash.
Same mask-assert on the login as every other config (enforced by _run_acting).
"""

from __future__ import annotations

import ipaddress
import json
import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import ActionClass, Verdict
from ..tools import nmap, nxc_reads
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _nxc_reads_ingest(engine, plan, step, raw) -> IngestResult:
    """The only place recovered pre2k passwords/tickets and timeroast hashes are handled (-> depot,
    encrypted). The artifact and IngestResult get metadata only."""
    raw = raw or {}
    found_on = plan.targets[0] if plan.targets else step.acting.get("host", "")
    domain = step.acting.get("domain") or ""
    module = raw.get("module") or step.acting.get("module", "")
    metadata = raw.get("metadata") or {}
    secrets = raw.get("secrets") or []
    origin = f"nxc_reads:{plan.id}"

    stored = 0
    for s in secrets:
        kind = s.get("kind")
        if kind == "pre2k_password" and s.get("password"):
            engine.depot.add_manual(
                "password", s["password"], account=s.get("account", ""),
                realm=s.get("realm") or domain, origin=origin, tool="netexec", found_on=found_on,
                note="pre-Windows 2000 computer password confirmed by TGT in pre2k run",
            )
            stored += 1
        elif kind == "ticket" and s.get("ticket_b64"):
            engine.depot.add_manual(
                "ticket", s["ticket_b64"], account=s.get("account", ""),
                realm=s.get("realm") or domain, origin=origin, tool="netexec", found_on=found_on,
                # not the file's name: pre2k names it after the account, and the account's
                # lower-cased name IS the password this run just confirmed
                label="pre2k.ccache",
                note="Kerberos TGT obtained by NetExec pre2k module",
            )
            stored += 1
        elif kind == "timeroast" and s.get("hash"):
            engine.depot.add_manual(
                "hash", s["hash"], account=s.get("account") or f"RID-{s.get('rid', '')}",
                realm=domain, hash_type="sntp_ms", origin=origin, tool="netexec", found_on=found_on,
                note="SNTP-MS timeroast hash (hashcat >= 7.0 mode 31300 --username)",
            )
            stored += 1
        elif kind == "winlogon_password" and s.get("password"):
            engine.depot.add_manual(
                "password", s["password"], account=s.get("account", ""),
                realm=s.get("realm") or domain, origin=origin, tool="netexec", found_on=found_on,
                note="autologon password from the host's Winlogon key (untested as a login)",
            )
            stored += 1

    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / f"{step.id}.json").write_text(
        json.dumps({"module": module, "metadata": metadata, "secrets_found": stored}, indent=2),
        encoding="utf-8",
    )
    return IngestResult(
        evidence={"module": module, "secrets_found": stored, "rows": metadata.get("count")},
        result={"module": module, "metadata": metadata, "secrets_found": stored},
        coverage_ports=f"nxc_reads:{module}",
    )


acting.register(Acting(
    kind="nxc_reads",
    tool="netexec",
    mode="nxc_reads",
    coverage_check="nxc_reads",
    reveal=True,  # reveals only when credential_id is named; null-session runs reveal nothing
    needs_directory=False,
    spec_of=lambda step: nxc_reads.NxcReadSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: nxc_reads.render_command(request),
    started_extra=lambda spec, request: {
        "argv": nxc_reads.build_argv(request, mask=True),
        "credential_id": spec.credential_id,
        "module": spec.module.value,
        "host": spec.host,
    },
    run=lambda runner, request: runner.run_nxc_reads(request),
    ingest=_nxc_reads_ingest,
))


def create_nxc_reads(
    engine,
    host: str,
    module: str,
    *,
    domain: str | None = None,
    username: str = "",
    credential_id: str | None = None,
    local_auth: bool = False,
    kdc_host: str | None = None,
    all_computers: bool = False,
    reach_host: str | None = None,
    requested_by: str = "brain",
) -> Plan:
    """One read-only NetExec check (pre2k, webdav, or timeroast) as a plan. `host` is the target IP
    (policy target). Runs authenticated (credential_id revealed at run time) or as a null session
    (omit username and credential_id). Recovered pre2k credentials/TGTs and timeroast hashes go to
    the depot only."""
    from .engine import PlaybookError

    if "nxc_reads" not in engine.playbooks:
        raise PlaybookError("the nxc_reads playbook is not available")
    try:
        spec = nxc_reads.NxcReadSpec(
            host=host, module=module, domain=domain, username=username,
            credential_id=credential_id, local_auth=local_auth, kdc_host=kdc_host,
            all_computers=all_computers, reach_host=reach_host,
        )
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc

    action_class = spec.action_class()
    scope = engine._scope()
    try:
        part = scope.partition(spec.host, action_class)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    parts = [part]
    allowed = part.networks(Verdict.allow) + part.networks(Verdict.ask)

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow {spec.module.value} against {spec.host}."
    if status is PlanStatus.pending_approval and spec.kdc_host:
        is_kdc_ip = False
        try:
            ipaddress.ip_address(spec.kdc_host)
            is_kdc_ip = True
        except ValueError:
            pass
        if is_kdc_ip:
            try:
                kdc_part = scope.partition(spec.kdc_host, ActionClass.auth_traverse)
            except ValueError as exc:
                raise PlaybookError(str(exc)) from exc
            parts.append(kdc_part)
            if not (kdc_part.networks(Verdict.allow) + kdc_part.networks(Verdict.ask)):
                allowed = []
                status, note = (
                    PlanStatus.blocked,
                    f"The scope policy does not allow Kerberos auth to {spec.kdc_host}.",
                )

    step = StepState(
        id="nxc_reads", title=f"NetExec read ({spec.module.value})", tool="netexec",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("nxc_reads", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="nxc_reads",
        title=f"NetExec read: {spec.module.value} on {spec.host}",
        kind="nxc_reads",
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
            "plan": plan.id, "playbook": "nxc_reads", "kind": "nxc_reads",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "host": spec.host, "module": spec.module.value, "domain": spec.domain,
            "username": spec.username, "credential_id": credential_id,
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
