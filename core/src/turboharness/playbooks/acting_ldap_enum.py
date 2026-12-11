"""The LDAP-recon acting config (read-only `nxc ldap -M <module>`), registered from its own module.

Authenticated directory enumeration: one NetExec ldap module against the DC reads a slice of the
directory (object DACLs, LAPS passwords and gMSA keys the account may read, the MachineAccountQuota, sites and
subnets, group memberships, user descriptions, key-credential listings). action_class is
auth_traverse -- a read, the same class as `certipy find` -- so it is gated like the other reads.

HYGIENE, structural here:
  * Three modules surface SECRETS -- `laps` recovers cleartext LAPS passwords, `gmsa` the NT hash
    and AES keys of managed service accounts, and the description modules read fields that "may
    contain a password". Those values reach the depot ONLY inside _ldap_enum_ingest (encrypted
    store). LAPS passwords land as `password` loot, gMSA as `hash` (nt) and `key` loot, descriptions
    as `other` loot (they are not proven credentials, but may hide one), all with a note.
  * The artifact on disk and the IngestResult the engine logs carry METADATA ONLY -- the module, the
    counts, account/computer names, SIDs, the MAQ value, sites, group names -- never a recovered
    value. The raw runner output never reaches the evidence log.
Same mask-assert on the login as every other config (enforced by _run_acting).
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import ldap_enum, nmap
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _ldap_enum_ingest(engine, plan, step, raw) -> IngestResult:
    """The only place recovered LDAP secrets are handled. LAPS passwords and descriptions go to the
    depot (encrypted); the artifact + IngestResult get the module name, counts and names only."""
    found_on = plan.targets[0] if plan.targets else step.acting.get("dc_ip", "")
    domain = step.acting.get("domain", "")
    module = raw.get("module", "")
    metadata = raw.get("metadata", {})
    secrets = raw.get("secrets", [])

    stored = 0
    for s in secrets:
        if s.get("kind") == "laps" and s.get("password"):
            engine.depot.add_manual(
                "password", s["password"], account=s.get("user") or s.get("computer", ""),
                realm=domain, origin=f"ldap_enum:{plan.id}", tool="netexec", found_on=found_on,
                note=f"LAPS local-admin password for {s.get('computer', '')}",
            )
            stored += 1
        elif s.get("kind") == "gmsa":
            # the NT hash, then each AES key, as its own depot item: a tool logs in with one of them
            account = s.get("account", "")
            note = "gMSA account; the password may be read by: " + (", ".join(s.get("readers") or []) or "nobody listed")
            common = {"account": account, "realm": domain, "origin": f"ldap_enum:{plan.id}", "tool": "netexec",
                      "found_on": found_on, "note": note}
            if s.get("nt"):
                engine.depot.add_manual("hash", s["nt"], hash_type="nt", **common)
                stored += 1
            for name in ("aes128", "aes256"):
                if s.get(name):
                    engine.depot.add_manual("key", s[name], **{**common, "note": note + f"; {name}"})
                    stored += 1
        elif s.get("kind") == "description" and s.get("description"):
            engine.depot.add_manual(
                "other", s["description"], account=s.get("account", ""), realm=domain,
                origin=f"ldap_enum:{plan.id}", tool="netexec", found_on=found_on,
                note="AD object description (read-triage: may contain a password)",
            )
            stored += 1

    # METADATA ONLY to the artifact -- never a recovered value. The secrets are in the depot and
    # nowhere else on disk.
    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / f"{step.id}.json").write_text(
        json.dumps({"module": module, "metadata": metadata, "secrets_found": stored}, indent=2),
        encoding="utf-8",
    )
    count = metadata.get("count")
    return IngestResult(
        evidence={"module": module, "secrets_found": stored, "rows": count},
        result={"module": module, "metadata": metadata, "secrets_found": stored},
        coverage_ports=f"ldap:{module}",
    )


acting.register(Acting(
    kind="ldap_enum",
    tool="netexec",
    mode="ldap_enum",
    coverage_check="ldap_enum",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: ldap_enum.LdapEnumSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: ldap_enum.render_command(request),
    started_extra=lambda spec, request: {
        "argv": ldap_enum.build_argv(request, mask=True),  # login masked
        "credential_id": spec.credential_id,
        "module": spec.module.value,
    },
    run=lambda runner, request: runner.run_ldap_enum(request),
    ingest=_ldap_enum_ingest,
))


def create_ldap_enum(
    engine,
    dc_ip: str,
    domain: str,
    username: str,
    credential_id: str,
    module: str,
    *,
    target: str | None = None,
    principal: str | None = None,
    rights: str | None = None,
    filter: str | None = None,
    show_servers: bool = True,
    kdc_host: str | None = None,
    requested_by: str = "brain",
) -> Plan:
    """Read-only LDAP recon as a plan: with one domain credential, run a single NetExec ldap module
    against the DC to read a slice of the directory. The DC's address is the policy target. The login
    is revealed only at run time, never written to the plan or the log; any recovered LAPS password or
    description goes to the depot. A free function (not an engine method) to keep tool wiring off the
    engine file."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "ldap_enum" not in engine.playbooks:
        raise PlaybookError("the ldap_enum playbook is not available")
    try:
        spec = ldap_enum.LdapEnumSpec(
            domain=domain, username=username, dc_ip=dc_ip, credential_id=credential_id,
            module=module, target=target, principal=principal, rights=rights, filter=filter,
            show_servers=show_servers, kdc_host=kdc_host,
        )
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
        status, note = PlanStatus.blocked, f"The scope policy does not allow LDAP recon against {dc}."

    step = StepState(
        id="ldap_enum", title=f"LDAP recon ({spec.module.value})", tool="netexec",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("ldap_enum", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="ldap_enum",
        title=f"LDAP recon: {spec.module.value} on {dc}",
        kind="ldap_enum",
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
            "plan": plan.id, "playbook": "ldap_enum", "kind": "ldap_enum",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "domain": spec.domain, "username": spec.username, "credential_id": credential_id,
            "module": spec.module.value, "target": spec.target,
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
