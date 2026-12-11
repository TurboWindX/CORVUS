"""The DPAPI-dump acting config (NetExec `--dpapi` / `-M dpapi_hash`), registered from its own module.

Credentialed secret extraction: with a privileged login, pull DPAPI-protected secrets off a host --
`secrets` mode decrypts what the account can reach (browser logins, saved RDP/credentials, Wi-Fi,
machine secrets), `masterkey_hash` mode dumps crackable DPAPI masterkey hashes for offline cracking.
action_class is intrusive, gated like DCSync/Kerberoast. No AD write, so no revert.

HYGIENE, structural here:
  * Every recovered row is a SECRET. They reach the depot ONLY inside _dpapi_ingest (encrypted store),
    routed by kind: a decrypted credential -> `password` loot; a masterkey hash -> `hash` loot
    (hash_type "dpapimk", crackable); a recovered gMSA NT -> `hash` loot (hash_type "nt"); a DPAPI
    system key -> `key` loot.
  * The artifact on disk and the IngestResult the engine logs carry METADATA ONLY -- the mode, the
    per-kind counts, and the account/target names -- never a recovered secret or hash. The raw runner
    output never reaches the evidence log. Same mask-assert on the login (enforced by _run_acting).
"""

from __future__ import annotations

import json
import uuid
from collections import Counter
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import dpapi, nmap
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _dpapi_ingest(engine, plan, step, raw) -> IngestResult:
    """The only place the recovered DPAPI secrets are handled. Each row goes to the depot by kind
    (encrypted); the artifact + IngestResult get the mode, per-kind counts and names only."""
    found_on = plan.targets[0] if plan.targets else step.acting.get("host", "")
    domain = step.acting.get("domain", "") or ""
    mode = step.acting.get("mode", "")
    rows = raw if isinstance(raw, list) else []

    kinds: Counter = Counter()
    names, stored = [], 0
    for r in rows:
        kind = r.get("kind", "")
        kinds[kind] += 1
        if kind == "credential" and r.get("secret"):
            account = r.get("account", "")
            tag, tgt, win = r.get("tag", ""), r.get("target", ""), r.get("winuser", "")
            engine.depot.add_manual(
                "password", r["secret"], account=account, realm=domain,
                origin=f"dpapi:{plan.id}", tool="netexec", found_on=found_on,
                note=f"DPAPI {tag or 'secret'} for {win or account} ({tgt})".strip(),
            )
            stored += 1
            names.append(account or tgt)
        elif kind in ("cookie", "token", "secret", "variable"):
            # browser cookies and refresh tokens, SCCM task-sequence secrets and collection
            # variables. None of them is a login, and none was read before; all of them are loot.
            detail = {"cookie": (f"{r.get('account', '')}={r.get('secret', '')}", "token",
                                 r.get("account", ""), f"cookie {r.get('target', '')}",
                                 f"DPAPI {r.get('tag', '')} cookie for {r.get('winuser', '')}"),
                      "token": (r.get("token", ""), "token", r.get("service", ""), "Google refresh token",
                                f"DPAPI {r.get('tag', '')} refresh token for {r.get('winuser', '')}"),
                      "secret": (r.get("secret", ""), "other", "", r.get("tag", ""),
                                 f"SCCM {r.get('tag', '')} (DPAPI)"),
                      "variable": (r.get("value", ""), "other", r.get("name", ""), r.get("tag", ""),
                                   f"SCCM {r.get('tag', '')} {r.get('name', '')} (DPAPI)"),
                      }[kind]
            if detail[0]:
                value, depot_kind, name, label, note = detail
                engine.depot.add_manual(
                    depot_kind, value, account=name, realm=domain, label=label,
                    origin=f"dpapi:{plan.id}", tool="netexec", found_on=found_on, note=note,
                )
                stored += 1
                names.append(name or label)
        elif kind == "masterkey_hash" and r.get("hash"):
            # hash_type left empty: the depot's identify_hash reads the $DPAPImk$ row's CONTEXT and
            # sets dpapimk_ctx12 / dpapimk_ctx3 (hashcat 15300 / 15310), the way hashcat selects.
            engine.depot.add_manual(
                "hash", r["hash"], account=r.get("account", ""), realm=domain,
                origin=f"dpapi:{plan.id}", tool="netexec", found_on=found_on,
                note="DPAPI masterkey hash (crackable offline)",
            )
            stored += 1
            names.append(r.get("account", ""))
        elif kind == "gmsa_nt" and r.get("nt_hash"):
            engine.depot.add_manual(
                "hash", r["nt_hash"], account=r.get("account", ""), realm=domain, hash_type="nt",
                origin=f"dpapi:{plan.id}", tool="netexec", found_on=found_on,
                note="gMSA NT hash recovered via DPAPI",
            )
            stored += 1
            names.append(r.get("account", ""))
        elif kind == "dpapi_systemkey" and r.get("key"):
            engine.depot.add_manual(
                "key", r["key"], account=r.get("which", "system"), realm=domain,
                origin=f"dpapi:{plan.id}", tool="netexec", found_on=found_on,
                note=f"DPAPI {r.get('which', '')} system key",
            )
            stored += 1

    # METADATA ONLY to the artifact -- never a recovered secret. The secrets are in the depot and
    # nowhere else on disk.
    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / f"{step.id}.json").write_text(
        json.dumps({"mode": mode, "host": found_on, "kinds": dict(kinds), "names": names,
                    "secrets_found": stored}, indent=2),
        encoding="utf-8",
    )
    return IngestResult(
        evidence={"mode": mode, "host": found_on, "kinds": dict(kinds), "secrets_found": stored},
        result={"mode": mode, "host": found_on, "kinds": dict(kinds), "names": names,
                "secrets_found": stored},
        coverage_ports=f"dpapi:{mode}",
    )


acting.register(Acting(
    kind="dpapi",
    tool="netexec",
    mode="dpapi",
    coverage_check="dpapi",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: dpapi.DpapiSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: dpapi.render_command(request),
    started_extra=lambda spec, request: {
        "argv": dpapi.build_argv(request, mask=True),  # login masked
        "credential_id": spec.credential_id,
        "mode": spec.mode.value,
        "host": spec.host,
    },
    run=lambda runner, request: runner.run_dpapi(request),
    ingest=_dpapi_ingest,
))


def create_dpapi(
    engine,
    host: str,
    domain: str | None,
    username: str,
    credential_id: str,
    *,
    mode: str = "secrets",
    local_auth: bool = False,
    cookies: bool = False,
    nosystem: bool = False,
    requested_by: str = "brain",
) -> Plan:
    """DPAPI secret extraction as a plan: with one privileged login, pull DPAPI-protected secrets (or
    crackable masterkey hashes) off a host. The host is the policy target. The login is revealed only
    at run time, never written to the plan or the log; every recovered secret / hash goes to the depot.
    Intrusive; operator-initiated. A free function (not an engine method) to keep tool wiring off the
    engine file."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "dpapi" not in engine.playbooks:
        raise PlaybookError("the dpapi playbook is not available")
    try:
        spec = dpapi.DpapiSpec(
            host=host, username=username, domain=domain, local_auth=local_auth,
            mode=mode, cookies=cookies, nosystem=nosystem, credential_id=credential_id,
        )
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc

    action_class = spec.action_class()
    target = spec.host
    scope = engine._scope()
    try:
        part = scope.partition(target, action_class)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    allowed = part.networks(Verdict.allow) + part.networks(Verdict.ask)

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow a DPAPI dump against {target}."

    step = StepState(
        id="dpapi", title=f"DPAPI dump ({spec.mode.value})", tool="netexec",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("dpapi", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="dpapi",
        title=f"DPAPI dump: {spec.mode.value} on {target}",
        kind="dpapi",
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
            "plan": plan.id, "playbook": "dpapi", "kind": "dpapi",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "domain": spec.domain, "username": spec.username, "credential_id": credential_id,
            "mode": spec.mode.value, "host": spec.host,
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
