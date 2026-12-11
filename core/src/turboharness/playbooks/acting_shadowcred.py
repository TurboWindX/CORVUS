"""The Shadow Credentials acting config (standalone, with credentials), registered from its module.

With write rights over a target's msDS-KeyCredentialLink, NetExec adds a Key Credential, certipy auth
turns the resulting PFX into the target's NT hash (PKINIT + UnPAC-the-hash; certipy's TGT ccache is
shredded with the workspace, so only the unencrypted PFX and the NT hash reach the depot), and NetExec
then removes exactly the key we added -- all in one runner job. An AD WRITE, reverted in-run; the
credentialed twin of the relay's shadow-credential scenario.

HYGIENE, structural here (identical to the ADCS AD-write tier):
  * The PFX reaches the depot as a certificate, the recovered NT hash as an `nt` hash, ONLY inside
    _shadowcred_ingest (encrypted store).
  * The artifact on disk and the IngestResult the engine logs carry METADATA ONLY -- the target, the
    added DeviceID, whether a cert/hash resulted, and the revert state. Never the PFX, never the hash.
  * The write is paired with its exact inverse (remove the added DeviceID). A FAILED auto-revert is
    LOUD: the open ChangeRecord and the masked manual command are surfaced on the plan note and the
    evidence, so the operator removes the key by hand -- never a silently-left Key Credential.
Same mask-assert on the login as every other config (enforced by _run_acting).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import nmap, shadowcred
from . import acting
from .acting import Acting, IngestResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _shadowcred_ingest(engine, plan, step, sc) -> IngestResult:
    """The only place the PFX and the recovered NT hash are handled (-> depot, encrypted). The
    artifact + IngestResult get METADATA only. A failed auto-revert is surfaced loudly."""
    sc = sc or {}
    spec = step.acting
    target = sc.get("target") or spec.get("target", "")
    dc = plan.targets[0] if plan.targets else spec.get("dc_ip", "")
    origin = f"shadowcred:{plan.id}"

    has_cert = bool(sc.get("pfx_b64"))
    if has_cert:
        engine.depot.add_manual(
            "certificate", sc["pfx_b64"], account=target, origin=origin, tool="netexec",
            note=f"PFX from a shadow credential added on {target}",
        )
    has_hash = bool(sc.get("nt_hash"))
    if has_hash:
        engine.depot.add_manual(
            "hash", sc["nt_hash"], account=sc.get("upn") or target, realm=spec.get("domain", ""),
            hash_type="nt", origin=origin, tool="certipy", found_on=dc,
        )

    change = sc.get("change") or {}
    device_id = sc.get("device_id") or change.get("value", "")
    reverted = bool(sc.get("reverted"))
    revert_failed = bool(sc.get("revert_failed"))
    manual = sc.get("manual_revert") or change.get("revert_hint") or ""

    # METADATA ONLY to the artifact. The PFX and the NT hash are in the depot and nowhere else.
    raw = engine.raw_dir / plan.id
    raw.mkdir(parents=True, exist_ok=True)
    (raw / f"{step.id}.txt").write_text(
        f"Shadow Credentials (standalone) on {target}\n"
        f"write: {change.get('kind', 'msDS-KeyCredentialLink')} device {device_id}\n"
        f"added: {'yes' if sc.get('added') else 'NO'}\n"
        f"minted PFX: {'yes (in depot)' if has_cert else 'no'}\n"
        f"authenticated -> NT hash: {'yes (in depot)' if has_hash else 'no'}\n"
        f"key credential reverted: {'yes' if reverted else 'NO -- STILL OPEN'}\n"
        + (f"MANUAL REVERT REQUIRED: {manual}\n" if revert_failed else ""),
        encoding="utf-8",
    )

    if revert_failed:
        warn = (f"WARNING: the shadow credential on {target} (device {device_id}) was NOT removed "
                f"automatically -- the Key Credential is still present. Remove it by hand: {manual}")
        plan.note = (getattr(plan, "note", "") + " | " + warn).strip(" |")

    body = {
        "target": target, "device_id": device_id,
        "minted": has_cert, "authenticated": bool(sc.get("authenticated")) and has_hash,
        "cert_stored": has_cert, "hash_stored": has_hash,
        "change_kind": change.get("kind", ""), "change_object": change.get("object", ""),
        "reverted": reverted, "revert_failed": revert_failed,
        "manual_revert": manual if revert_failed else "",  # masked command; logged only when needed
    }
    return IngestResult(evidence=dict(body), result=dict(body), coverage_ports="shadowcred")


acting.register(Acting(
    kind="shadowcred",
    tool="netexec",
    mode="shadowcred",
    coverage_check="shadowcred",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: shadowcred.ShadowCredSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: shadowcred.render_command(request),
    started_extra=lambda spec, request: {
        "argv": shadowcred.build_add_argv(request, mask=True),  # the WRITE argv, login masked
        "credential_id": spec.credential_id,
        "target": spec.target,
    },
    run=lambda runner, request: runner.run_shadowcred(request),
    ingest=_shadowcred_ingest,
))


def create_shadowcred(
    engine,
    dc_ip: str,
    domain: str,
    username: str,
    credential_id: str,
    target: str,
    *,
    authenticate: bool = True,
    requested_by: str = "brain",
) -> Plan:
    """Standalone Shadow Credentials as a plan: add a Key Credential on the target, authenticate the
    resulting PFX to recover the target's NT hash, then remove exactly the key added -- one job.
    The DC's address is the policy target. The login is revealed only at run time, never written to
    the plan or the log; only the unencrypted PFX and NT hash reach the depot (the TGT ccache is
    shredded with the workspace). Intrusive (an AD write); scope, the autonomy ceiling and operator
    approval gate it. A free function to keep tool wiring off the engine file."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "shadowcred" not in engine.playbooks:
        raise PlaybookError("the shadowcred playbook is not available")
    try:
        spec = shadowcred.ShadowCredSpec(
            domain=domain, username=username, dc_ip=dc_ip, credential_id=credential_id,
            target=target, authenticate=authenticate,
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
        status, note = PlanStatus.blocked, f"The scope policy does not allow a shadow-credential write against {dc}."

    step = StepState(
        id="shadowcred", title=f"Shadow Credentials on {spec.target}", tool="netexec",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("shadowcred", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="shadowcred",
        title=f"Shadow Credentials: {spec.target} via {dc}",
        kind="shadowcred",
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
            "plan": plan.id, "playbook": "shadowcred", "kind": "shadowcred",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "domain": spec.domain, "username": spec.username, "credential_id": credential_id,
            "target": spec.target, "authenticate": spec.authenticate,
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
