"""The account-edit acting config (certipy account), registered from its own module.

Read an account's naming attributes over LDAP, create a computer account with a chosen DNS name and
SPNs, or change the SPNs, the DNS name or the sAMAccountName of an account the login may write to.
The actions and what each one really runs are in `tools/adaccount.py`, read off the installed
certipy. It is what two routes need: noPac (an owned computer account stripped of its SPNs and
renamed to a domain controller's name, then renamed back) and Certifried (a machine account whose
dNSHostName is the controller's).

HYGIENE, structural here:
  * No secret is recovered from the domain. A computer account that `create` makes gets a password
    the RUNNER makes: it is never on a plan, and reaches the depot ONLY in _ad_account_ingest. The
    artifact, the evidence log and the result carry the account's name and the outcome.
  * The three writes stay: the plan says so and carries the masked command that puts the account
    back (what a `read` found before the change). A rename is the one to undo first of all: while
    it lasts, an object of the login's answers to the controller's name.
  * Same mask-assert on the login as every other config (enforced by _run_acting).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import adaccount, nmap
from . import acting
from .acting import Acting, IngestResult

TITLES = {
    adaccount.Action.read: "Directory: read an account's naming attributes",
    adaccount.Action.create: "Directory: create a computer account (chosen DNS name)",
    adaccount.Action.update: "Directory: change an account (SPNs, DNS name or name)",
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _what_changed(req: adaccount.AccountRequest, before: dict) -> str:
    """One sentence on what an update left behind, in the harness's own words."""
    parts = []
    if req.spns is not None:
        held = ", ".join(before.get("spns") or []) or "none"
        parts.append(f"its service principal names were set to {', '.join(req.spns) or 'none'} (they were: {held})")
    if req.dns is not None:
        parts.append(f"its DNS name was set to {req.dns or 'none'} (it was: {before.get('dns') or 'none'})")
    if req.sam:
        parts.append(f"it was RENAMED from {before.get('sam') or req.user} to {req.sam}: an account of ours now "
                     f"carries that name, so rename it back before anything else")
    return "; ".join(parts)


def _ad_account_ingest(engine, plan, step, raw) -> IngestResult:
    """What the run left. The only place a new account's password is handled (-> depot, encrypted).
    A write that stays is said on the plan, with the command that undoes it."""
    raw = raw or {}
    spec = step.acting
    req_action = spec.get("action", "")
    domain = spec.get("domain", "")
    dc = spec.get("dc_ip", "")
    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)

    if req_action == "create":
        account = raw.get("account") or spec.get("user", "")
        created, stored = bool(raw.get("created")), False
        if created and account and raw.get("computer_password"):
            engine.depot.add_manual(
                "password", raw["computer_password"], account=account, realm=domain,
                origin=f"ad_account:{plan.id}", tool="certipy", found_on=dc,
                note="machine account created by this plan (certipy account create); it stays in the "
                     "domain until an addcomputer plan with operation delete removes it",
            )
            stored = True
        body = {"action": "create", "created": created, "account": account, "dns": raw.get("dns") or "",
                "spns": list(raw.get("spns") or [])[:adaccount.MAX_SPNS], "password_stored": stored,
                "left_in_domain": created, "error": raw.get("error")}
        (raw_dir / f"{step.id}.txt").write_text(
            f"Computer account creation (certipy account create)\naccount: {account}\n"
            f"applied: {'yes' if created else 'NO'}\n"
            f"password stored in the depot: {'yes' if stored else 'no'}\n"
            f"left in the domain: {'YES -- take it out with addcomputer, operation delete' if created else 'no'}\n"
            + (f"error: {raw.get('error')}\n" if raw.get("error") else ""), encoding="utf-8")
        if created:
            plan.note = ((getattr(plan, "note", "") + " | ").strip(" |") +
                         f"A machine account, {account}, was created in the domain and is LEFT THERE. "
                         f"Take it out when it is no longer needed: addcomputer, operation delete.")
        return IngestResult(evidence=dict(body), result=dict(body), coverage_ports="ad_account:create")

    if req_action == "update":
        before = raw.get("before") or {}
        cleared = [str(c) for c in (raw.get("cleared") or []) if isinstance(c, str)]
        set_to = [str(s) for s in (raw.get("set") or []) if isinstance(s, str)]
        body = {"action": "update", "updated": bool(raw.get("updated")), "account": raw.get("account") or "",
                "cleared": cleared, "set": set_to, "before": {
                    k: v for k, v in before.items() if k in ("sam", "dns", "spns")},
                "renamed_to": str(raw.get("renamed_to") or "") if raw.get("updated") else "",
                "left_so": bool(raw.get("updated")), "manual_revert": raw.get("manual_revert") or "",
                "error": raw.get("error")}
        (raw_dir / f"{step.id}.txt").write_text(
            "Account change (certipy account update)\n"
            f"account: {body['account']}\napplied: {'yes' if body['updated'] else 'NO'}\n"
            f"cleared: {', '.join(cleared) or '-'}\nset: {', '.join(set_to) or '-'}\n"
            f"before: sam={before.get('sam', '')} dns={before.get('dns', '')} "
            f"spns={', '.join(before.get('spns') or []) or '-'}\n"
            f"to put it back: {body['manual_revert'] or '-'}\n"
            + (f"error: {raw.get('error')}\n" if raw.get("error") else ""), encoding="utf-8")
        if body["updated"]:
            req = adaccount.AccountRequest(
                action=adaccount.Action.update, dc_ip=dc, username=spec.get("username", ""), domain=domain,
                user=spec.get("user", ""), dns=spec.get("dns"), spns=spec.get("spns"), sam=spec.get("sam"),
                ldap_scheme=spec.get("ldap_scheme", "ldaps"), password="stand-in")
            plan.note = ((getattr(plan, "note", "") + " | ").strip(" |") +
                         f"Changed, and left so on purpose: {body['account']}, {_what_changed(req, before)}. "
                         + (f"Put it back: {body['manual_revert']}. " if body["manual_revert"] else ""))
        return IngestResult(evidence=dict(body), result=dict(body), coverage_ports="ad_account:update")

    # read: the directory's naming metadata, as it came
    body = {k: v for k, v in raw.items()}
    (raw_dir / f"{step.id}.txt").write_text(
        f"Account attributes (certipy account read)\naccount: {spec.get('user', '')}\n"
        f"found: {'yes' if raw.get('found') else 'no'}\nsAMAccountName: {raw.get('sam', '')}\n"
        f"dNSHostName: {raw.get('dns', '')}\nuserPrincipalName: {raw.get('upn', '')}\n"
        f"objectSid: {raw.get('sid', '')}\ndistinguishedName: {raw.get('dn', '')}\n"
        f"servicePrincipalName: {', '.join(raw.get('spns') or []) or '-'}\n"
        + (f"error: {raw.get('error')}\n" if raw.get("error") else ""), encoding="utf-8")
    return IngestResult(evidence=dict(body), result=dict(body), coverage_ports="ad_account:read")


acting.register(Acting(
    kind="ad_account",
    tool="certipy",
    mode="ad_account",
    coverage_check="ad_account",
    reveal=True,
    needs_directory=False,
    spec_of=lambda step: adaccount.AccountSpec(**step.acting),
    build_request=lambda spec, **secret: spec.to_request(**secret),
    masked_command=lambda request: adaccount.render_command(request),
    started_extra=lambda spec, request: {
        "argv": adaccount.build_argv(request, mask=True),  # login and new account's password masked
        "credential_id": spec.credential_id,
        "action": spec.action.value,
        "user": spec.user,
    },
    run=lambda runner, request: runner.run_ad_account(request),
    ingest=_ad_account_ingest,
))


def create_ad_account(
    engine,
    action: str,
    dc_ip: str,
    username: str,
    domain: str,
    user: str,
    credential_id: str,
    *,
    dns: str | None = None,
    spns: list[str] | None = None,
    sam: str | None = None,
    ldap_scheme: str = "ldaps",
    requested_by: str = "brain",
) -> Plan:
    """An account edit as a plan. The domain controller is the policy target. The login is revealed
    only at run time, never written to the plan or the log; a created account's password is made by
    the runner. The read is auth_traverse; the two writes are intrusive. A free function to keep
    tool wiring off the engine file."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "ad_account" not in engine.playbooks:
        raise PlaybookError("the ad_account playbook is not available")
    try:
        spec = adaccount.AccountSpec(
            action=action, dc_ip=dc_ip, username=username, domain=domain, user=user,
            dns=dns, spns=spns, sam=sam, ldap_scheme=ldap_scheme, credential_id=credential_id,
        )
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
        status, note = PlanStatus.blocked, f"The scope policy does not allow that against {spec.dc_ip}."

    step = StepState(
        id="ad_account", title=TITLES.get(spec.action, spec.action.value), tool="certipy",
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("ad_account", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="ad_account",
        title=f"{TITLES.get(spec.action, spec.action.value)}: {spec.user}",
        kind="ad_account",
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
            "plan": plan.id, "playbook": "ad_account", "kind": "ad_account",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "username": spec.username, "credential_id": credential_id, "dc_ip": spec.dc_ip,
            "action": spec.action.value, "user": spec.user, "sam": spec.sam, "dns": spec.dns,
            "spns": spec.spns,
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
