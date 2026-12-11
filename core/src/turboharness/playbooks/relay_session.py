"""The relay session lifecycle: free functions over the engine's public surface, off engine.py.

A relay session is NOT a plan (see relay_models). These functions bring a listener up, fire
coercions at victims, and tear it down, reusing the SHARED gating primitives (no duplication):
  * the listener is gated on the RELAY TARGET at start   -> engine.autonomy.decide(session)
  * EACH coercion is gated on its VICTIM, re-checked at FIRE time against current scope
        -> engine.autonomy.decide_for(intrusive, session.playbook, targets) + engine._scope_worsened
A persistent listener does NOT grandfather scope: a coercion fired an hour later re-evaluates its
victim against current scope before a packet is sent.

HYGIENE AT INGEST (the stop path) is the crux, and it is one-directional: the secrets a relay
produces (dumped NT hashes, a minted certificate's PFX, a generated machine-account password, a
shadow-credentials PFX + its password) go to the DEPOT and NOWHERE ELSE. The evidence log and the
persisted session get only METADATA: counts, and the ChangeRecords (what AD object was written,
where, how to revert). The whole secret-side bucket from parse_relay_outcome -- passwords AND the
pfx_path (a path points at key material and leaks the ephemeral layout) -- is depot-only, never
logged. Only changes[] and the dump-done bools are loggable.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone

from ..policy.scope import ActionClass, Verdict
from ..relay_models import (
    ChangeRecord, CoerceRecord, CoerceStatus, LootRef, RelaySession, RelayStatus, playbook_id,
)
from ..tools.relay import EXEC_OUTPUT_CAP, CoerceRequest, CoercionMethod, RelayStartSpec, Scenario

_INTRUSIVE = ActionClass.intrusive


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _basename(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1]


def _secret_kwargs(revealed: dict) -> dict:
    """Map a revealed depot item to the one CoerceRequest secret field it drives."""
    from .engine import PlaybookError

    kind, value = revealed.get("kind"), revealed.get("value")
    if kind == "password":
        return {"password": value}
    if kind == "hash":
        return {"nt_hash": value}  # the coercion authenticates pass-the-hash with the NT half
    if kind == "key":
        return {"aes_key": value}
    raise PlaybookError(f"a {kind} credential cannot drive a coercion (need password, NT hash or AES key)")


# -- bring-up ----------------------------------------------------------------------------------

async def _bring_up(engine, relay_store, session: RelaySession, approver: str) -> None:
    """Start the live listener on the runner and record the id it knows it by."""
    info = await engine.runner.relay_start(session.start_spec)
    session.runner_sid = info.get("id", "")
    session.status = RelayStatus.listening
    session.approved_by = approver
    relay_store.save()
    engine.evidence.append(
        "relay_started",
        {"session": session.id, "runner_sid": session.runner_sid, "scenario": session.scenario.value,
         "listener_ip": session.listener_ip, "targets": session.targets},
        operator=approver,
    )


async def start_relay(
    engine, relay_store, *, relay_target: str, scenario: str, listener_ip: str,
    requested_by: str = "brain", **options,
) -> RelaySession:
    """Propose (and, if a mandate covers it, bring up) a relay listener. Intrusive: scope + approval
    + the autonomy ceiling gate the TARGET. The listener is a persistent process on the runner."""
    from .engine import PlaybookError

    try:
        scen = Scenario(scenario)
    except ValueError as exc:
        raise PlaybookError(f"unknown relay scenario: {scenario}") from exc
    try:
        spec = RelayStartSpec(relay_target=relay_target, scenario=scen, listener_ip=listener_ip, **options)
    except (ValueError, TypeError) as exc:
        raise PlaybookError(str(exc)) from exc

    scope_engine = engine._scope()
    try:
        part = scope_engine.partition(spec.relay_target, _INTRUSIVE)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    allowed = part.networks(Verdict.allow) + part.networks(Verdict.ask)

    session = RelaySession(
        scenario=scen, playbook=playbook_id(scen), start_spec=spec, listener_ip=listener_ip,
        requested_target=part.target, targets=[str(n) for n in allowed], scope=[part],
        requested_by=requested_by,
    )
    if not allowed:
        session.status = RelayStatus.blocked
        session.note = f"The scope policy does not allow a relay to {spec.relay_target}."
    relay_store.add(session)
    engine.evidence.append(
        "relay_created",
        {"session": session.id, "playbook": session.playbook, "scenario": scen.value,
         "requested": part.target, "allowed": session.targets, "listener_ip": listener_ip,
         "ad_write": session.is_ad_write(), "status": session.status.value,
         "scope": [part.model_dump(mode="json")]},
        operator=requested_by,
    )
    if session.status is RelayStatus.blocked:
        return session

    if requested_by == "brain" and engine.autonomy is not None:
        approver, _reason = engine.autonomy.decide(session)
        if approver:
            session.decided_by = approver
            await _bring_up(engine, relay_store, session, approver)
            engine.autonomy.used(approver, session)
    relay_store.save()
    return session


async def approve_relay(engine, relay_store, session_id: str, operator: str) -> RelaySession:
    """The operator brings a pending listener up by hand (the non-mandate path)."""
    from .engine import PlaybookError

    session = relay_store.get(session_id)
    if session is None:
        raise PlaybookError("unknown relay session")
    if session.status is not RelayStatus.pending_approval:
        raise PlaybookError(f"relay session is {session.status.value}, not pending approval")
    session.decided_by = operator
    await _bring_up(engine, relay_store, session, operator)
    return session


# -- coercion ----------------------------------------------------------------------------------

async def coerce(
    engine, relay_store, session_id: str, *, victim: str, method: str, domain: str, username: str,
    credential_id: str, requested_by: str = "brain",
) -> RelaySession:
    """Fire one coercion at a victim toward this session's listener. A SEPARATE intrusive act at a
    SEPARATE target: gated on the victim, re-checked against CURRENT scope at fire time."""
    from .engine import PlaybookError

    session = relay_store.get(session_id)
    if session is None:
        raise PlaybookError("unknown relay session")
    if session.status is not RelayStatus.listening:
        raise PlaybookError(f"relay session is {session.status.value}; its listener is not up")
    meth = next((m for m in CoercionMethod if m.value.lower() == method.strip().lower()), None)
    if meth is None:
        raise PlaybookError(f"unknown coercion method: {method} "
                            f"(one of: {', '.join(m.value for m in CoercionMethod)})")

    scope_engine = engine._scope()
    try:
        part = scope_engine.partition(victim, _INTRUSIVE)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    targets = part.networks(Verdict.allow) + part.networks(Verdict.ask)

    record = CoerceRecord(
        victim=victim, method=meth, playbook=session.playbook,
        targets=[str(n) for n in targets], scope=[part], credential_id=credential_id,
    )
    session.coercions.append(record)
    if not targets:
        record.status = CoerceStatus.blocked
        record.note = f"scope denies coercing {victim}"
        relay_store.save()
        engine.evidence.append("coerce_blocked", {"session": session.id, "coerce": record.id,
                               "victim": record.victim, "reason": "out of scope"}, operator=requested_by)
        return session

    # Gate the fire. Brain rides a mandate (decide_for); an operator's own call is the approval.
    approver = requested_by if requested_by != "brain" else None
    if requested_by == "brain" and engine.autonomy is not None:
        approver, _reason = engine.autonomy.decide_for(_INTRUSIVE, session.playbook, record.targets)
    if approver is None:
        record.status = CoerceStatus.pending_approval
        relay_store.save()
        engine.evidence.append("coerce_proposed", {"session": session.id, "coerce": record.id,
                               "victim": record.victim, "method": meth.value}, operator=requested_by)
        return session

    # RE-CHECK scope at fire time: a listener up for a while does not grandfather the victim.
    worsened = engine._scope_worsened(scope_engine, record.scope, _INTRUSIVE, record.targets)
    if worsened:
        record.status = CoerceStatus.blocked
        record.note = f"scope worsened since approval: {worsened}"
        relay_store.save()
        engine.evidence.append("coerce_blocked", {"session": session.id, "coerce": record.id,
                               "victim": record.victim, "reason": worsened}, operator=approver)
        return session

    revealed = engine.depot.reveal([credential_id], requested_by)[0]
    req = CoerceRequest(
        victim=record.victim, listener_ip=session.listener_ip, method=meth, domain=domain,
        username=username, **_secret_kwargs(revealed),
    )
    record.decided_by = approver
    result = await engine.runner.relay_coerce(session.runner_sid, req)
    record.status = CoerceStatus.fired
    record.fired_at = _now()
    record.note = f"vulnerable: {', '.join(result.get('vulnerable', [])) or 'none reported'}"
    # track a mandate's use of its budget (the coercion is the gated action: id + decided_by)
    if engine.autonomy is not None and approver.startswith("mandate:"):
        engine.autonomy.used(approver, record)
    relay_store.save()
    engine.evidence.append(
        "coerce_fired",
        {"session": session.id, "coerce": record.id, "victim": record.victim, "method": meth.value,
         "credential_id": credential_id, "vulnerable": result.get("vulnerable", [])},
        operator=approver,
    )
    return session


# -- ingest (the stop path) --------------------------------------------------------------------

def _ingest(engine, session: RelaySession, payload: dict) -> dict:
    """Route a stopped listener's loot to the depot and record AD-write metadata. Returns a
    SAFE summary (counts + change kinds) for the evidence log. The secret-side bucket -- every
    password, every PFX (base64), every pfx_path -- goes to the depot only and never into the
    summary, the session, or the log."""
    outcome = payload.get("outcome") or {}
    pfx = payload.get("pfx") or {}
    origin = f"relay:{session.id}"
    # A minted cert that the runner could not collect (name mismatch / unflushed write) would
    # otherwise be SILENTLY lost: the operator would read a clean "stopped" with nothing stored and
    # believe the op found nothing, when an ESC8 cert is the whole payoff. Track it as a SAFE flag.
    cert_uncollected: list[str] = []

    for h in payload.get("hashes", []):
        item = engine.depot.add_manual(
            "hash", h["nt_hash"], account=h.get("account", ""), realm=h.get("realm", ""),
            hash_type="nt", origin=origin, tool="ntlmrelayx", found_on=h.get("found_on", ""),
        )
        session.loot.append(LootRef(kind="hash", loot_id=item["id"], account=h.get("account", "")))

    # A relayed LDAP dump reads the LAPS and gMSA passwords with the relayed account's rights.
    for row in payload.get("laps", []):
        item = engine.depot.add_manual(
            "password", row["password"], account=row.get("computer", ""), realm=row.get("realm", ""),
            origin=origin, tool="ntlmrelayx", found_on=row.get("computer", ""),
            note="LAPS local-admin password, read through the relayed account",
        )
        session.loot.append(LootRef(kind="password", loot_id=item["id"], account=row.get("computer", "")))
    for row in payload.get("gmsa", []):
        item = engine.depot.add_manual(
            "hash", row["nt_hash"], account=row.get("account", ""), hash_type="nt", origin=origin,
            tool="ntlmrelayx", note="gMSA account, read through the relayed account",
        )
        session.loot.append(LootRef(kind="hash", loot_id=item["id"], account=row.get("account", "")))
    exec_bytes = 0
    if payload.get("exec_output"):
        # what an smb_exec relay's command printed: the TARGET's text. Kept on the session as a
        # bounded sample and in the engagement-local artifact in full; never in the evidence log.
        text = str(payload["exec_output"])
        exec_bytes = len(text)
        session.exec_output = text[:EXEC_OUTPUT_CAP]
        raw_dir = engine.raw_dir / f"relay-{session.id}"
        raw_dir.mkdir(parents=True, exist_ok=True)
        (raw_dir / "exec.txt").write_text(text + "\n", encoding="utf-8")
    query_bytes = 0
    if payload.get("query_output"):
        # what an mssql_query relay's statements printed: the same rule as a command's output
        text = str(payload["query_output"])
        query_bytes = len(text)
        session.query_output = text[:EXEC_OUTPUT_CAP]
        raw_dir = engine.raw_dir / f"relay-{session.id}"
        raw_dir.mkdir(parents=True, exist_ok=True)
        (raw_dir / "query.txt").write_text(text + "\n", encoding="utf-8")
    # The files a relayed SCCM DP attack downloaded: the target's text, kept as depot items so
    # the operator and the assistant can read them (and nothing else is done with them here).
    for kept in payload.get("files") or []:
        path = str(kept.get("path", ""))
        kind = "certificate" if path.lower().endswith(".pfx") else "file"
        item = engine.depot.add_manual(
            kind, kept["b64"], origin=f"relay:sccm_dp:{session.id}", tool="ntlmrelayx", label=path,
            note="file downloaded from an SCCM distribution point through a relay (base64)",
        )
        session.loot.append(LootRef(kind="cert" if kind == "certificate" else "file",
                                    loot_id=item["id"], note=path))

    computer = outcome.get("computer")
    if computer and computer.get("password"):
        item = engine.depot.add_manual(
            "password", computer["password"], account=computer.get("name", ""), origin=origin,
            tool="ntlmrelayx", note="machine account created via relay",
        )
        session.loot.append(LootRef(kind="password", loot_id=item["id"], account=computer.get("name", "")))

    shadow = outcome.get("shadowcred")
    if shadow:
        who = session.start_spec.shadow_target or ""
        b64 = pfx.get(_basename(shadow.get("pfx_path") or "")) if shadow.get("pfx_path") else None
        if b64:
            item = engine.depot.add_manual(
                "certificate", b64, account=who, origin=f"relay:shadowcred:{session.id}",
                tool="ntlmrelayx", note="shadow-credentials PFX (base64)",
            )
            session.loot.append(LootRef(kind="cert", loot_id=item["id"], account=who))
        elif shadow.get("pfx_path"):
            cert_uncollected.append("shadowcred")  # the write succeeded but the bytes did not reach us
        if shadow.get("pfx_password"):
            item = engine.depot.add_manual(
                "password", shadow["pfx_password"], account=who, origin=f"relay:shadowcred:{session.id}",
                tool="ntlmrelayx", note="PFX password for the cert from this session",
            )
            session.loot.append(LootRef(kind="password", loot_id=item["id"], account=who))

    adcs = outcome.get("adcs")
    if adcs and adcs.get("pfx_path"):
        b64 = pfx.get(_basename(adcs["pfx_path"]))
        if b64:
            item = engine.depot.add_manual(
                "certificate", b64, account=session.requested_target, origin=f"relay:esc8:{session.id}",
                tool="ntlmrelayx", note="minted certificate via ESC8 relay (PFX base64)",
            )
            session.loot.append(LootRef(kind="cert", loot_id=item["id"], account=session.requested_target))
        else:
            cert_uncollected.append("esc8")  # a minted cert we could not collect: do NOT read as empty

    for naa in outcome.get("sccm_naa", []):   # SCCM CRED-8: the Network Access Account secret
        if naa.get("password"):
            item = engine.depot.add_manual(
                "password", naa["password"], account=naa.get("username", ""), origin=f"relay:sccm:{session.id}",
                tool="ntlmrelayx", note="SCCM Network Access Account via MP policy relay (CRED-8)",
            )
            session.loot.append(LootRef(kind="password", loot_id=item["id"], account=naa.get("username", "")))

    for ch in outcome.get("changes", []):
        session.changes.append(ChangeRecord(
            kind=ch.get("kind", ""), object=ch.get("object", ""), value=ch.get("value", ""),
            revert_hint=ch.get("revert_hint", ""),
        ))

    if cert_uncollected:  # surface on the session so the operator does not read an empty success
        warn = (f"WARNING: a minted certificate ({', '.join(cert_uncollected)}) was produced but not "
                "collected into the depot; re-run this relay -- do not trust this as 'found nothing'.")
        session.note = (session.note + " | " + warn).strip(" |")

    # The SAFE summary: counts + change kinds + dump bools. No secret, no pfx_path. cert_uncollected
    # warns the operator a declared cert was NOT stored (re-run; do not trust the empty success).
    return {
        "loot": len(session.loot), "hashes": len(payload.get("hashes", [])),
        "certs": sum(1 for r in session.loot if r.kind == "cert"),
        "changes": [c.kind for c in session.changes],
        "cert_uncollected": cert_uncollected,
        "sam_done": bool(outcome.get("sam_done")), "lsa_done": bool(outcome.get("lsa_done")),
        "exec_done": bool(outcome.get("exec_done")),
        "sccm_dp": outcome.get("sccm_dp"),   # {packages, files} metadata; the files stay on the ephemeral dir
        "laps": len(payload.get("laps", [])), "gmsa": len(payload.get("gmsa", [])),
        "exec_output_bytes": exec_bytes, "query_output_bytes": query_bytes,
        "files": sum(1 for r in session.loot if r.kind == "file"),
        "files_skipped": int(payload.get("files_skipped") or 0),
        "lost": payload.get("lost", ""),     # why nothing was collected, when the runner could not
    }


# What the runner's status answer may tell a session: flags and AD-write metadata, never a secret.
_LIVE_KEYS = ("status", "note", "sam_done", "lsa_done", "exec_done", "cert_minted", "computer_added",
              "landed", "adcs_services", "started")


async def refresh(engine, relay_store, session: RelaySession) -> dict:
    """Ask the runner how the listener really is, and fold the answer into the session.

    Until this existed the session said "listening" from the moment it was approved whatever had
    happened on the runner: a listener that had died, or one that had already relayed a login and
    written to the directory, looked the same as one waiting for its first authentication -- and
    nothing of it was visible until the stop. The answer is metadata only; an AD write the runner
    has seen is recorded on the session at once, as it would have been at the stop."""
    if not session.runner_sid or session.status is not RelayStatus.listening:
        return dict(session.live)
    try:
        live = await engine.runner.relay_status(session.runner_sid)
    except Exception as exc:  # the runner unreachable: said, not hidden; the session is left as it is
        live = {"status": "unreachable", "note": f"the runner could not be asked: {type(exc).__name__}"}
    session.live = {key: live[key] for key in _LIVE_KEYS if key in live}
    for ch in live.get("changes") or []:
        if isinstance(ch, dict) and not any(c.kind == ch.get("kind") and c.object == ch.get("object")
                                            for c in session.changes):
            session.changes.append(ChangeRecord(kind=ch.get("kind", ""), object=ch.get("object", ""),
                                                value=ch.get("value", ""), revert_hint=ch.get("revert_hint", "")))
    if live.get("status") == "failed":
        session.status = RelayStatus.failed
        session.note = (session.note + " | the listener on the runner ended: "
                        + str(live.get("note") or "no reason given")).strip(" |")
        engine.evidence.append(
            "relay_failed", {"session": session.id, "scenario": session.scenario.value,
                             "runner_sid": session.runner_sid, "open_changes": len(session.open_changes())},
            operator="runner",
        )
    relay_store.save()
    return live


async def stop_relay(engine, relay_store, session_id: str, operator: str = "operator") -> RelaySession:
    """Tear the listener down, ingest its loot (secrets->depot, AD writes->ChangeRecords), stop."""
    from .engine import PlaybookError

    session = relay_store.get(session_id)
    if session is None:
        raise PlaybookError("unknown relay session")
    payload: dict = {}
    # A listener that died is still asked: the runner keeps its record and whatever it wrote until
    # it is stopped, and that is the only way its loot is collected.
    if session.runner_sid and session.status in (RelayStatus.listening, RelayStatus.failed):
        payload = await engine.runner.relay_stop(session.runner_sid)
        # A failure here propagates on purpose: the session stays "listening" (the listener may be
        # up), so the kill switch keeps trying to tear it down.
    summary = _ingest(engine, session, payload)
    session.status = RelayStatus.stopped
    if payload.get("lost"):
        session.note = (session.note + " | WARNING: loot not collected -- " + payload["lost"]).strip(" |")
    relay_store.save()
    engine.evidence.append(
        "relay_stopped",
        {"session": session.id, "scenario": session.scenario.value, "operator": operator,
         "open_changes": len(session.open_changes()), **summary},
        operator=operator,
    )
    return session


async def stop_all(engine, relay_store, runner) -> list[str]:
    """Tear down EVERY live listener now -- the kill switch's teardown. An idle listener left up is
    a live backdoor on the target network, so this runs before any mandate bookkeeping and ingests
    each session's loot as it goes. Returns the session ids it stopped."""
    stopped: list[str] = []
    for session in relay_store.live():
        payload: dict = {}
        if session.runner_sid:
            try:
                payload = await runner.relay_stop(session.runner_sid)
            except Exception:  # a dead/unreachable runner must not stop us tearing the rest down
                payload = {}
        _ingest(engine, session, payload)
        session.status = RelayStatus.stopped
        session.note = (session.note + " | stopped by kill switch").strip(" |")
        stopped.append(session.id)
    relay_store.save()
    if stopped:
        engine.evidence.append("relay_kill_switch", {"stopped": stopped}, operator="kill-switch")
    return stopped
