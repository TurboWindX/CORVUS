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

import json
import ipaddress
import contextlib
import os
from datetime import datetime, timezone

from ..depot import DepotError
from ..policy.scope import ActionClass, Verdict
from ..relay_models import (
    ChangeRecord, CoerceRecord, CoerceStatus, LootRef, RelaySession, RelayStatus, playbook_id,
)
from ..tools import responder as responder_tool
from ..tools.relay import (
    EXEC_OUTPUT_CAP, RESPONDER_SCENARIOS, CoerceRequest, CoercionMethod, KrbRelayStartRequest,
    RelayStartSpec, Scenario,
)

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

def _binds_ports(scenario: Scenario) -> bool:
    """Whether a scenario's listener binds the ports only one process can hold at a time (445, 80,
    443, 389, 88 ...): every NTLM relay, and Responder in capture or poison mode. Responder's
    listen mode binds three UDP ports and nothing else, so it fits beside any other listener.
    mitm6 spoofs DHCPv6/DNS with raw packets (it binds no target service port): it is meant to run
    beside a relay, and only another poisoner conflicts with it."""
    if scenario is Scenario.mitm6:
        return False
    return scenario not in RESPONDER_SCENARIOS or scenario is not Scenario.responder_listen


def _conflict(relay_store, session: RelaySession) -> str:
    """Why this listener cannot come up while another one is up ("" when it can). Two poisoners
    would race for the segment's name requests, and a relay's and Responder's servers bind the
    same ports: the second to start would lose them silently, and a capture lost that way reads
    as "nothing came in"."""
    for other in relay_store.live():
        if other.id == session.id:
            continue
        if session.scenario is Scenario.mitm6 and other.scenario is Scenario.mitm6:
            return f"the poisoning session {other.id} is already up: stop it first (one mitm6 at a time)"
        if {session.scenario, other.scenario} == {Scenario.mitm6, Scenario.responder_poison}:
            return (f"the listener {other.id} ({other.scenario.value}) already answers name requests on "
                    "this segment: stop it before starting mitm6")
        if (session.scenario in RESPONDER_SCENARIOS and other.scenario in RESPONDER_SCENARIOS) or (
                _binds_ports(session.scenario) and _binds_ports(other.scenario)):
            return (f"the listener {other.id} ({other.scenario.value}) is up and holds what this one "
                    "binds: relay_stop it first")
    return ""


async def _bring_up(engine, relay_store, session: RelaySession, approver: str) -> None:
    """Start the live listener on the runner and record the id it knows it by."""
    from .engine import PlaybookError

    why = _conflict(relay_store, session)
    if why:
        raise PlaybookError(why)
    spec = session.start_spec
    if session.scenario in RESPONDER_SCENARIOS or session.scenario is Scenario.mitm6:
        # only what the scope policy allowed is ever handed to the runner: for a poisoning
        # session that list IS the segment it is approved for
        spec = spec.model_copy(update={"targets": list(session.targets)})
    if session.scenario is Scenario.krbrelayx:
        # The delegating account's Kerberos key is revealed only now, for this call: it is not on
        # the session, the start spec, the evidence log or the runner record.
        if not session.credential_id:
            raise PlaybookError("krbrelayx needs the delegating account's key: no depot item was named")
        revealed = engine.depot.reveal([session.credential_id], approver)[0]
        secrets = _secret_kwargs(revealed)
        try:
            request = KrbRelayStartRequest(spec=spec, **secrets)
        except ValueError as exc:
            raise PlaybookError(engine._failure_text(exc, secrets)) from None
        info = await engine.runner.relay_start_krbrelayx(request)
    else:
        info = await engine.runner.relay_start(spec)
    session.runner_sid = info.get("id", "")
    if spec.scenario is Scenario.mitm6:
        # Active network state: as long as it poisons, hosts on the segment are answered by us.
        # Left open shows it until relay_stop (or the kill switch) ends it; the leases expire within
        # five minutes of the process ending, which is mitm6's own design.
        session.changes.append(ChangeRecord(
            kind="mitm6_poison",
            object=", ".join(spec.mitm6_domains),
            value=", ".join(spec.targets)[:200],
            revert_hint="relay_stop ends the poisoning; the DHCPv6 leases expire within five minutes",
        ))
    if spec.pivot_id:
        # The listener is up on the runner; now put a forwarder on the Perch so a coerced host on
        # the segmented subnet reaches it. The gate re-checks the address, the port and the
        # forward target (loopback / control network only), and reports the listener id it made.
        gate = getattr(engine, "gate", None)
        if gate is None:
            with contextlib.suppress(Exception):
                await engine.runner.relay_stop(session.runner_sid)
            raise PlaybookError("a relay behind a Perch needs the gate: no gate client is configured")
        try:
            made = await gate.add_listener(
                spec.pivot_id, listen_addr=spec.pivot_listen_addr,
                listen_port=spec.pivot_listen_port, to=f"{spec.listener_ip}:445", proto="tcp",
            )
        except Exception as exc:  # noqa: BLE001 -- the runner listener must not be left behind
            with contextlib.suppress(Exception):
                await engine.runner.relay_stop(session.runner_sid)
            session.runner_sid = ""
            raise PlaybookError(f"the Perch would not take the listener: {exc}") from exc
        session.pivot_listener_id = int(made.get("id", -1))
        session.changes.append(ChangeRecord(
            kind="pivot_listener",
            object=f"{spec.pivot_listen_addr}:{spec.pivot_listen_port}",
            value=spec.pivot_id,
            revert_hint=(f"on pivot {spec.pivot_id}, listener_stop #{session.pivot_listener_id} "
                         f"({spec.pivot_listen_addr}:{spec.pivot_listen_port})"),
        ))
    session.status = RelayStatus.listening
    session.approved_by = approver
    relay_store.save()
    engine.evidence.append(
        "relay_started",
        {"session": session.id, "runner_sid": session.runner_sid, "scenario": session.scenario.value,
         "listener_ip": session.listener_ip, "targets": session.targets,
         "pivot_id": session.pivot_id or None, "pivot_listen_addr": session.pivot_listen_addr or None,
         "pivot_listen_port": session.pivot_listen_port or None,
         "pivot_listener_id": session.pivot_listener_id,
         "account": spec.account, "credential_id": session.credential_id or None,
         "timeout_s": spec.timeout_s if session.scenario is Scenario.krbrelayx else None},
        operator=approver,
    )


async def start_relay(
    engine, relay_store, *, relay_target: str, scenario: str, listener_ip: str,
    requested_by: str = "brain", credential_id: str | None = None,
    account: str | None = None, salt: str | None = None, timeout_s: int | None = None,
    pivot_id: str | None = None, pivot_listen_addr: str | None = None,
    pivot_listen_port: int | None = None,
    **options,
) -> RelaySession:
    """Propose (and, if a mandate covers it, bring up) a relay listener. Intrusive: scope + approval
    + the autonomy ceiling gate the TARGET. The listener is a persistent process on the runner.

    A Responder scenario (tools/responder.py) has no host to relay to: its policy targets are the
    `targets` it was given. For a poisoning session they are also the ONLY hosts it answers
    (Responder's own list): a target the scope policy trims is a host that is not answered."""
    from .engine import PlaybookError

    try:
        scen = Scenario(scenario)
    except ValueError as exc:
        raise PlaybookError(f"unknown relay scenario: {scenario}") from exc
    if scen is Scenario.krbrelayx:
        # the delegating account's key, the DC to ask and a bounded listener lifetime
        if not credential_id:
            raise PlaybookError("krbrelayx needs credential_id: the depot item holding the delegating "
                                "account's password, NT hash or AES key")
        if not account:
            raise PlaybookError("krbrelayx needs account: the account trusted for unconstrained delegation")
        item = engine.depot.items.get(credential_id) if engine.depot is not None else None
        if item is None:
            raise PlaybookError(f"unknown depot item: {credential_id}")
        if item.kind.value not in ("password", "hash", "key") or (
                item.kind.value == "hash" and item.hash_type != "nt"):
            raise PlaybookError(f"krbrelayx cannot use depot item {credential_id} (a "
                                f"{item.kind.value}{'/' + item.hash_type if item.hash_type else ''}): "
                                "the delegating account's password, NT hash or AES key is needed")
        if item.kind.value == "password" and not salt:
            raise PlaybookError("krbrelayx needs salt for a password login: the account's Kerberos salt "
                                "(case-sensitive), used to derive its keys")
        options.update({"account": account, "salt": salt})
        if timeout_s is not None:
            options["timeout_s"] = timeout_s
    elif credential_id or account or salt or timeout_s is not None:
        if scen is Scenario.mitm6 and credential_id is None and account is None and salt is None:
            # the poisoner's bounded life; it uses no credential of ours
            if timeout_s is not None:
                options["timeout_s"] = int(timeout_s)
        else:
            raise PlaybookError("credential_id, account, salt and timeout_s are options of scenario krbrelayx")
    if pivot_id or pivot_listen_addr or pivot_listen_port is not None:
        # a relay behind a Perch: the forwarder is a ligolo listener_add on an ACTIVE pivot, and the
        # address victims are coerced toward is one of that pivot's allowed addresses.
        if scen is Scenario.krbrelayx or scen in RESPONDER_SCENARIOS:
            raise PlaybookError("a relay behind a Perch is an NTLM relay scenario, not krbrelayx or Responder")
        if not pivot_id or not pivot_listen_addr:
            raise PlaybookError("a relay behind a Perch needs pivot_id and pivot_listen_addr")
        pivots = getattr(engine, "pivots", None)
        pivot = pivots.get(pivot_id) if pivots is not None else None
        if pivot is None:
            raise PlaybookError(f"unknown pivot: {pivot_id}")
        if pivot.status.value != "active":
            raise PlaybookError(f"pivot {pivot_id} is {pivot.status.value.replace('_', ' ')}: a relay needs a carrying tunnel")
        try:
            addr = ipaddress.ip_address(str(pivot_listen_addr).strip())
        except ValueError as exc:
            raise PlaybookError(f"pivot_listen_addr is not an address: {exc}") from exc
        if not any(addr in ipaddress.ip_network(net) for net in pivot.targets):
            raise PlaybookError(f"pivot_listen_addr {addr} is outside pivot {pivot_id}'s allowed addresses "
                                f"({', '.join(pivot.targets)})")
        try:
            part = engine._scope().partition(str(addr), _INTRUSIVE)
        except ValueError as exc:
            raise PlaybookError(str(exc)) from exc
        if not part.networks(Verdict.allow) + part.networks(Verdict.ask):
            raise PlaybookError(f"pivot_listen_addr {addr} is outside the scope policy")
        options.update({"pivot_id": pivot_id, "pivot_listen_addr": str(addr)})
        if pivot_listen_port is not None:
            options["pivot_listen_port"] = int(pivot_listen_port)
    try:
        spec = RelayStartSpec(relay_target=relay_target, scenario=scen, listener_ip=listener_ip, **options)
    except (ValueError, TypeError) as exc:
        raise PlaybookError(str(exc)) from exc

    scope_engine = engine._scope()
    action_class = spec.action_class()
    if scen in RESPONDER_SCENARIOS or scen is Scenario.mitm6:
        partitions = []
        for target in spec.targets:
            try:
                partitions.append(scope_engine.partition(target, action_class))
            except ValueError as exc:
                raise PlaybookError(str(exc)) from exc
        allowed = [n for part in partitions for n in part.networks(Verdict.allow) + part.networks(Verdict.ask)]
        requested = ", ".join(p.target for p in partitions)      # as asked, not as trimmed
    else:
        try:
            part = scope_engine.partition(spec.relay_target, action_class)
        except ValueError as exc:
            raise PlaybookError(str(exc)) from exc
        partitions = [part]
        allowed = part.networks(Verdict.allow) + part.networks(Verdict.ask)
        requested = part.target

    session = RelaySession(
        scenario=scen, playbook=playbook_id(scen), start_spec=spec, listener_ip=listener_ip,
        action_class=action_class, credential_id=credential_id or "",
        pivot_id=spec.pivot_id, pivot_listen_addr=spec.pivot_listen_addr,
        pivot_listen_port=spec.pivot_listen_port if spec.pivot_id else 0,
        requested_target=requested, targets=allowed, scope=partitions,
        requested_by=requested_by,
    )
    if not allowed:
        session.status = RelayStatus.blocked
        session.note = (f"The scope policy does not allow this Responder session for {requested}."
                        if scen in RESPONDER_SCENARIOS else
                        f"The scope policy does not allow poisoning {requested} with mitm6."
                        if scen is Scenario.mitm6 else
                        f"The scope policy does not allow a relay to {requested}.")
    elif scen in RESPONDER_SCENARIOS or scen is Scenario.mitm6:
        dropped = [p.target for p in partitions if not p.networks(Verdict.allow) + p.networks(Verdict.ask)]
        if dropped:
            # said on the session, so that nobody reads a trimmed list as the one that was asked for
            session.note = (f"Outside the scope policy, and left out: {', '.join(dropped[:8])}"
                            + (" ..." if len(dropped) > 8 else "") + ".")
    relay_store.add(session)
    engine.evidence.append(
        "relay_created",
        {"session": session.id, "playbook": session.playbook, "scenario": scen.value,
         "requested": requested, "allowed": session.targets, "listener_ip": listener_ip,
         "action_class": action_class.value, "account": spec.account,
         "credential_id": credential_id,
         "ad_write": session.is_ad_write(), "status": session.status.value,
         "scope": [p.model_dump(mode="json") for p in partitions]},
        operator=requested_by,
    )
    if session.status is RelayStatus.blocked:
        return session

    if requested_by == "brain" and engine.autonomy is not None:
        approver, _reason = engine.autonomy.decide(session)
        if approver:
            session.decided_by = approver
            with engine.starting_session():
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
    if engine.store.kill_switch:
        raise PlaybookError("kill switch is engaged")
    session.decided_by = operator
    with engine.starting_session():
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
    listener_ip, listener_port = session.coerce_address()
    secrets = _secret_kwargs(revealed)
    try:
        req = CoerceRequest(
            victim=record.victim, listener_ip=listener_ip, listener_port=listener_port, method=meth,
            domain=domain, username=username, **secrets,
        )
    except ValueError as exc:
        raise PlaybookError(engine._failure_text(exc, secrets)) from None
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

MAX_CAPTURES = 5000   # captures read into the depot from one Responder session


def _ingest_responder(engine, session: RelaySession, found: dict) -> dict:
    """A Responder session's database, split three ways. Every authentication its servers
    captured goes to the DEPOT (a challenge/response as a hash item, a cleartext password as a
    password item, a row of a format the depot does not crack as an "other" item the operator can
    still read); the name requests it heard go to an engagement-local artifact and to counts on
    the session; counts alone come back, for the evidence log."""
    requests = [r for r in (found.get("requests") or []) if isinstance(r, dict)]
    captures = [c for c in (found.get("captures") or []) if isinstance(c, dict)]
    origin = f"responder:{session.id}"
    counts = {"hashes": 0, "passwords": 0, "unfiled": 0}
    unfiled_why = ""
    for row in captures[:MAX_CAPTURES]:
        kind, hash_type = responder_tool.classify(row)
        if not kind:
            kind, hash_type = "other", ""       # a Kerberos pre-auth row: kept, for the operator to convert
        who = str(row.get("user") or "")
        realm, _, account = who.rpartition("\\") if "\\" in who else ("", "", who)
        try:
            if kind == "password":
                item = engine.depot.add_manual(
                    "password", str(row["cleartext"]), account=account, realm=realm, origin=origin,
                    tool="responder", found_on=str(row.get("client") or ""),
                    note=f"cleartext sent to the {row.get('module')} capture server",
                )
            else:
                item = engine.depot.add_manual(
                    kind, str(row.get("fullhash") or ""), account=account, realm=realm,
                    hash_type=hash_type, origin=origin, tool="responder", found_on=str(row.get("client") or ""),
                    note="" if kind == "hash" else "a format the depot does not crack: convert it by hand",
                )
        except DepotError as exc:
            counts["unfiled"] += 1
            unfiled_why = unfiled_why or str(exc)[:160]
            continue
        counts["hashes" if kind == "hash" else "passwords" if kind == "password" else "unfiled"] += 1
        session.loot.append(LootRef(kind=kind, loot_id=item["id"], account=account))
    if counts["unfiled"] and not session.loot:
        # every capture was lost on the way to the depot: said, so that it is not read as "nothing came in"
        session.note = (session.note + " | WARNING: " + (unfiled_why or "the depot refused the captures")).strip(" |")
    # the name requests: the network's own text, kept whole in the engagement's directory and as
    # counts on the session; never a line of it in the evidence log
    if requests:
        raw_dir = engine.raw_dir / f"responder-{session.id}"
        try:
            raw_dir.mkdir(parents=True, exist_ok=True)
            (raw_dir / "requests.json").write_text(json.dumps(requests, indent=1), encoding="utf-8")
        except OSError as exc:
            session.note = (session.note + f" | the name requests could not be kept ({type(exc).__name__})").strip(" |")
    session.resolver = responder_tool.summarize({"requests": requests, "captures": captures,
                                                 "truncated": found.get("truncated")})
    return {"requests": len(requests), "answered": session.resolver["answered"],
            "asking_hosts": session.resolver["asking_hosts"], "captures": len(captures),
            "hashes": counts["hashes"], "passwords": counts["passwords"], "unfiled": counts["unfiled"]}


def _ingest(engine, session: RelaySession, payload: dict) -> dict:
    """Route a stopped listener's loot to the depot and record AD-write metadata. Returns a
    SAFE summary (counts + change kinds) for the evidence log. The secret-side bucket -- every
    password, every PFX (base64), every pfx_path -- goes to the depot only and never into the
    summary, the session, or the log."""
    outcome = payload.get("outcome") or {}
    pfx = payload.get("pfx") or {}
    origin = f"relay:{session.id}"
    # krbrelayx: the TGTs it decrypted are KEY MATERIAL. Each ccache goes to the depot as a
    # `ticket` item; the session, the evidence log and the summary get counts and principals only.
    tickets = [row for row in (payload.get("tickets") or []) if isinstance(row, dict)]
    for ticket in tickets:
        b64 = ticket.get("b64")
        if not b64:
            continue
        account = str(ticket.get("account") or "")
        realm = str(ticket.get("realm") or "")
        item = engine.depot.add_manual(
            "ticket", str(b64), account=account, realm=realm,
            origin=f"relay:krbrelayx:{session.id}", tool="krbrelayx",
            label=str(ticket.get("name") or ""), found_on=session.listener_ip,
            note="TGT captured from a coerced authentication with unconstrained delegation",
        )
        session.loot.append(LootRef(kind="ticket", loot_id=item["id"], account=account,
                                    note=str(ticket.get("service") or "")))
    # A saved ticket reported by krbrelayx but absent from the loot dir must not read as nothing.
    missing = sum(1 for row in tickets if not row.get("b64"))
    if missing:
        session.note = (session.note + f" | WARNING: {missing} ticket(s) krbrelayx reported saving were "
                        "not readable from the runner; the workspace is gone").strip(" |")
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
        "tickets": sum(1 for r in session.loot if r.kind == "ticket"),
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
        # a Responder session: counts (what it heard, what it captured, what reached the depot)
        "responder": _ingest_responder(engine, session, payload["responder"]) if isinstance(
            payload.get("responder"), dict) else None,
    }


# What the runner's status answer may tell a session: flags and AD-write metadata, never a secret.
_LIVE_KEYS = ("status", "note", "sam_done", "lsa_done", "exec_done", "cert_minted", "computer_added",
              "landed", "adcs_services", "started", "responder", "tickets")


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
    if isinstance(live.get("responder"), dict):
        # what the Responder session has heard so far: counts and names, kept on the session as
        # the last known state (the stop replaces it with the full count)
        session.resolver = live["responder"]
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


def _close_mitm6(session: RelaySession) -> None:
    """The poisoning process is down (stopped, timed out, or killed): the network state it made is
    gone, so its Left-open entry is closed. mitm6's leases expire within five minutes by design."""
    for change in session.changes:
        if change.kind == "mitm6_poison" and not change.reverted:
            change.reverted = True


async def _remove_pivot_listener(engine, session: RelaySession, operator: str) -> bool:
    """Take the listener_add this session made off its Perch. A failure is LOUD: the change stays
    open in Left open with its revert hint, and the session note says so. Returns whether it is
    gone (also True when the session never made one or it was removed already)."""
    if not session.pivot_id or session.pivot_listener_id is None or session.pivot_listener_removed:
        return True
    gate = getattr(engine, "gate", None)
    pivots = getattr(engine, "pivots", None)
    pivot = pivots.get(session.pivot_id) if pivots is not None else None
    if pivot is None or pivot.status.value != "active":
        # the tunnel that carried the listener is gone: the listener is gone with it
        session.pivot_listener_removed = True
        for change in session.changes:
            if change.kind == "pivot_listener" and not change.reverted:
                change.reverted = True
        return True
    try:
        if gate is None:
            raise RuntimeError("no gate client is configured")
        await gate.remove_listener(session.pivot_id, session.pivot_listener_id)
    except Exception as exc:  # noqa: BLE001 -- kept on the session as an open listener
        hint = next((c.revert_hint for c in session.changes
                     if c.kind == "pivot_listener" and not c.reverted), "")
        session.note = (session.note + " | WARNING: the listener on pivot "
                        f"{session.pivot_id} (#{session.pivot_listener_id}) was NOT removed ({exc}); "
                        f"it stays in Left open -- close it by hand: {hint}").strip(" |")
        return False
    session.pivot_listener_removed = True
    for change in session.changes:
        if change.kind == "pivot_listener" and not change.reverted:
            change.reverted = True
    engine.evidence.append(
        "relay_pivot_listener_removed",
        {"session": session.id, "pivot_id": session.pivot_id,
         "listener_id": session.pivot_listener_id, "operator": operator},
        operator=operator,
    )
    return True


async def stop_relay(engine, relay_store, session_id: str, operator: str = "operator") -> RelaySession:
    """Tear the listener down, ingest its loot (secrets->depot, AD writes->ChangeRecords), stop."""
    from .engine import PlaybookError

    session = relay_store.get(session_id)
    if session is None:
        raise PlaybookError("unknown relay session")
    payload: dict = {}
    # A listener that died is still asked: the runner keeps its record and whatever it wrote until
    # it is stopped, and that is the only way its loot is collected.
    try:
        if session.runner_sid and session.status in (RelayStatus.listening, RelayStatus.failed):
            payload = await engine.runner.relay_stop(session.runner_sid)
            # A failure here propagates on purpose: the session stays "listening" (the listener may be
            # up), so the kill switch keeps trying to tear it down.
    finally:
        # The Perch forwarder is taken off even if the runner would not answer: with no relay
        # behind it, an inbound coercion lands nowhere, and it must not outlive the session.
        await _remove_pivot_listener(engine, session, operator)
        _close_mitm6(session)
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
    failed = []
    for session in relay_store.live():
        listener_removed = True
        try:
            payload = await runner.relay_stop(session.runner_sid) if session.runner_sid else {}
        except Exception:
            session.note = "Shutdown unconfirmed. Retry the kill switch."
            failed.append(session.id)
            continue
        else:
            session.runner_sid = ""
        finally:
            try:
                if not await _remove_pivot_listener(engine, session, "kill-switch"):
                    listener_removed = False
                    failed.append(session.id)
            except Exception:
                listener_removed = False
                failed.append(session.id)
        _close_mitm6(session)
        try:
            _ingest(engine, session, payload)
        except Exception:
            failed.append(session.id)
        if not listener_removed:
            if "Shutdown unconfirmed" not in session.note:
                session.note = (session.note + " | Shutdown unconfirmed. Retry the kill switch.").strip(" |")
            continue
        session.status = RelayStatus.stopped
        session.note = (session.note + " | stopped by kill switch").strip(" |")
        stopped.append(session.id)
    relay_store.save()
    if stopped:
        engine.evidence.append("relay_kill_switch", {"stopped": stopped}, operator="kill-switch")
    if failed:
        raise RuntimeError("relay shutdown incomplete")
    return stopped
