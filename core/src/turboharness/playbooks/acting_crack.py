"""crack: recover the passwords of hashes the depot already holds, as a plan (The Hacker Recipes
ad/movement/credentials/cracking; MITRE ATT&CK T1110.002, Password Cracking).

The runner runs hashcat on them with rockyou (and, optionally, a rule set), with no time limit: the
plan ends when every hash is cracked or the wordlist is exhausted, or when the operator stops it.
Each password is stored in the depot the moment it is found, linked to every account whose hash it
was. So nothing found is lost by stopping, and the assistant can go on with a password while the
rest is still running.

HYGIENE: the only place a recovered password is handled is _apply. It goes to the depot; the plan,
the artifact and the evidence log get counts and account names.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import uuid
from datetime import datetime, timezone

from ..depot import LootKind
from ..loot_parsers import HASH_TYPES, hashcat_mode
from ..models import Plan, PlanStatus, StepState, Transport
from ..policy.scope import Verdict
from ..tools import cracker, nmap
from . import acting
from .acting import Acting, IngestResult

DEFAULT_LIMIT = 2000
TOOL = "hashcat"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _account(item) -> str:
    return f"{item.realm}\\{item.account}" if item.realm and item.account else item.account


def _crackable(item) -> bool:
    """A hash hashcat has a mode for -- read off the depot's metadata, nothing revealed."""
    return item.kind is LootKind.hash and hashcat_mode(item.hash_type or "") is not None


def select(engine, loot_ids: list[str] | None = None, kinds: list[str] = (), *,
           include_machine: bool = False, limit: int = DEFAULT_LIMIT) -> tuple[list, int]:
    """The hashes a crack plan is for: the ones named, or every hash in the depot that hashcat can
    work on and that is not cracked yet. Blank passwords (nothing to find) are left out, and so are
    machine-account hashes unless asked for: no wordlist holds them. Returns the hashes, at most
    `limit` of them, and how many more were eligible beyond the limit."""
    depot = engine.depot
    if depot is None:
        raise _error("crack needs the depot")
    for kind in kinds:
        if kind not in HASH_TYPES:
            raise _error(f"unknown hash type: {kind}. The depot's types are: " + ", ".join(sorted(HASH_TYPES)))
    if loot_ids:
        chosen = []
        for loot_id in loot_ids:
            item = depot.items.get(loot_id)
            if item is None:
                raise _error(f"unknown depot item: {loot_id}")
            if not _crackable(item):
                what = item.kind.value + (f"/{item.hash_type}" if item.hash_type else "")
                raise _error(
                    f"depot item {loot_id} (a {what}) is not a hash hashcat can crack: "
                    "name depot items of kind hash whose type has a hashcat mode (loot_list)")
            chosen.append(item)
    else:
        chosen = [
            item for item in depot.items.values()
            if _crackable(item) and not item.cracked_as and "blank" not in item.tags
            and (include_machine or "machine" not in item.tags)
        ]
    chosen = [item for item in chosen if not kinds or item.hash_type in kinds]
    if loot_ids or limit <= 0 or len(chosen) <= limit:
        return chosen, 0
    return chosen[:limit], len(chosen) - limit


def _target(item) -> str | None:
    """The address a hash was found on, as a plain address: `found_on` may name a range."""
    for place in item.found_on:
        try:
            return str(ipaddress.ip_address(place.split("/", 1)[0].strip()))
        except ValueError:
            continue
    return None


def _error(message: str):
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    return PlaybookError(message)


def _summary(engine, plan, step, state: dict) -> dict:
    """How the run stands: counts, account names and hashcat's progress. Nothing that opens an
    account -- it is built from the depot's metadata and the runner's progress numbers alone."""
    spec = cracker.CrackSpec(**step.acting)
    items = [item for loot_id in spec.loot_ids if (item := engine.depot.items.get(loot_id)) is not None]
    by_type: dict[str, dict[str, int]] = {}
    for item in items:
        row = by_type.setdefault(item.hash_type or "unknown", {"hashes": 0, "cracked": 0})
        row["hashes"] += 1
        row["cracked"] += item.cracked_as is not None
    cracked = [item for item in items if item.cracked_as]
    live = state.get("live") if isinstance(state.get("live"), dict) else {}
    # What the runner reported about each hashcat run, kept to the fields that are numbers and
    # short words: it is the runner's own summary, but it crossed a network to get here.
    attempts = []
    for attempt in state.get("attempts") or []:
        if not isinstance(attempt, dict):
            continue
        row = {key: value for key, value in attempt.items()
               if key in ("mode", "name", "hashes", "unique", "status", "speed", "not_loaded")
               and isinstance(value, (int, str)) and not isinstance(value, bool) and len(str(value)) <= 80}
        row["ended"] = attempt.get("ended") is True
        row["recovered"] = [n for n in attempt.get("recovered") or [] if isinstance(n, int)][:2]
        attempts.append(row)
    return {
        "hashes": len(items),
        "cracked": len(cracked),
        "by_type": by_type,
        "accounts_cracked": sorted({_account(item) for item in cracked if item.account}),
        "wordlist": spec.wordlist,
        "rules": spec.rules,
        "target": spec.target,
        "attempts": attempts,
        "progress": {
            "status": str(live.get("status", ""))[:40],
            "speed": str(live.get("speed", ""))[:40],
            "recovered": [n for n in live.get("recovered") or [] if isinstance(n, int)][:2],
            "wordlist": [n for n in live.get("progress") or [] if isinstance(n, int)][:2],
        },
    }


def _apply(engine, plan, step, state) -> dict:
    """Called while the job runs and once more at the end, with the runner's state of it. Stores the
    passwords found since the last call, reports progress, and returns what it saw as secrets -- the
    hashes and the passwords -- for _run_acting to keep out of every error text. Everything it puts
    on the plan and in the evidence log is counted here, off the depot: names and numbers."""
    state = state if isinstance(state, dict) else {}
    found = [entry for entry in state.get("cracked") or [] if isinstance(entry, dict)]
    secrets = {f"hash:{entry.get('id')}": str(entry.get("hash", "")) for entry in found}
    secrets.update({f"password:{entry.get('id')}": str(entry.get("password", "")) for entry in found})
    spec = cracker.CrackSpec(**step.acting)
    before = {loot_id for loot_id in spec.loot_ids
              if (item := engine.depot.items.get(loot_id)) is not None and item.cracked_as}
    if found:
        batch = engine.depot.crack_apply(found, origin=f"crack:{plan.id}", tool=TOOL)
        after = {loot_id for loot_id in spec.loot_ids
                 if (item := engine.depot.items.get(loot_id)) is not None and item.cracked_as}
        if after - before:
            engine.evidence.append("hashes_cracked", {
                "plan": plan.id, "step": step.id, "batch": batch,
                "accounts": sorted({_account(engine.depot.items[loot_id]) for loot_id in after - before
                                    if engine.depot.items[loot_id].account}),
            }, operator="runner")
    summary = _summary(engine, plan, step, state)
    # Structural, like the check on the command: a recovered password must not reach the plan or
    # the log, whatever a summary was built from. A password that is all digits is not looked for:
    # progress numbers would match it by coincidence.
    text = json.dumps(summary, default=str)
    wanted = set(spec.loot_ids)
    names = {form for item in engine.depot.items.values() if item.id in wanted
             for form in (item.account.lower(), item.realm.lower())}
    for secret in secrets.values():
        if len(secret) < 4 or secret.isdigit() or secret.lower() in names:
            continue
        if any(form in text for form in (secret, secret.lower(), secret.upper())):
            raise _error("refusing to record a crack result that still contains a password or a hash")
    step.result = summary
    entry = engine.activity.get(plan.id)
    if entry is not None:
        modes = len({item.hashcat_mode for loot_id in spec.loot_ids
                     if (item := engine.depot.items.get(loot_id)) is not None}) or 1
        part = summary["progress"]["wordlist"]
        along = part[0] / part[1] if len(part) == 2 and part[1] else 0.0
        finished = sum(1 for attempt in summary["attempts"] if attempt.get("ended"))
        entry["percent"] = round(100 * min(finished + along, modes) / modes, 1) if summary["attempts"] or part else None
        speed = f", {summary['progress']['speed']}" if summary["progress"]["speed"] else ""
        entry["task"] = f"hashcat: {summary['cracked']} of {summary['hashes']} recovered{speed}"
    engine.store.save()
    return secrets


def _crack_ingest(engine, plan, step, raw) -> IngestResult:
    """The end of the run: the last read of what hashcat wrote (already stored by _apply), then
    the artifact on disk, the plan and the evidence log -- counts and account names only."""
    _apply(engine, plan, step, raw)
    summary = dict(step.result or {})
    raw_dir = engine.raw_dir / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / f"{step.id}.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    modes = ",".join(str(attempt["mode"]) for attempt in summary["attempts"] if "mode" in attempt)
    return IngestResult(evidence=dict(summary), result=dict(summary), coverage_ports=modes or "hashcat")


acting.register(Acting(
    kind="crack",
    tool=TOOL,
    mode="crack",
    coverage_check="crack",
    reveal=False,
    reveal_many=True,
    needs_directory=False,
    spec_of=lambda step: cracker.CrackSpec(**step.acting),
    build_request=lambda spec, revealed: spec.to_request(revealed),
    masked_command=lambda request: cracker.render_commands(request),
    started_extra=lambda spec, request: {
        "target": request.target,
        "hashes": len(request.hashes),
        "modes": list(cracker.by_mode(request)),
        "wordlist": request.wordlist,
        "rules": request.rules,
    },
    run=lambda runner, request, live: runner.run_crack(request, live=live),
    ingest=_crack_ingest,
    live=_apply,
))


def create_crack(
    engine,
    *,
    loot_ids: list[str] | None = None,
    kinds: list[str] = (),
    target: str | None = None,
    wordlist: str = "rockyou.txt",
    rules: str | None = None,
    include_machine: bool = False,
    limit: int = DEFAULT_LIMIT,
    requested_by: str = "brain",
) -> Plan:
    """Crack hashes the depot holds, as a plan. With no loot_ids it takes every hash that is not
    cracked yet and that hashcat has a mode for. Nothing is revealed to create the plan: the
    selection is read off the depot's metadata, and the hashes themselves only when the plan runs.
    The policy target is `target`, or where the first hash was found. Intrusive -- a credential
    attack -- so scope, the autonomy ceiling and operator approval gate it like any other."""
    from .engine import PlaybookError  # local import avoids an import cycle at module load

    if "crack" not in engine.playbooks:
        raise PlaybookError("the crack playbook is not available")
    running = [other.id for other in engine.store.plans.values()
               if other.kind == "crack" and other.status in (PlanStatus.running, PlanStatus.approved)]
    if running:
        raise PlaybookError(f"a crack plan is already running ({', '.join(running)}): stop it, or wait for it to end")
    items, left_out = select(engine, loot_ids, list(kinds), include_machine=include_machine, limit=limit)
    if not items:
        raise PlaybookError(
            "nothing to crack: the depot holds no uncracked hash that hashcat has a mode for"
            + ("" if include_machine else " (machine-account hashes are left out unless include_machine is set)"))
    where = target or next((place for place in (_target(item) for item in items) if place), None)
    if not where:
        raise PlaybookError(
            "crack needs `target`, the address the hashes came from: none of them records where it was found")
    try:
        spec = cracker.CrackSpec(
            loot_ids=[item.id for item in items], target=where, wordlist=wordlist, rules=rules,
        )
    except ValueError as exc:
        raise PlaybookError(str(exc).replace("Value error, ", "")) from exc

    action_class = spec.action_class()
    scope = engine._scope()
    try:
        part = scope.partition(spec.target, action_class)
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    allowed = part.networks(Verdict.allow) + part.networks(Verdict.ask)

    status, note = PlanStatus.pending_approval, ""
    if not allowed:
        status, note = PlanStatus.blocked, f"The scope policy does not allow password cracking for {spec.target}."
    if left_out:
        note = (note + " | " if note else "") + (
            f"{left_out} more uncracked hashes are not in this run (the limit is {limit}): "
            "crack again when it ends.")

    types: dict[str, int] = {}
    for item in items:
        types[item.hash_type or "unknown"] = types.get(item.hash_type or "unknown", 0) + 1
    how = wordlist + (f" + {rules}" if rules else "")
    step = StepState(
        id="crack", title=f"Crack {len(items)} hashes with hashcat ({how})", tool=TOOL,
        targets_from="plan.targets", acting=spec.model_dump(mode="json"),
    )
    if status is PlanStatus.pending_approval:
        step.command = engine.preview("crack", spec)
    plan = Plan(
        id=f"plan-{uuid.uuid4().hex[:8]}",
        playbook="crack",
        title=f"Crack {len(items)} hashes: {', '.join(f'{v} {k}' for k, v in sorted(types.items()))} ({how})",
        kind="crack",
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
            "plan": plan.id, "playbook": "crack", "kind": "crack",
            "requested": plan.requested_targets, "allowed": plan.targets,
            "hashes": len(items), "by_type": types, "wordlist": wordlist, "rules": rules,
            "selection_sha256": hashlib.sha256("\n".join(sorted(spec.loot_ids)).encode()).hexdigest()[:16],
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
