"""Autonomy levels and mandates.

By default nothing the assistant proposes runs until the operator approves it.
A mandate is the operator approving in advance: a bounded permission that says
"these targets, these playbooks, at most this pace, at most N plans, until this
time".  A plan from the assistant that fits inside an active mandate is approved
in the mandate's name; everything else waits for the operator as before.

Only the operator sets the level or creates a mandate (GUI API, behind the
passphrase).  The assistant can read them, nothing more.  The scope policy is
not relaxed by any of this: a mandate approves plans, and a plan only ever
contains what the scope allows.
"""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Protocol, runtime_checkable

from pydantic import BaseModel, Field

from .evidence.log import EvidenceLog
from .models import Mandate
from .murder import current_crow
from .policy.scope import ActionClass, EngagementKind, ScopeEngine, Tier, Verdict
from .store import Store
from .tools.nmap import Profile

RANK = {action: index for index, action in enumerate(ActionClass)}
PACE = {Profile.careful: 0, Profile.normal: 1, Profile.fast: 2}


@runtime_checkable
class GatedAction(Protocol):
    """The minimal surface the autonomy service gates on — satisfied by a Plan and by a relay
    action alike, so the decision logic lives here once and is not duplicated per subsystem.

    A mandate is matched against these fields; decide() reads them, and the caller writes the
    outcome onto the action's own autonomy/decided_by (not done here). `profile` (the nmap pace)
    is OPTIONAL and read via getattr: an action without one (a relay listener, a coercion) skips
    only the pace ceiling — its action-class ceiling and per-target scope checks still apply, so
    skipping pace is not a loophole. The scope policy is never relaxed by any of this.
    """

    id: str
    action_class: ActionClass
    playbook: str
    targets: list[str]
    decided_by: str | None


# Playbooks (or family prefixes before ":") that ALWAYS require direct operator approval —
# never auto-approved by any autonomy level or signed mandate, and never listed in a mandate.
OPERATOR_ONLY_PLAYBOOKS = frozenset({"pivot"})


def _is_operator_only(playbook: str) -> bool:
    family = playbook.split(":", 1)[0]
    return playbook in OPERATOR_ONLY_PLAYBOOKS or family in OPERATOR_ONLY_PLAYBOOKS


def _playbook_covered(playbook: str, listed) -> bool:
    """Is this playbook id covered by a mandate's listed playbooks? An exact match, OR a family
    umbrella: a bare family name (e.g. "relay") covers every namespaced "relay:<scenario>". A
    plain playbook with no colon is only ever matched exactly, so existing ids are unaffected."""
    if playbook in listed:
        return True
    family = playbook.split(":", 1)[0]
    return family != playbook and family in listed


# level -> (name, most intrusive action class that may run without the operator, description)
LEVELS: dict[int, tuple[str, ActionClass | None, str]] = {
    0: ("Advisor", None, "Nothing runs without your approval."),
    1: (
        "Assisted",
        ActionClass.passive,
        "Passive lookups run on their own. Everything else waits for your approval.",
    ),
    2: (
        "Supervised",
        ActionClass.active_safe,
        "Scanning and enumeration run on their own inside a mandate. Intrusive actions wait for your approval.",
    ),
    3: (
        "Unattended",
        ActionClass.intrusive,
        "Everything up to exploitation runs on its own inside a mandate. Destructive actions never do.",
    ),
}
DEFAULT_LEVEL = 1
MAX_HOURS = {EngagementKind.client: 24, EngagementKind.lab: 168, EngagementKind.ctf: 168}

_L3_CLIENT_LOCK = "L3 is locked on client engagements. It is available on lab and CTF engagements."


class AutonomyError(ValueError):
    pass


class MandateRequest(BaseModel):
    name: str = Field(min_length=3, max_length=80)
    targets: list[str] = Field(min_length=1, max_length=64)
    playbooks: list[str] = Field(min_length=1, max_length=64)
    ceiling: ActionClass = ActionClass.active_safe
    max_profile: Profile = Profile.fast
    hours: float = Field(gt=0)
    max_plans: int = Field(ge=1, le=500)
    roe_reference: str = Field(default="", max_length=300)


class AutonomyService:
    def __init__(
        self,
        store: Store,
        evidence: EvidenceLog,
        scope: Callable[[], ScopeEngine],
        playbooks: dict,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self.store = store
        self.evidence = evidence
        self._scope = scope
        self.playbooks = playbooks
        self.clock = clock

    # -- level ---------------------------------------------------------------

    @property
    def level(self) -> int:
        level = self.store.autonomy_level
        while level > 0 and self.lock(level):
            level -= 1
        return level

    @property
    def kind(self) -> EngagementKind:
        return self._scope().config.kind

    def lock(self, level: int) -> str | None:
        """Why this level cannot be selected right now, if it cannot."""
        if level == 3 and self.kind is EngagementKind.client:
            return _L3_CLIENT_LOCK
        return None

    def set_level(self, level: int, operator: str) -> int:
        if level not in LEVELS:
            raise AutonomyError("level must be 0, 1, 2 or 3")
        if level > self.level and (why := self.lock(level)):
            raise AutonomyError(why)
        previous, self.store.autonomy_level = self.level, level
        self.store.save()
        self.evidence.append("autonomy_level", {"from": previous, "to": level}, operator=operator)
        return level

    # -- mandates ------------------------------------------------------------

    def state(self, mandate: Mandate) -> str:
        if mandate.revoked is not None:
            return "revoked"
        if mandate.unlimited:
            return "active"  # an unattended run ends only when the operator stops it
        if mandate.expires is not None and self.clock() >= mandate.expires:
            return "expired"
        if mandate.plans_used >= mandate.max_plans:
            return "used_up"
        return "active"

    def view(self, mandate: Mandate) -> dict:
        return {
            **mandate.model_dump(mode="json"),
            "state": self.state(mandate),
            "plans_left": None if mandate.unlimited else max(0, mandate.max_plans - mandate.plans_used),
        }

    def create(self, request: MandateRequest, operator: str) -> Mandate:
        eff = self.level
        ceiling = LEVELS[eff][1]
        if eff < 2 or ceiling is None:
            raise AutonomyError(
                f"autonomy level is L{eff}; raise it to L2 or L3 before signing a mandate"
            )
        if request.ceiling is ActionClass.destructive:
            raise AutonomyError("destructive actions are never covered by a mandate")
        if RANK[request.ceiling] > RANK[ceiling]:
            raise AutonomyError(
                f"L{eff} allows mandates up to {ceiling.value}, not {request.ceiling.value}"
            )
        kind = self.kind
        if request.hours > MAX_HOURS[kind]:
            raise AutonomyError(f"a mandate on a {kind.value} engagement lasts at most {MAX_HOURS[kind]} hours")
        roe = request.roe_reference.strip()
        if kind is EngagementKind.client and len(roe) < 3:
            raise AutonomyError(
                "client engagement: name the rules-of-engagement clause that permits automated testing"
            )

        for playbook in request.playbooks:
            if _is_operator_only(playbook):
                raise AutonomyError(f"playbook {playbook} always requires direct operator approval and cannot be in a mandate")
            definition = self.playbooks.get(playbook)
            if definition is not None:
                action_class = definition.action_class
            else:
                # A family umbrella ("relay") is a valid entry when loaded playbooks are namespaced
                # under it ("relay:<scenario>"); its action class is the most intrusive in the family.
                family = [d for pid, d in self.playbooks.items() if pid.startswith(f"{playbook}:")]
                if not family:
                    raise AutonomyError(f"unknown playbook: {playbook}")
                action_class = max((d.action_class for d in family), key=lambda a: RANK[a])
            if RANK[action_class] > RANK[request.ceiling]:
                raise AutonomyError(
                    f"playbook {playbook} is {action_class.value}, above this mandate's ceiling"
                )

        engine, targets = self._scope(), []
        for target in request.targets:
            try:
                part = engine.partition(target, ActionClass.active_safe)
            except ValueError as exc:
                raise AutonomyError(f"mandate targets must be addresses or ranges: {exc}") from exc
            outside = [p for p in part.pieces if p.tier not in (Tier.in_scope, Tier.excluded)]
            if outside:
                raise AutonomyError(
                    f"{outside[0].network} is not in scope ({outside[0].tier.value}); "
                    "a mandate can only cover in-scope targets"
                )
            if all(p.tier is Tier.excluded for p in part.pieces):
                raise AutonomyError(f"{part.target} is excluded from this engagement")
            targets.append(part.target)

        now = self.clock()
        mandate = Mandate(
            id=f"m-{uuid.uuid4().hex[:8]}",
            engagement_kind=kind,
            name=request.name.strip(),
            targets=targets,
            playbooks=list(dict.fromkeys(request.playbooks)),
            ceiling=request.ceiling,
            max_profile=request.max_profile,
            max_plans=request.max_plans,
            expires=now + timedelta(hours=request.hours),
            roe_reference=roe,
            created_by=operator,
            created=now,
        )
        self.store.mandates[mandate.id] = mandate
        self.store.save()
        self.evidence.append(
            "mandate_created",
            {
                "mandate": mandate.id,
                "name": mandate.name,
                "targets": mandate.targets,
                "playbooks": mandate.playbooks,
                "ceiling": mandate.ceiling.value,
                "max_profile": mandate.max_profile.value,
                "max_plans": mandate.max_plans,
                "expires": mandate.expires.isoformat(),
                "roe_reference": mandate.roe_reference,
                "level": self.level,
            },
            operator=operator,
        )
        return mandate

    def create_unattended(self, operator: str) -> Mandate:
        """One standing approval that makes L2/L3 actually run unattended: it covers every in-scope
        target and every playbook up to the current level's ceiling, at the standard pace, with NO
        plan cap and NO expiry. It is built from scope, not hand-typed. The operator authorizes once;
        from then on every in-scope plan up to the ceiling rides this mandate with no per-plan prompt,
        and it ends only when the operator stops it — the kill switch (which withdraws every mandate)
        or revoking this one. The scope policy is not relaxed: the mandate only ever covers in-scope
        targets, and each plan still contains only what scope allows. Destructive actions are never
        covered, at any level."""
        eff = self.level
        ceiling = LEVELS[eff][1]
        if eff < 2 or ceiling is None:
            raise AutonomyError(
                f"autonomy level is L{eff}; raise it to L2 or L3 before authorizing an unattended run"
            )
        engine = self._scope()
        targets = list(engine.config.in_scope.cidrs)
        if not targets:
            raise AutonomyError("no in-scope targets to authorize")
        playbooks = sorted(
            pid for pid, d in self.playbooks.items()
            if RANK[d.action_class] <= RANK[ceiling] and not _is_operator_only(pid)
        )
        if not playbooks:
            raise AutonomyError("no playbooks run at or below this level's ceiling")
        auth = engine.config.authorization
        # On a client engagement an unattended run rests on what the engagement file records as the
        # contract or rules-of-engagement reference -- the same requirement every other mandate has,
        # where the operator types the clause. The purpose of the work describes it; it permits
        # nothing, and it is not accepted here in the reference's place.
        roe = (getattr(auth, "reference", "") or "").strip()
        if self.kind is EngagementKind.client and len(roe) < 3:
            raise AutonomyError(
                "client engagement: record the rules-of-engagement reference that permits automated "
                "testing in scope.yaml (authorization.reference) before an unattended run"
            )
        now = self.clock()
        mandate = Mandate(
            id=f"m-{uuid.uuid4().hex[:8]}",
            engagement_kind=self.kind,
            name=f"Unattended run (L{self.level})",
            targets=targets,
            playbooks=playbooks,
            ceiling=ceiling,
            max_profile=Profile.fast,
            max_plans=0,
            unlimited=True,
            expires=None,
            roe_reference=roe,
            created_by=operator,
            created=now,
        )
        self.store.mandates[mandate.id] = mandate
        self.store.save()
        self.evidence.append(
            "mandate_created",
            {
                "mandate": mandate.id,
                "name": mandate.name,
                "targets": mandate.targets,
                "playbooks": mandate.playbooks,
                "ceiling": mandate.ceiling.value,
                "max_profile": mandate.max_profile.value,
                "unlimited": True,
                "expires": None,
                "roe_reference": mandate.roe_reference,
                "level": self.level,
            },
            operator=operator,
        )
        return mandate

    def revoke(self, mandate_id: str, operator: str, reason: str = "revoked by operator") -> Mandate:
        mandate = self.store.mandates.get(mandate_id)
        if mandate is None:
            raise AutonomyError(f"unknown mandate: {mandate_id}")
        if mandate.revoked is None:
            mandate.revoked, mandate.revoked_by, mandate.revoked_reason = self.clock(), operator, reason
            self.store.save()
            self.evidence.append(
                "mandate_revoked", {"mandate": mandate.id, "reason": reason}, operator=operator
            )
        return mandate

    def revoke_all(self, operator: str, reason: str) -> int:
        """Used by the kill switch: releasing it later must not resume unattended work."""
        live = [m for m in self.store.mandates.values() if self.state(m) == "active"]
        for mandate in live:
            self.revoke(mandate.id, operator, reason)
        return len(live)

    # -- decisions -----------------------------------------------------------

    def _live_scope_error(self, mandate: Mandate, action_class: ActionClass, targets: list[str]) -> str | None:
        """A signed range cannot confer permission outside the current scope."""
        scope = self._scope()
        kind = scope.config.kind
        if mandate.engagement_kind is not None and mandate.engagement_kind is not kind:
            return "engagement kind changed since this mandate was signed"
        if kind is EngagementKind.client and len(mandate.roe_reference.strip()) < 3:
            return "client mandate requires a rules-of-engagement reference"
        if not targets:
            return "no targets to authorize"
        for target in targets:
            try:
                pieces = scope.partition(target, action_class).pieces
            except ValueError:
                return "invalid mandate target"
            if not pieces or any(p.tier is not Tier.in_scope or p.verdict is Verdict.deny for p in pieces):
                return f"{target} is not permitted by the current scope"
        return None

    def _mismatch(self, mandate: Mandate, action_class, playbook, targets, profile) -> str | None:
        """Why an action with these fields is not covered by this mandate, or None when it is."""
        state = self.state(mandate)
        if state != "active":
            return state.replace("_", " ")
        if not _playbook_covered(playbook, mandate.playbooks):
            return f"playbook {playbook} not listed"
        if RANK[action_class] > RANK[mandate.ceiling]:
            return f"{action_class.value} is above its ceiling ({mandate.ceiling.value})"
        if profile is not None and PACE[profile] > PACE[mandate.max_profile]:  # relay has no pace
            return f"profile {profile.value} is faster than allowed ({mandate.max_profile.value})"
        allowed = list(ipaddress.collapse_addresses(ipaddress.ip_network(t) for t in mandate.targets if ":" not in t)) + list(
            ipaddress.collapse_addresses(ipaddress.ip_network(t) for t in mandate.targets if ":" in t)
        )
        if error := self._live_scope_error(mandate, action_class, targets):
            return error
        for target in targets:
            net = ipaddress.ip_network(target)
            if not any(a.version == net.version and net.subnet_of(a) for a in allowed):
                return f"{target} is outside its targets"
        return None

    def decide(self, action: GatedAction) -> tuple[str | None, str]:
        """Decide for a whole GatedAction (a Plan, a relay session). Delegates to decide_for; the
        relay subsystem calls decide_for directly for a coercion, whose playbook comes from its
        session rather than from the record."""
        return self.decide_for(
            action.action_class, action.playbook, action.targets,
            profile=getattr(action, "profile", None),
        )

    def decide_for(self, action_class, playbook, targets, *, profile=None) -> tuple[str | None, str]:
        """(who approves, explanation).  None means it waits for the operator.

        The gate over the gated-action fields, identical for a Plan and a relay start/coercion:
        the action-class ceiling, an active mandate, the target scope — one decision path, one
        audit, not a parallel copy per subsystem. profile is optional (relay has no nmap pace);
        its absence skips only the pace ceiling, never the class ceiling or the scope check."""
        waiting = "Waiting for the operator: "
        # A crow proposes; the operator decides. Nothing a worker asks for runs under an autonomy
        # level or a mandate, whatever they cover: the worker reads text from the target.
        lease = current_crow()
        if lease is not None:
            return None, waiting + f"a crow's proposal ({lease.name}) never runs on its own."
        if self.store.kill_switch:
            return None, waiting + "kill switch is engaged."
        if _is_operator_only(playbook):
            return None, waiting + f"{playbook} always requires direct operator approval (never covered by a mandate)."
        eff = self.level
        name, ceiling, _ = LEVELS[eff]
        if ceiling is None or RANK[action_class] > RANK[ceiling]:
            return None, (
                f"{waiting}autonomy level L{eff} ({name}) does not run "
                f"{action_class.value} actions on its own."
            )
        if action_class is ActionClass.passive:
            return f"autonomy:L{eff}", f"Approved automatically: passive action at L{eff}."
        reasons = []
        for mandate in self.store.mandates.values():
            why = self._mismatch(mandate, action_class, playbook, targets, profile)
            if why is None:
                return f"mandate:{mandate.id}", f"Approved automatically by {mandate.id} ({mandate.name})."
            if self.state(mandate) == "active":
                reasons.append(f"{mandate.id}: {why}")
        if not reasons:
            return None, waiting + "no active mandate."
        return None, waiting + "no mandate covers this action (" + "; ".join(reasons) + ")."

    def used(self, approver: str, action: GatedAction) -> None:
        mandate = self.store.mandates.get(approver.removeprefix("mandate:"))
        if mandate is None:
            return
        mandate.plans_used += 1
        mandate.plans.append(action.id)
        self.store.save()
        self.evidence.append(
            "mandate_used",
            {
                "mandate": mandate.id,
                "plan": action.id,
                "plans_used": mandate.plans_used,
                "max_plans": mandate.max_plans,
            },
            operator=approver,
        )

    def still_valid(self, action: GatedAction) -> str | None:
        """Checked before every step of a plan, and before every coercion of a relay session, that
        a mandate approved: a revoked or expired mandate stops in-flight work, listeners included."""
        if not (action.decided_by or "").startswith("mandate:"):
            return None
        mandate = self.store.mandates.get(action.decided_by.removeprefix("mandate:"))
        if mandate is None or mandate.revoked is not None:
            return f"{action.decided_by} was revoked; plan stopped"
        if mandate.expires is not None and self.clock() >= mandate.expires:
            return f"{action.decided_by} expired; plan stopped"
        if self.store.kill_switch:
            return "kill switch is engaged"
        ceiling = LEVELS[self.level][1]
        if ceiling is None or RANK[action.action_class] > RANK[ceiling]:
            return "current autonomy level no longer permits this action"
        return self._live_scope_error(mandate, action.action_class, action.targets)

    # -- engagement spend / turn budgets -------------------------------------

    def sync_usage(self, live_usage: dict | None) -> dict:
        """Merge latest live assistant usage counters into engagement state (monotonic max per key)."""
        if not isinstance(live_usage, dict):
            return dict(self.store.usage)
        changed = False
        for key in ("turns", "input_tokens", "output_tokens", "cache_read_tokens", "cache_creation_tokens"):
            val = live_usage.get(key)
            if isinstance(val, (int, float)) and int(val) > int(self.store.usage.get(key) or 0):
                self.store.usage[key] = int(val)
                changed = True
        cost = live_usage.get("cost_usd")
        if isinstance(cost, (int, float)) and round(float(cost), 6) > round(float(self.store.usage.get("cost_usd") or 0.0), 6):
            self.store.usage["cost_usd"] = round(float(cost), 6)
            changed = True
        last_at = live_usage.get("last_turn_at")
        if isinstance(last_at, str) and last_at and last_at != self.store.usage.get("last_turn_at"):
            self.store.usage["last_turn_at"] = last_at
            changed = True
        if changed:
            self.store.save()
        return dict(self.store.usage)

    def set_budget(
        self,
        *,
        max_turns: int | None,
        max_cost_usd: float | None,
        max_tokens: int | None,
        operator: str,
    ) -> dict:
        if max_turns is not None and (max_turns < 1 or max_turns > 10000):
            raise AutonomyError("max_turns must be between 1 and 10000 (or null for unlimited)")
        if max_cost_usd is not None and (max_cost_usd <= 0 or max_cost_usd > 10000):
            raise AutonomyError("max_cost_usd must be > 0 and <= 10000 (or null for unlimited)")
        if max_tokens is not None and (max_tokens < 1000 or max_tokens > 1_000_000_000):
            raise AutonomyError("max_tokens must be between 1000 and 1000000000 (or null for unlimited)")
        self.store.budget = {
            "max_turns": int(max_turns) if max_turns is not None else None,
            "max_cost_usd": round(float(max_cost_usd), 4) if max_cost_usd is not None else None,
            "max_tokens": int(max_tokens) if max_tokens is not None else None,
        }
        self.store.save()
        self.evidence.append("budget_updated", dict(self.store.budget), operator=operator)
        return self.budget_status()

    @staticmethod
    def add_crow_usage(totals: dict, *, cost_usd: float, usage: dict | None) -> None:
        """Accumulate usage for the caller to commit with its terminal worker records."""
        u = usage if isinstance(usage, dict) else {}
        totals["crow_runs"] = int(totals.get("crow_runs") or 0) + 1
        totals["crow_cost_usd"] = round(
            float(totals.get("crow_cost_usd") or 0.0) + max(0.0, float(cost_usd or 0.0)),
            6,
        )
        totals["crow_input_tokens"] = int(totals.get("crow_input_tokens") or 0) + max(
            0, int(u.get("input_tokens") or 0)
        )
        totals["crow_output_tokens"] = int(totals.get("crow_output_tokens") or 0) + max(
            0, int(u.get("output_tokens") or 0)
        )
        cache_read = u.get("cache_read_input_tokens")
        if cache_read is None:
            cache_read = u.get("cache_read_tokens")
        totals["crow_cache_read_tokens"] = int(totals.get("crow_cache_read_tokens") or 0) + max(
            0, int(cache_read or 0)
        )
        cache_create = u.get("cache_creation_input_tokens")
        if cache_create is None:
            cache_create = u.get("cache_creation_tokens")
        totals["crow_cache_creation_tokens"] = int(
            totals.get("crow_cache_creation_tokens") or 0
        ) + max(0, int(cache_create or 0))

    def reset_usage(self, operator: str) -> dict:
        self.store.usage = {
            "turns": 0,
            "input_tokens": 0,
            "output_tokens": 0,
            "cache_read_tokens": 0,
            "cache_creation_tokens": 0,
            "cost_usd": 0.0,
            "last_turn_at": None,
            "crow_runs": 0,
            "crow_input_tokens": 0,
            "crow_output_tokens": 0,
            "crow_cache_read_tokens": 0,
            "crow_cache_creation_tokens": 0,
            "crow_cost_usd": 0.0,
        }
        self.store.save()
        self.evidence.append("usage_reset", {}, operator=operator)
        return self.budget_status()

    def budget_status(self, live_usage: dict | None = None) -> dict:
        usage = self.sync_usage(live_usage) if live_usage is not None else dict(self.store.usage)
        budget = dict(self.store.budget)
        turns = int(usage.get("turns") or 0)
        brain_cost = float(usage.get("cost_usd") or 0.0)
        crow_cost = float(usage.get("crow_cost_usd") or 0.0)
        cost = round(brain_cost + crow_cost, 4)
        brain_tokens = (
            int(usage.get("input_tokens") or 0)
            + int(usage.get("output_tokens") or 0)
            + int(usage.get("cache_read_tokens") or 0)
            + int(usage.get("cache_creation_tokens") or 0)
        )
        crow_tokens = (
            int(usage.get("crow_input_tokens") or 0)
            + int(usage.get("crow_output_tokens") or 0)
            + int(usage.get("crow_cache_read_tokens") or 0)
            + int(usage.get("crow_cache_creation_tokens") or 0)
        )
        total_tokens = brain_tokens + crow_tokens
        reasons: list[str] = []
        max_turns = budget.get("max_turns")
        max_cost = budget.get("max_cost_usd")
        max_tokens = budget.get("max_tokens")
        if max_turns is not None and turns >= int(max_turns):
            reasons.append(f"turns {turns}/{int(max_turns)}")
        if max_cost is not None and cost >= float(max_cost):
            reasons.append(f"spend ${cost:.2f}/${float(max_cost):.2f}")
        if max_tokens is not None and total_tokens >= int(max_tokens):
            reasons.append(f"tokens {total_tokens:,}/{int(max_tokens):,}")
        return {
            "budget": budget,
            "usage": {
                **usage,
                "cost_usd": cost,
                "brain_cost_usd": round(brain_cost, 4),
                "crow_cost_usd": round(crow_cost, 4),
                "crow_tokens": crow_tokens,
                "total_tokens": total_tokens,
            },
            "exceeded": bool(reasons),
            "reasons": reasons,
        }

    def status(self) -> dict:
        name, ceiling, text = LEVELS[self.level]
        mandates = sorted(self.store.mandates.values(), key=lambda m: m.created, reverse=True)
        return {
            "level": self.level,
            "name": name,
            "runs_without_operator_up_to": ceiling.value if ceiling else None,
            "description": text,
            "engagement_kind": self.kind.value,
            "max_mandate_hours": MAX_HOURS[self.kind],
            "budget": self.budget_status(),
            "levels": [
                {
                    "level": level,
                    "name": n,
                    "ceiling": c.value if c else None,
                    "description": d,
                    "locked": self.lock(level),
                }
                for level, (n, c, d) in LEVELS.items()
            ],
            "mandates": [self.view(m) for m in mandates],
        }
