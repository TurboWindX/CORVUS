"""The fence between a crow and the plan queue.

A crow is a worker model that reads text from the target. Everything it proposes is therefore
written under the influence of that text, and its token is bound to a slice (the addresses its
task names) and a list of tools. `murder.py` checks a call's target arguments against the slice;
that check reads argument NAMES, and an argument can carry an address under a name it does not
know (a victim, a listener, a linked server, a name in a UNC path). So the check that counts is
made here, on what the harness itself computed: the plan's `targets`, the networks the scope
policy allowed, whatever they were called in the call.

A plan enters the queue at one door (`store.plans[...] = plan`, at the end of every create
function). `PlanDoor` is that door. When the caller is a crow:

  * a plan with a target outside its slice is REFUSED: nothing is stored, the tool's answer is
    the refusal (the same sentence as a refused call, which ends the crow: workers.py), and one
    `crow_refused` record says what was asked and why it was refused;
  * a plan inside the slice is kept, is marked as that crow's (`requested_by`, which the GUI
    shows), and never runs under a mandate or an autonomy level (autonomy.py asks the same
    question again): a crow proposes, the operator decides.

The worker's rules, the tool allowlist and the argument check stay where they are. This is the
last lock, not the first.
"""

from __future__ import annotations

import contextlib
from typing import Any, Callable, Iterable

from .models import Plan
from .murder import current_crow

# how a crow that core refused is recorded as ended (workers.py writes it, the proposer reads it)
REFUSED_BY_CORE = "stopped: core refused a call ("
# how a plan says who proposed it when a crow did (the GUI prints "by <requested_by>")
CROW_PREFIX = "crow:"


class CrowRefusal(ValueError):
    """A crow asked for a plan outside its slice. ValueError, as every plan error is."""


def fence(plan: Plan, evidence: Any = None) -> str:
    """Check one plan against its caller's slice. Returns "" when the caller is not a crow or the
    plan is inside the slice; raises CrowRefusal otherwise. A crow with no addresses (not pinned
    to any) is not fenced on targets: what it may do is then only its list of tools."""
    lease = current_crow()
    if lease is None:
        return ""
    plan.requested_by = f"{CROW_PREFIX}{lease.name}"
    checked = plan.targets or plan.requested_targets
    outside = [target for target in checked if not lease.allows_target(target)]
    if not outside:
        return ""
    shown = ", ".join(outside[:8]) + (f" and {len(outside) - 8} more" if len(outside) > 8 else "")
    if evidence is not None:
        # counts, names and networks: never an argument of the call
        with contextlib.suppress(Exception):  # the record must never cost the refusal itself
            evidence.append(
                "crow_refused",
                {
                    "crow": lease.crow_id,
                    "murder": lease.murder_id,
                    "name": lease.name,
                    "playbook": plan.playbook,
                    "kind": plan.kind,
                    "requested": [str(t) for t in plan.requested_targets[:32]],
                    "outside": outside[:32],
                    "slice": list(lease.addresses)[:32],
                },
                operator=f"{CROW_PREFIX}{lease.name}",
            )
    raise CrowRefusal(
        f"crow {lease.crow_id} ({lease.name}) refused: the {plan.playbook} plan it asked for covers "
        f"{shown}, which is outside its slice ({', '.join(lease.addresses)}). Nothing was created. "
        "Do not work around this: report it in NOT DONE."
    )


class PlanDoor(dict):
    """The plan queue, as a dict that fences what a crow puts into it. Not a crow's call: a plain
    dict's behaviour, unchanged."""

    def __init__(self, items: Iterable = (), evidence: Callable[..., None] | None = None) -> None:
        super().__init__(items)
        self.evidence = evidence

    def __setitem__(self, plan_id: str, plan: Any) -> None:
        if isinstance(plan, Plan):
            fence(plan, self.evidence)
        super().__setitem__(plan_id, plan)

    def update(self, *args: Any, **kwargs: Any) -> None:
        for key, value in dict(*args, **kwargs).items():
            self[key] = value

    def setdefault(self, plan_id: str, default: Any = None) -> Any:
        if plan_id in self:
            return self[plan_id]
        self[plan_id] = default
        return default


def install(store: Any, evidence: Any) -> None:
    """Put the door on a store's plan queue (once; the plans it already holds are kept)."""
    if not isinstance(store.plans, PlanDoor):
        store.plans = PlanDoor(store.plans, evidence=evidence)
