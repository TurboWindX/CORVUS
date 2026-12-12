"""The relay session lifecycle objects, kept off models.py (which c6 owns) on purpose.

A RelaySession is NOT a Plan. A Plan is one-shot (pending -> approved -> running -> done); a relay
session is a long-lived listener plus N coercions at N victims plus a manual stop. "done" has no
meaning for a hand-stopped listener, and each coercion is a SEPARATE intrusive act at a SEPARATE
target that must be gated on its own. So this is its own small lifecycle (listening | stopped |
failed), with a CoerceRecord per fire.

But it does NOT reimplement any gating. It carries exactly the fields the shared decision core reads
(action_class, a playbook-style id, targets, an id, a decided_by slot) so start_relay / coerce call
the same ScopeEngine, the same autonomy mandate logic (_decide_for / used / still_valid), the same
_scope_worsened, and the same evidence log that a Plan does. Single source for the security code.

PLAYBOOK GRANULARITY: the mandate matches on `playbook`, and here that is per-scenario — "relay:
<scenario>" (e.g. relay:adcs_esc8). A mandate listing the bare umbrella "relay" covers every
relay:* scenario (the operator's "one intrusive relay mandate covers all relay, like DCSync"); a
mandate listing a specific "relay:adcs_esc8" is the narrow future knob. The umbrella match lives in
the shared autonomy code (c6's), not here.

AD-WRITE scenarios (RBCD, shadow credentials) leave state in the directory. Every such write is a
ChangeRecord: metadata only (what / where / when / how to revert), NEVER a secret. A secret the
write yields (a minted cert) is separate depot loot referenced by a LootRef. The change-records are
what a teardown reads to undo the session; a relay that writes an RBCD edge it cannot describe how
to revert orphans a backdoor.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field

from .policy.scope import ActionClass, Partition
from .tools.relay import RESPONDER_SCENARIOS, CoercionMethod, RelayStartSpec, Scenario

PLAYBOOK_PREFIX = "relay"  # the umbrella id; a scenario's playbook is f"{PLAYBOOK_PREFIX}:{scenario}"
RESPONDER_PREFIX = "responder"   # Responder scenarios are their own family: a "relay" mandate does not cover them


def playbook_id(scenario: Scenario) -> str:
    if scenario in RESPONDER_SCENARIOS:
        return f"{RESPONDER_PREFIX}:{scenario.value[len('responder_'):]}"
    return f"{PLAYBOOK_PREFIX}:{scenario.value}"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _uid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


class RelayStatus(str, Enum):
    pending_approval = "pending_approval"  # the listener is gated, not yet up
    listening = "listening"                # the listener is up on the runner
    stopped = "stopped"                    # torn down (by the operator or on shutdown)
    blocked = "blocked"                    # scope denied the relay target; never came up
    failed = "failed"                      # the listener failed to start / died


class CoerceStatus(str, Enum):
    pending_approval = "pending_approval"  # the fire is gated, not yet sent
    fired = "fired"                        # the coercion was sent to the victim
    caught = "caught"                      # a relay landed, best-effort correlated to this fire
    blocked = "blocked"                    # scope denied the victim at fire time
    failed = "failed"                      # the coercion errored


class ChangeRecord(BaseModel):
    """An Active Directory write the session made. METADATA ONLY — never a secret. This is what the
    teardown reads to revert, and what the operator reads to report what was left behind."""

    model_config = ConfigDict(extra="forbid")

    kind: str                   # "rbcd" | "shadowcred" | "computer_added"
    object: str                 # the sAMAccountName / DN the change was written to
    value: str = ""             # e.g. the computer added, the delegated account (metadata, not secret)
    when: datetime = Field(default_factory=_now)
    revert_hint: str = ""       # human-readable: how to undo this change
    reverted: bool = False


class LootRef(BaseModel):
    """A pointer to loot a relay produced. The secret itself is in the depot (encrypted); this holds
    only the depot id + metadata, so a LootRef is always safe to log."""

    model_config = ConfigDict(extra="forbid")

    kind: str                   # "hash" | "cert" | "finding"
    loot_id: str | None = None  # the depot item id, when a secret was stored there
    account: str = ""           # whose secret (metadata)
    note: str = ""              # metadata only, never the secret value


class CoerceRecord(BaseModel):
    """One coercion fire against one victim: its own gated intrusive act. Carries the fields the
    shared decision core reads for a per-fire re-gate (action_class is implicit intrusive; targets =
    [victim]; an id and a decided_by for mandate tracking; the scope pieces for _scope_worsened)."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: _uid("coerce"))
    victim: str
    method: CoercionMethod
    status: CoerceStatus = CoerceStatus.pending_approval
    # the GatedAction fields (so the coercion can be tracked by autonomy.used exactly like a session)
    action_class: ActionClass = ActionClass.intrusive
    playbook: str = ""                                 # its session's "relay:<scenario>"
    targets: list[str] = Field(default_factory=list)   # [victim net], gated at fire time
    scope: list[Partition] = Field(default_factory=list)
    decided_by: str | None = None                      # "mandate:<name>" | operator | None
    credential_id: str = ""                            # the depot item used to trigger (no secret)
    fired_at: datetime | None = None
    note: str = ""


class RelaySession(BaseModel):
    """A relay listener and everything it produced. The gated-action for START exposes action_class,
    playbook (relay:<scenario>), targets (the relay target), id and decided_by to the shared decision
    core; it has NO scan profile (c6's decision core tolerates its absence — a relay is not nmap-
    paced, the intrusive-class ceiling is its gate). Persisted by the relay store."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: _uid("relay"))
    scenario: Scenario
    playbook: str                       # f"relay:{scenario}" — the mandate-match id
    start_spec: RelayStartSpec
    action_class: ActionClass = ActionClass.intrusive   # passive for responder_listen: it answers nothing
    status: RelayStatus = RelayStatus.pending_approval

    listener_ip: str
    runner_sid: str = ""                 # the id the RUNNER knows the live listener by (distinct from .id)
    requested_target: str = ""          # the relay target as requested
    targets: list[str] = Field(default_factory=list)   # the allowed relay-target net(s)
    scope: list[Partition] = Field(default_factory=list)
    # A relay bound behind a Perch: the pivot it rides, the listener_add it made there (id and
    # where), and whether that listener has been taken off again. Metadata only.
    pivot_id: str = ""
    pivot_listen_addr: str = ""
    pivot_listen_port: int = 0
    pivot_listener_id: int | None = None
    pivot_listener_removed: bool = False
    decided_by: str | None = None       # "mandate:<name>" | operator | None (listener tracking)
    # krbrelayx: the depot item holding the delegating account's Kerberos key, revealed at bring-up
    # and never stored. Empty for every other scenario (they use no credential of ours).
    credential_id: str = ""

    created: datetime = Field(default_factory=_now)
    approved_by: str | None = None
    # what the runner last said about the live listener (metadata only: flags and AD writes), and
    # the tail of what an smb_exec relay's command printed (the target's text; a bounded sample)
    live: dict = Field(default_factory=dict)
    exec_output: str = ""
    # what an mssql_query relay's statements printed (the target's text; a bounded sample)
    query_output: str = ""
    requested_by: str = "brain"

    coercions: list[CoerceRecord] = Field(default_factory=list)
    loot: list[LootRef] = Field(default_factory=list)
    changes: list[ChangeRecord] = Field(default_factory=list)   # AD-writes, read by teardown
    # A Responder session's findings that are not secrets: how many name requests it heard, from how
    # many hosts, for which names (the network's own text: shown framed), and how many
    # authentications it captured. What was captured is in the depot, as LootRefs.
    resolver: dict = Field(default_factory=dict)
    note: str = ""

    def is_ad_write(self) -> bool:
        return self.start_spec.is_ad_write()

    def open_changes(self) -> list[ChangeRecord]:
        """AD-writes not yet reverted — what a teardown must undo or hand to the operator."""
        return [c for c in self.changes if not c.reverted]

    def coerce_address(self) -> tuple[str, int]:
        """Where a coercion must point: the Perch's listener when the relay is behind a pivot, else
        the runner-side listener (port 0 = the tool's own default)."""
        if self.pivot_id and self.pivot_listen_addr:
            return self.pivot_listen_addr, self.pivot_listen_port
        return self.listener_ip, 0
