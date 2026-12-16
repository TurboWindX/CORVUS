"""The acting layer's open registry: one descriptor per tool, one lifecycle for all.

An "acting" plan runs a single external tool against the engagement under the same
governance as a scan — scope, the autonomy level/mandate, and the egress lock all key
off the plan's target and action class — and then ingests what the tool produced. The
collector (collect), the unauthenticated enum + AS-REP roast (enum) and the ADCS finder
(certipy_find) are all this shape; the only parts that differ per tool are gathered into
an `Acting` descriptor, and `PlaybookEngine._run_acting` runs every one of them.

The registry is OPEN: a tool registers its descriptor from its own module with `register`,
so a new acting plan kind is added without editing the engine. That does not weaken the
one guarantee that matters, because every descriptor still flows through `_run_acting`:

  * The revealed secret is a local in `_run_acting`; it reaches the runner request and
    nothing else. `_run_acting` asserts the secret never appears in the masked command it
    is about to log.
  * `ingest` is the ONLY place a descriptor sees the tool's raw output (hashes, a zip,
    certificate data). It consumes the raw, does every depot/directory write itself, and
    returns an `IngestResult` that carries only already-projected safe fields (counts,
    account names, record ids). `_run_acting` logs `IngestResult.evidence` and never the
    raw, so a tool physically cannot hand the evidence log a secret.

Two more, for the tool that needs them:

  * A tool may take a LIST of depot items rather than one (`reveal_many`; the crack tool
    takes the hashes it was created for). They are revealed in batches of the size the depot
    allows for one read, the request is built from them with `build_request(spec, revealed)`,
    and every value revealed is a secret to the same hygiene checks.
  * A long-running tool may report while it runs (`live`): the client hands it the runner's
    state as it changes, and it returns the secrets that state has shown, which join the ones
    the failure path stars out. It does the depot writes itself, as `ingest` does, and keeps
    what it puts on the plan to counts and names. What is reported is already stored when the
    operator stops the plan, so a stop costs nothing of what was found.

So authorization for what a tool does is the operator's (and belongs in whoever registers
it); the hygiene of how its output is recorded is structural here, the same for every tool.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Awaitable, Callable


class ReadOutcome(Enum):
    """Quality of returned data, independent of whether execution finished."""

    confirmed = ("complete", "confirmed")
    interrupted = ("partial", "interrupted")
    truncated = ("partial", "truncated")
    denied = ("failed", "denied")
    timeout = ("failed", "timeout")
    unrecognized = ("unverified", "unrecognized")
    ambiguous_empty = ("unverified", "ambiguous_empty")
    untested = ("unverified", "untested")


@dataclass
class IngestResult:
    """What an acting step leaves behind once `ingest` has consumed the tool's raw output.

    Every field here is safe to log and to show: counts, names, record ids. The raw output
    is consumed inside `ingest` and is never stored on this object, which is why the evidence
    projector below cannot carry a secret even in principle.
    """

    evidence: dict = field(default_factory=dict)  # the step_finished payload: counts / accounts / ids only
    result: dict = field(default_factory=dict)    # step.result: what the GUI shows
    coverage_ports: str = ""                       # the coverage ledger's "ports" slot for this tool
    # Set when the tool tried nothing (the lockout governor held every account back): why. The plan
    # ends done and says so, and no coverage is recorded: what was not tried was not checked.
    untested: str = ""
    # A complete read requires affirmative evidence from the producer. Absence of
    # an error or an empty list alone does not establish completeness.
    read_outcome: ReadOutcome | None = None

    def project(self, *, empty: str = "") -> tuple[dict, dict]:
        """Give the plan and audit log the same qualification without copying raw data."""
        outcome = self.read_outcome
        listed = self.result.get("listed")
        if self.untested:
            outcome = ReadOutcome.untested
        elif outcome in (None, ReadOutcome.confirmed):
            if self.result.get("truncated") or (
                isinstance(listed, dict) and (listed.get("cut") or listed.get("truncated"))
            ):
                outcome = ReadOutcome.truncated
            elif empty and outcome is None:
                outcome = ReadOutcome.ambiguous_empty
        fields: dict[str, Any] = {}
        if outcome is ReadOutcome.ambiguous_empty and empty:
            fields["came_back_empty"] = empty
        if outcome is not None:
            state, reason = outcome.value
            fields["completeness"] = {"state": state, "reason": reason}
        if not fields:
            return self.result, self.evidence
        return {**self.result, **fields}, {**self.evidence, **fields}


# ingest(engine, plan, step, raw) -> IngestResult. engine is the PlaybookEngine, passed in
# rather than imported, so this module stays free of an engine import (no cycle).
IngestFn = Callable[[Any, Any, Any, Any], IngestResult]

# live(engine, plan, step, state) -> {label: secret} | None, while the tool runs. `state` is what
# the runner has on the job so far (the same dictionary the final result is read from). What it
# returns is added to the secrets `_run_acting` keeps out of every error text.
LiveFn = Callable[[Any, Any, Any, Any], dict | None]


@dataclass
class Acting:
    """The per-tool parts of an acting plan. Everything else is `_run_acting`."""

    kind: str                                      # plan.kind, e.g. "collect", "enum", "certipy_find"
    tool: str                                      # the evidence "tool" tag
    mode: str                                      # the activity feed's "mode"/"task" label
    coverage_check: str                            # the coverage ledger's "check" label for this tool
    reveal: bool                                   # does it need a depot secret revealed into the request?
    needs_directory: bool                          # does `ingest` write to the directory layer?
    spec_of: Callable[[Any], Any]                  # step -> the tool's persisted spec (secret-free)
    build_request: Callable[..., Any]              # (spec, **secret) -> the runner request
    masked_command: Callable[[Any], str]           # request -> the operator-facing command, secret starred
    started_extra: Callable[[Any, Any], dict]      # (spec, request) -> extra, secret-free step_started fields
    run: Callable[..., Awaitable[Any]]             # (runner, request[, live]) -> raw output (held only in _run_acting)
    ingest: IngestFn                               # (engine, plan, step, raw) -> IngestResult; all writes here
    reveal_many: bool = False                      # a LIST of depot items instead of one: build_request(spec, revealed)
    live: LiveFn | None = None                     # reports while it runs; `run` then also takes live=


_REGISTRY: dict[str, Acting] = {}


def register(acting: Acting) -> None:
    """Add a tool's descriptor. Called from the tool's own module at import time."""
    if acting.kind in _REGISTRY and _REGISTRY[acting.kind] is not acting:
        raise ValueError(f"acting kind already registered: {acting.kind!r}")
    _REGISTRY[acting.kind] = acting


def get(kind: str) -> Acting | None:
    """The descriptor for a plan kind, or None when the kind is not an acting plan."""
    return _REGISTRY.get(kind)


def kinds() -> list[str]:
    return sorted(_REGISTRY)
