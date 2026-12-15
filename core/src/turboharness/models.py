"""Plan and step state shared by the store, the playbook engine and the API."""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field

from .policy.scope import ActionClass, EngagementKind, Partition
from .tools.netexec import ReconSpec
from .tools.nmap import NmapMode, NmapRequest, PortRange, Profile
from .tools.sharphound import CollectionSpec


class Transport(str, Enum):
    execute = "execute"  # the runner runs the tool
    render = "render"  # the operator runs the command and brings the output back


class StepStatus(str, Enum):
    pending = "pending"
    running = "running"
    waiting_output = "waiting_output"
    done = "done"
    skipped = "skipped"
    failed = "failed"
    cancelled = "cancelled"


class PlanStatus(str, Enum):
    blocked = "blocked"  # nothing in the request is allowed by scope
    pending_approval = "pending_approval"
    approved = "approved"
    running = "running"
    waiting_output = "waiting_output"
    done = "done"
    rejected = "rejected"
    failed = "failed"
    cancelled = "cancelled"


class StepState(BaseModel):
    id: str
    title: str
    tool: str
    mode: NmapMode | None = None  # set for an nmap step; a collection step has none
    targets_from: str = "plan.targets"
    ports_from: str | None = None
    status: StepStatus = StepStatus.pending
    request: NmapRequest | None = None
    collect: CollectionSpec | None = None  # set for a collection step (no secret in it)
    recon: ReconSpec | None = None  # set for an enum step (unauthenticated, no secret)
    acting: dict | None = None  # a registered acting tool's persisted spec (secret-free), as a dict;
    # its descriptor's spec_of rebuilds the typed spec. Keeps the acting registry open: a new tool
    # adds its kind without a new StepState field. collect/recon predate this and keep their fields.
    command: str | None = None
    output_file: str | None = None
    outputs: dict[str, list] = Field(default_factory=dict)
    result: dict = Field(default_factory=dict)
    error: str | None = None
    started: datetime | None = None
    finished: datetime | None = None


class Plan(BaseModel):
    id: str
    playbook: str
    title: str
    kind: str = "scan"  # "scan" (nmap), "collect" (SharpHound) or "enum" (netexec recon)
    action_class: ActionClass
    transport: Transport
    profile: Profile
    port_range: PortRange = PortRange.top
    requested_targets: list[str]
    targets: list[str]  # the allowed part of the request; the only thing that runs
    scope: list[Partition]
    status: PlanStatus
    steps: list[StepState]
    note: str = ""
    requested_by: str = "brain"
    decided_by: str | None = None  # "operator", "mandate:<id>" or "autonomy:L<n>"
    autonomy: str = ""  # why it was, or was not, approved automatically
    created: datetime
    decided: datetime | None = None
    finished: datetime | None = None


class Mandate(BaseModel):
    """Approval given in advance by the operator, with hard bounds."""

    id: str
    engagement_kind: EngagementKind | None = None  # older records predate kind tracking
    name: str
    targets: list[str]
    playbooks: list[str]
    ceiling: ActionClass
    max_profile: Profile
    max_plans: int  # ignored when unlimited is set
    unlimited: bool = False  # an unattended run: no plan cap, no expiry; stopped only by the operator
    plans_used: int = 0
    plans: list[str] = Field(default_factory=list)
    expires: datetime | None = None  # None when unlimited
    roe_reference: str = ""
    created_by: str
    created: datetime
    revoked: datetime | None = None
    revoked_by: str | None = None
    revoked_reason: str = ""


class CoverageEntry(BaseModel):
    """One completed check, anchored to the targets it covered."""

    check: str  # host_discovery | port_scan | service_detection
    targets: list[str]
    ports: str = ""  # "top-1000", "all" or an explicit list
    profile: str
    plan: str
    step: str
    at: datetime


class Severity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class FindingStatus(str, Enum):
    proposed = "proposed"  # evidence checked by the program, waiting for the operator
    confirmed = "confirmed"
    dismissed = "dismissed"


class EvidenceRef(BaseModel):
    plan: str
    step: str
    quote: str  # verbatim text that exists in that step's raw output
    sha256: str = ""  # hash of the raw output the quote was checked against


class RetestVerdict(str, Enum):
    reproduced = "reproduced"  # the original behaviour was observed again, with evidence
    fixed = "fixed"  # the trigger no longer works and a control still does, with evidence
    inconclusive = "inconclusive"  # neither bar met; say what blocked the check


class RetestAxes(BaseModel):
    """The five axes argued before any verdict, each against this run's evidence.

    The program only checks that each is answered; the point is to force the
    opposite case to be made before a verdict stands.
    """

    reachability: str  # could the target be reached at all this run
    preconditions: str  # same auth / state / configuration as the original
    reproducibility: str  # did the key behaviour recur, or a single unmatched request
    scope: str  # the same asset and surface the finding was filed against
    impact: str  # does the claimed consequence still follow


class Retest(BaseModel):
    id: str
    verdict: RetestVerdict
    axes: RetestAxes
    summary: str
    evidence: list[EvidenceRef]
    proposed_by: str
    created: datetime


class Handling(str, Enum):
    open = "open"  # still stands, or not retested
    fixed = "fixed"  # a retest confirmed the fix is in effect


class Finding(BaseModel):
    id: str
    title: str
    severity: Severity
    asset: str  # "10.0.0.5" or "10.0.0.5:80/tcp"
    description: str
    evidence: list[EvidenceRef]
    references: list[str] = Field(default_factory=list)  # taxonomy ids: T1190, CWE-79, WSTG-ATHN-01
    status: FindingStatus = FindingStatus.proposed
    handling: Handling = Handling.open  # moved to fixed by a confirmed-fixed retest
    retests: list[Retest] = Field(default_factory=list)
    proposed_by: str
    decided_by: str | None = None
    created: datetime
    decided: datetime | None = None
