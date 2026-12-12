"""Findings backed by evidence.

A finding can only be filed against a discovered asset, and every piece of
evidence must quote text that really exists in the raw output of a completed
step.  The program checks the quotes; a model cannot file a finding about
something no tool ever returned.  The operator then confirms or dismisses it.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .evidence.log import EvidenceLog
from .knowledge import KnowledgeError, KnowledgePack, default_pack
from .models import (
    EvidenceRef,
    Finding,
    FindingStatus,
    Handling,
    Retest,
    RetestAxes,
    RetestVerdict,
    Severity,
    StepStatus,
)
from .store import Store

MIN_QUOTE, MAX_QUOTE = 8, 500
MIN_AXIS, MAX_AXIS = 10, 1000  # each retest axis must be answered, not left blank
_ASSET_RE = re.compile(r"^(?P<host>[0-9a-fA-F:.]+?)(?::(?P<port>\d{1,5})/(?P<proto>tcp|udp))?$")
_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class FindingError(ValueError):
    pass


class FindingService:
    def __init__(
        self, store: Store, evidence: EvidenceLog, raw_dir: Path, knowledge: KnowledgePack | None = None
    ) -> None:
        self.store = store
        self.evidence = evidence
        self.raw_dir = raw_dir
        self.knowledge = knowledge or default_pack()

    # -- raw evidence --------------------------------------------------------

    def raw_text(self, plan_id: str, step_id: str) -> str:
        if not (_ID_RE.match(plan_id) and _ID_RE.match(step_id)):
            raise FindingError("bad plan or step id")
        plan = self.store.plans.get(plan_id)
        step = next((s for s in plan.steps if s.id == step_id), None) if plan else None
        if step is None:
            raise FindingError(f"unknown plan/step: {plan_id}/{step_id}")
        if step.status is not StepStatus.done:
            raise FindingError(f"step {plan_id}/{step_id} has no output (status {step.status.value})")
        folder = self.raw_dir / plan_id
        path = next((folder / f"{step_id}.{ext}" for ext in ("xml", "txt", "json") if (folder / f"{step_id}.{ext}").is_file()), None)
        if path is None:
            raise FindingError(f"raw output for {plan_id}/{step_id} is missing")
        return path.read_text(encoding="utf-8", errors="replace")

    def search(self, plan_id: str, step_id: str, text: str, limit: int = 10) -> list[str]:
        """Lines of a step's raw output containing text (case-insensitive)."""
        needle = text.strip().lower()
        if len(needle) < 2:
            raise FindingError("search text too short")
        # nmap XML puts one element per line for hosts and ports; split defensively
        raw = self.raw_text(plan_id, step_id).replace("><", ">\n<")
        hits = [line.strip()[:400] for line in raw.splitlines() if needle in line.lower()]
        return hits[:limit]

    # -- findings ------------------------------------------------------------

    def _verify_evidence(self, evidence: list[dict]) -> list[EvidenceRef]:
        """Turn {plan_id, step_id, quote} items into refs, checking each quote
        exists verbatim in that step's raw output. Shared by findings and retests."""
        refs: list[EvidenceRef] = []
        for item in evidence:
            plan_id, step_id = str(item.get("plan_id", "")), str(item.get("step_id", ""))
            quote = str(item.get("quote", ""))
            if not MIN_QUOTE <= len(quote) <= MAX_QUOTE:
                raise FindingError(f"each quote must be {MIN_QUOTE} to {MAX_QUOTE} characters")
            raw = self.raw_text(plan_id, step_id)
            if quote not in raw:
                raise FindingError(
                    f"quote not found verbatim in the output of {plan_id}/{step_id}: {quote[:80]!r}. "
                    "Use evidence_search and copy the text exactly."
                )
            refs.append(
                EvidenceRef(
                    plan=plan_id,
                    step=step_id,
                    quote=quote,
                    sha256=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
                )
            )
        return refs

    def _check_asset(self, asset: str) -> str:
        match = _ASSET_RE.match(asset.strip())
        if not match:
            raise FindingError("asset must be an address, or address:port/proto (10.0.0.5:80/tcp)")
        try:
            host = str(ipaddress.ip_address(match["host"]))
        except ValueError as exc:
            raise FindingError(f"bad address in asset: {asset}") from exc
        record = self.store.hosts.get(host)
        if record is None or record.get("state") != "up":
            raise FindingError(f"{host} is not a discovered host; findings attach to discovered assets")
        if match["port"]:
            key = f"{int(match['port'])}/{match['proto']}"
            if record.get("ports", {}).get(key, {}).get("state") != "open":
                raise FindingError(f"{key} is not a known open port on {host}")
            return f"{host}:{key}"
        return host

    def propose(
        self,
        title: str,
        severity: str,
        asset: str,
        description: str,
        evidence: list[dict],
        proposed_by: str,
        references: list[str] | None = None,
    ) -> Finding:
        title, description = title.strip(), description.strip()
        if not 4 <= len(title) <= 200:
            raise FindingError("title must be 4 to 200 characters")
        if len(description) > 4000:
            raise FindingError("description too long (4000 max)")
        try:
            level = Severity(severity)
        except ValueError as exc:
            raise FindingError("severity: info | low | medium | high | critical") from exc
        asset = self._check_asset(asset)
        if not evidence:
            raise FindingError("at least one piece of evidence is required")
        if len(evidence) > 10:
            raise FindingError("at most 10 pieces of evidence")

        cited: list[str] = []
        if references:
            if len(references) > 20:
                raise FindingError("at most 20 references")
            for ref in references:
                try:
                    entry = self.knowledge.resolve(str(ref))
                except KnowledgeError as exc:
                    raise FindingError(str(exc)) from exc
                if entry.id not in cited:
                    cited.append(entry.id)

        refs = self._verify_evidence(evidence)

        finding = Finding(
            id=f"finding-{uuid.uuid4().hex[:8]}",
            title=title,
            severity=level,
            asset=asset,
            description=description,
            evidence=refs,
            references=cited,
            proposed_by=proposed_by,
            created=datetime.now(timezone.utc),
        )
        self.store.findings[finding.id] = finding
        self.store.save()
        self.evidence.append(
            "finding_proposed",
            {"finding": finding.id, "title": title, "severity": level.value, "asset": asset,
             "references": cited,
             "evidence": [{"plan": r.plan, "step": r.step, "sha256": r.sha256} for r in refs]},
            operator=proposed_by,
        )
        return finding

    def decide(self, finding_id: str, confirm: bool, operator: str) -> Finding:
        finding = self.store.findings.get(finding_id)
        if finding is None:
            raise FindingError(f"unknown finding: {finding_id}")
        finding.status = FindingStatus.confirmed if confirm else FindingStatus.dismissed
        finding.decided_by, finding.decided = operator, datetime.now(timezone.utc)
        self.store.save()
        self.evidence.append(
            "finding_decided", {"finding": finding.id, "status": finding.status.value}, operator=operator
        )
        return finding

    # -- retests -------------------------------------------------------------

    def retest(
        self,
        finding_id: str,
        verdict: str,
        axes: dict,
        summary: str,
        evidence: list[dict],
        proposed_by: str,
    ) -> Retest:
        """Record a retest of a confirmed finding.

        The five axes must each be argued, and a reproduced or fixed verdict must
        cite evidence whose quotes exist in this run's raw output; the program
        checks both, so a verdict cannot rest on prose alone. A confirmed-fixed
        verdict moves the finding's handling to "fixed"; a reproduced one moves it
        back to "open". Inconclusive leaves the handling unchanged.
        """
        finding = self.store.findings.get(finding_id)
        if finding is None:
            raise FindingError(f"unknown finding: {finding_id}")
        if finding.status is not FindingStatus.confirmed:
            raise FindingError(f"only a confirmed finding can be retested (this one is {finding.status.value})")
        try:
            level = RetestVerdict(verdict)
        except ValueError as exc:
            raise FindingError("verdict: reproduced | fixed | inconclusive") from exc

        if not isinstance(axes, dict):
            raise FindingError("axes must be an object with the five axis fields")
        missing = [name for name in RetestAxes.model_fields if name not in axes]
        if missing:
            raise FindingError(f"argue every axis; missing: {', '.join(missing)}")
        cleaned = {}
        for name in RetestAxes.model_fields:
            text = str(axes.get(name, "")).strip()
            if not MIN_AXIS <= len(text) <= MAX_AXIS:
                raise FindingError(f"axis {name!r} must be {MIN_AXIS} to {MAX_AXIS} characters")
            cleaned[name] = text

        summary = summary.strip()
        if not 10 <= len(summary) <= 4000:
            raise FindingError("summary must be 10 to 4000 characters")

        if level is RetestVerdict.inconclusive:
            if len(evidence) > 10:
                raise FindingError("at most 10 pieces of evidence")
            refs = self._verify_evidence(evidence)  # optional here, but still checked if given
        else:
            if not evidence:
                raise FindingError(f"a {level.value} verdict must cite evidence from this run")
            if len(evidence) > 10:
                raise FindingError("at most 10 pieces of evidence")
            refs = self._verify_evidence(evidence)

        record = Retest(
            id=f"retest-{uuid.uuid4().hex[:8]}",
            verdict=level,
            axes=RetestAxes(**cleaned),
            summary=summary,
            evidence=refs,
            proposed_by=proposed_by,
            created=datetime.now(timezone.utc),
        )
        finding.retests.append(record)
        if level is RetestVerdict.fixed:
            finding.handling = Handling.fixed
        elif level is RetestVerdict.reproduced:
            finding.handling = Handling.open
        self.store.save()
        self.evidence.append(
            "finding_retested",
            {"finding": finding.id, "retest": record.id, "verdict": level.value,
             "handling": finding.handling.value,
             "evidence": [{"plan": r.plan, "step": r.step, "sha256": r.sha256} for r in refs]},
            operator=proposed_by,
        )
        return record
