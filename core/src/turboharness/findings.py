"""Findings backed by evidence.

A finding can only be filed against a discovered asset, and every piece of
evidence must quote text that really exists in the raw output of a completed
step.  The program checks the quotes; a model cannot file a finding about
something no tool ever returned.  The operator then confirms or dismisses it.

Raw output is read through `RawCache`: one search of a step is usually followed by more, and by
the check of the quotes copied from it, so the decoded text, its hash and its lines are kept and
used again for as long as the file on disk is the one that was read.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import threading
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
from itertools import islice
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


RAW_CACHE_BYTES = 32 * 1024 * 1024  # raw output kept in memory, counted in bytes on disk
# A file changed less than this long before it was read may change again without its size or its
# modification time moving (the clock of a filesystem is coarse), so such a read is not kept as
# proof of what the file holds: the next lookup reads the file again.
RACY_NS = 2_000_000_000


class FindingError(ValueError):
    """A finding, retest or evidence reference the harness refused; the message is for the operator."""


@dataclass
class _RawEntry:
    """One decoded raw-output file, with the file stamp it was read from and lazily built hash and lines."""

    stamp: tuple[int, int, int]  # modification time (ns), size, file id: what the text was read from
    settled: bool  # False: the file was too fresh, or changed under the read, to be trusted later
    text: str
    _sha256: str | None = None
    _lines: tuple[list[str], list[str]] | None = None

    @property
    def sha256(self) -> str:
        """The SHA-256 hex digest of the decoded text, computed once."""
        if self._sha256 is None:
            self._sha256 = hashlib.sha256(self.text.encode("utf-8")).hexdigest()
        return self._sha256

    def lines(self) -> tuple[list[str], list[str]]:
        """The lines a search looks at, and the same lines in lower case. nmap XML puts one element
        per line for hosts and ports; split defensively. The NUL bytes an interrupted write leaves
        at the end of a file are taken off, and a line with nothing else in it is not kept: it
        cannot hold a match."""
        if self._lines is None:
            cleaned = (
                line.strip().strip("\x00").strip()
                for line in self.text.replace("><", ">\n<").splitlines()
            )
            kept = [line for line in cleaned if line]
            self._lines = (kept, [line.lower() for line in kept])
        return self._lines


class RawCache:
    """Decoded raw output by file, used again only while the file is unchanged.

    A kept text is served when the file still has the modification time, the size and the file id
    it had when it was read, and it had been left alone for `RACY_NS` before that read. Anything
    else (an append, a rewrite, a replaced file, a file read while it was fresh) is read again
    from the disk. The least recently used texts are dropped past `max_bytes`; a file larger than
    that is read every time and not kept.
    """

    def __init__(self, max_bytes: int = RAW_CACHE_BYTES) -> None:
        """Keep up to `max_bytes` of decoded text, dropping the least recently used."""
        self.max_bytes = max_bytes
        self.reads = 0  # times a file was read from the disk
        self.hits = 0  # times a kept text was served instead
        self._entries: OrderedDict[Path, _RawEntry] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, path: Path) -> _RawEntry:
        """The decoded entry for a file, read again when the file changed or was fresh at the last read."""
        seen = path.stat()
        stamp = (seen.st_mtime_ns, seen.st_size, seen.st_ino)
        with self._lock:
            entry = self._entries.get(path)
            if entry is not None and entry.settled and entry.stamp == stamp:
                self._entries.move_to_end(path)
                self.hits += 1
                return entry
        with open(path, "rb") as handle:
            before = os.fstat(handle.fileno())
            data = handle.read()
            after = os.fstat(handle.fileno())
            read_at = time.time_ns()
        stamp = (after.st_mtime_ns, after.st_size, after.st_ino)
        settled = (
            (before.st_mtime_ns, before.st_size) == (after.st_mtime_ns, after.st_size)
            and len(data) == after.st_size
            and read_at - after.st_mtime_ns >= RACY_NS
        )
        # The same text Path.read_text(encoding="utf-8", errors="replace") returns: bytes that are
        # not UTF-8 (a character cut in two by an interrupted write) become U+FFFD instead of an
        # error, and every line ending becomes "\n".
        text = data.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
        entry = _RawEntry(stamp=stamp, settled=settled, text=text)
        with self._lock:
            self.reads += 1
            self._entries.pop(path, None)
            if len(data) <= self.max_bytes:
                self._entries[path] = entry
                kept = sum(e.stamp[1] for e in self._entries.values())
                while kept > self.max_bytes and len(self._entries) > 1:
                    _, dropped = self._entries.popitem(last=False)
                    kept -= dropped.stamp[1]
        return entry

    def clear(self) -> None:
        """Drop every kept text."""
        with self._lock:
            self._entries.clear()


class FindingService:
    """Propose, decide and retest findings whose evidence quotes live in a step's raw output."""

    def __init__(
        self, store: Store, evidence: EvidenceLog, raw_dir: Path, knowledge: KnowledgePack | None = None
    ) -> None:
        """Bind the service to its store, evidence log, raw-output directory and knowledge pack."""
        self.store = store
        self.evidence = evidence
        self.raw_dir = raw_dir
        self.knowledge = knowledge or default_pack()
        self.raw_cache = RawCache()

    # -- raw evidence --------------------------------------------------------

    def _raw(self, plan_id: str, step_id: str) -> _RawEntry:
        """The cached raw output for a completed step; raises FindingError when it is missing or unreadable."""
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
        try:
            return self.raw_cache.get(path)
        except OSError as exc:
            raise FindingError(f"raw output for {plan_id}/{step_id} cannot be read: {exc}") from exc

    def raw_text(self, plan_id: str, step_id: str) -> str:
        """The decoded raw output of a completed step."""
        return self._raw(plan_id, step_id).text

    def search(self, plan_id: str, step_id: str, text: str, limit: int = 10) -> list[str]:
        """Lines of a step's raw output containing text (case-insensitive)."""
        if limit <= 0:
            raise FindingError("limit must be at least 1")
        needle = text.strip().lower()
        if len(needle) < 2:
            raise FindingError("search text too short")
        lines, lowered = self._raw(plan_id, step_id).lines()
        hits = (line[:400] for line, low in zip(lines, lowered) if needle in low)
        return list(islice(hits, limit))  # stop at the last line asked for

    # -- findings ------------------------------------------------------------

    def _verify_evidence(
        self, evidence: list[dict], *, after: datetime | None = None
    ) -> list[EvidenceRef]:
        """Turn {plan_id, step_id, quote} items into refs, checking each quote
        exists verbatim in that step's raw output. Shared by findings and retests."""
        refs: list[EvidenceRef] = []
        for item in evidence:
            plan_id, step_id = str(item.get("plan_id", "")), str(item.get("step_id", ""))
            quote = str(item.get("quote", ""))
            if len(quote.strip()) < MIN_QUOTE or len(quote) > MAX_QUOTE:
                raise FindingError(f"each quote must be {MIN_QUOTE} to {MAX_QUOTE} non-whitespace characters")
            entry = self._raw(plan_id, step_id)
            if after is not None:
                plan = self.store.plans.get(plan_id)
                step = next((s for s in plan.steps if s.id == step_id), None) if plan else None
                # A plan can finish much later than the step that produced the quote.
                completed = step.finished if step else None
                if completed is None or completed.utcoffset() is None or after.utcoffset() is None:
                    raise FindingError(
                        f"retest evidence {plan_id}/{step_id} needs verifiable step and finding timestamps "
                        "with time zones"
                    )
                if completed <= after:
                    raise FindingError(
                        f"retest evidence {plan_id}/{step_id} finished before the finding was created; "
                        "cite output from a new run completed after the finding was filed"
                    )
            if quote not in entry.text:
                raise FindingError(
                    f"quote not found verbatim in the output of {plan_id}/{step_id}: {quote[:80]!r}. "
                    "Use evidence_search and copy the text exactly."
                )
            refs.append(
                EvidenceRef(
                    plan=plan_id,
                    step=step_id,
                    quote=quote,
                    sha256=entry.sha256,
                )
            )
        return refs

    def _check_asset(self, asset: str) -> str:
        """Validate a discovered asset address or address:port/proto and return it canonicalized."""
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
        """Check and store a new finding; returns it after recording the proposal in the evidence log."""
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
        """Confirm or dismiss a finding; returns it after saving and recording the decision."""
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
            refs = self._verify_evidence(evidence, after=finding.created)  # optional here, but still checked if given
        else:
            if not evidence:
                raise FindingError(f"a {level.value} verdict must cite evidence from this run")
            if len(evidence) > 10:
                raise FindingError("at most 10 pieces of evidence")
            refs = self._verify_evidence(evidence, after=finding.created)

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
