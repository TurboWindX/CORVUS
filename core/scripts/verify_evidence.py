"""Read-only auditor verifier for a TurboHarness append-only evidence log (`evidence.jsonl`).

Usage:
    python core/scripts/verify_evidence.py <engagement-dir-or-evidence.jsonl> [--verbose]

What it checks (matching `turboharness.evidence.log.EvidenceLog` exactly, WITHOUT modifying disk):
  * Parses every line by raw bytes so trailing NUL crash fragments, interior NUL gaps, truncated
    JSON tails, and non-JSON garbage are distinguished accurately.
  * Verifies the SHA-256 hash chain: sequential `seq` starting at 1, `prev` starting at GENESIS
    (64 hex zeros) and linking each record's `hash`, and `hash == sha256(canonical_json(record
    without "hash"))`.
  * Reports entry count, first/last timestamps, operators, entry kinds, torn-tail status (and how
    `EvidenceLog` itself treats it on load), and any unparseable lines with 1-based line numbers.
  * Strictly read-only: never truncates, heals, or writes to the engagement directory.
  * Never prints payload contents unless `--verbose` is given (which prints a warning first).

Exit code:
  0  Log exists, every line parses cleanly, no torn tail/interior gap, and the hash chain is intact.
  1  Any integrity problem, torn tail, parse error, or missing file.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _digest(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode()).hexdigest()


@dataclass
class ChainBreak:
    line: int
    seq: Any
    expected_seq: int
    reasons: list[str]


@dataclass
class ParseProblem:
    line: int
    kind: str  # "truncated_last_line" | "invalid_json" | "not_object" | "interior_nul"
    detail: str
    raw_preview: str = ""


@dataclass
class VerificationReport:
    path: Path
    exists: bool = True
    empty: bool = False
    file_bytes: int = 0
    entry_count: int = 0
    first_ts: str | None = None
    last_ts: str | None = None
    operators: Counter = field(default_factory=Counter)
    kinds: Counter = field(default_factory=Counter)
    chain_intact: bool = True
    chain_breaks: list[ChainBreak] = field(default_factory=list)
    parse_problems: list[ParseProblem] = field(default_factory=list)
    trailing_nul_line: int | None = None
    trailing_nul_bytes: int = 0
    torn_last_line: bool = False
    torn_last_line_kind: str = ""  # "" | "trailing_nul" | "truncated_json"
    records_for_verbose: list[tuple[int, dict[str, Any]]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return (
            self.exists
            and self.chain_intact
            and not self.parse_problems
            and not self.torn_last_line
        )


def resolve_log_path(target: Path) -> Path:
    """Accept either an engagement directory (containing `evidence.jsonl`) or a direct file path."""
    if target.is_dir():
        return target / "evidence.jsonl"
    return target


def verify_file(target: Path) -> VerificationReport:
    """Inspect an evidence log strictly read-only and return a structured VerificationReport."""
    path = resolve_log_path(target)
    report = VerificationReport(path=path)
    if not path.is_file():
        report.exists = False
        report.chain_intact = False
        return report

    raw_bytes = path.read_bytes()
    report.file_bytes = len(raw_bytes)
    if report.file_bytes == 0:
        report.empty = True
        return report

    raw_lines = raw_bytes.splitlines(keepends=True)
    total_lines = len(raw_lines)

    pending_nul_line: int | None = None
    pending_nul_bytes = 0

    prev = GENESIS
    expected_seq = 1

    for lineno, raw in enumerate(raw_lines, 1):
        is_last = lineno == total_lines

        # Blank or NUL-only line (exact check used by EvidenceLog._iter)
        if not raw.strip(b"\x00\r\n\t "):
            if b"\x00" in raw:
                if pending_nul_line is None:
                    pending_nul_line = lineno
                pending_nul_bytes += len(raw)
            continue

        # A real line followed an earlier NUL fragment -> interior gap
        if pending_nul_line is not None:
            report.parse_problems.append(
                ParseProblem(
                    line=pending_nul_line,
                    kind="interior_nul",
                    detail=(
                        f"NUL crash fragment ({pending_nul_bytes} bytes) at line {pending_nul_line} "
                        f"followed by record at line {lineno}; EvidenceLog raises EvidenceError on load"
                    ),
                )
            )
            pending_nul_line = None
            pending_nul_bytes = 0

        try:
            text = raw.decode("utf-8")
            parsed = json.loads(text)
        except (UnicodeDecodeError, ValueError) as exc:
            kind = "truncated_last_line" if is_last else "invalid_json"
            if is_last:
                report.torn_last_line = True
                report.torn_last_line_kind = "truncated_json"
            preview = raw[:120].decode("utf-8", errors="replace").strip()
            report.parse_problems.append(
                ParseProblem(
                    line=lineno,
                    kind=kind,
                    detail=str(exc),
                    raw_preview=preview,
                )
            )
            continue

        if not isinstance(parsed, dict):
            report.parse_problems.append(
                ParseProblem(
                    line=lineno,
                    kind="not_object",
                    detail=f"expected JSON object, got {type(parsed).__name__}",
                )
            )
            continue

        report.entry_count += 1
        report.records_for_verbose.append((lineno, parsed))

        ts = parsed.get("ts")
        if isinstance(ts, str) and ts:
            if report.first_ts is None:
                report.first_ts = ts
            report.last_ts = ts

        op = parsed.get("operator")
        if isinstance(op, str) and op:
            report.operators[op] += 1
        rec_kind = parsed.get("kind")
        if isinstance(rec_kind, str) and rec_kind:
            report.kinds[rec_kind] += 1

        reasons: list[str] = []
        if parsed.get("seq") != expected_seq:
            reasons.append(f"seq={parsed.get('seq')!r}, expected {expected_seq}")
        if parsed.get("prev") != prev:
            reasons.append("prev hash does not match previous record")
        expected_hash = _digest(parsed)
        if parsed.get("hash") != expected_hash:
            reasons.append("SHA-256 digest mismatch (record modified)")

        if reasons:
            report.chain_intact = False
            report.chain_breaks.append(
                ChainBreak(
                    line=lineno,
                    seq=parsed.get("seq"),
                    expected_seq=expected_seq,
                    reasons=reasons,
                )
            )

        # Advance chain state from what the record actually carries so subsequent breaks stay clear
        prev = parsed.get("hash") if isinstance(parsed.get("hash"), str) else ""
        expected_seq = (parsed["seq"] + 1) if isinstance(parsed.get("seq"), int) else (expected_seq + 1)

    if pending_nul_line is not None:
        report.torn_last_line = True
        report.torn_last_line_kind = "trailing_nul"
        report.trailing_nul_line = pending_nul_line
        report.trailing_nul_bytes = pending_nul_bytes

    return report


def format_report(report: VerificationReport, *, verbose: bool = False) -> str:
    """Render a human-readable audit report. Never prints payload contents unless verbose=True."""
    lines: list[str] = [f"Evidence log: {report.path}"]
    if not report.exists:
        lines.append("Status: MISSING (file does not exist)")
        return "\n".join(lines)

    lines.append(f"Size: {report.file_bytes} bytes")
    if report.empty:
        lines.append("Entries: 0 (empty file)")
        lines.append("Hash chain: intact (0 records; SHA-256 prev->hash chain)")
        lines.append("Torn tail: no")
        lines.append("Verdict: OK (empty log)")
        return "\n".join(lines)

    lines.append(f"Entries: {report.entry_count}")
    lines.append(f"First timestamp: {report.first_ts or 'none'}")
    lines.append(f"Last timestamp:  {report.last_ts or 'none'}")

    if report.operators:
        ops = ", ".join(f"{name} ({count})" for name, count in sorted(report.operators.items()))
        lines.append(f"Operators: {ops}")
    else:
        lines.append("Operators: none")

    if report.kinds:
        kinds = ", ".join(f"{name} ({count})" for name, count in sorted(report.kinds.items()))
        lines.append(f"Entry kinds: {kinds}")

    if report.chain_intact and not report.parse_problems:
        lines.append("Hash chain: INTACT (SHA-256 canonical JSON digest, sequential seq + prev link)")
    elif report.chain_intact:
        lines.append("Hash chain: valid across parsed records, but unparseable lines were found")
    else:
        lines.append(f"Hash chain: BROKEN ({len(report.chain_breaks)} break(s))")
        for brk in report.chain_breaks:
            lines.append(
                f"  - line {brk.line} (seq={brk.seq!r}, expected {brk.expected_seq}): "
                + "; ".join(brk.reasons)
            )

    if report.torn_last_line_kind == "trailing_nul":
        lines.append(
            f"Torn tail: YES — trailing NUL crash fragment at line {report.trailing_nul_line} "
            f"({report.trailing_nul_bytes} bytes). EvidenceLog tolerates and truncates (self-heals) "
            "a trailing all-NUL fragment on load; this verifier is read-only and did not modify the file."
        )
    elif report.torn_last_line_kind == "truncated_json":
        lines.append(
            "Torn tail: YES — last line is truncated / invalid JSON. EvidenceLog refuses to load "
            "non-NUL invalid JSON (raises EvidenceError)."
        )
    else:
        lines.append("Torn tail: no")

    if report.parse_problems:
        lines.append(f"Parse errors: {len(report.parse_problems)}")
        for prob in report.parse_problems:
            lines.append(f"  - line {prob.line} [{prob.kind}]: {prob.detail}")
    else:
        lines.append("Parse errors: 0")

    lines.append("Verdict: OK" if report.ok else "Verdict: FAILED")

    if verbose and report.records_for_verbose:
        lines.append("")
        lines.append(
            "WARNING (--verbose): printing entry contents below. Do not share verbose output "
            "without reviewing it for engagement-sensitive metadata."
        )
        for lineno, rec in report.records_for_verbose:
            lines.append(f"  L{lineno}: {json.dumps(rec, ensure_ascii=True)}")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only integrity verifier for TurboHarness evidence.jsonl logs."
    )
    parser.add_argument(
        "path",
        type=Path,
        help="Path to an engagement directory (containing evidence.jsonl) or directly to evidence.jsonl",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Also quote parsed entry contents (prints a warning first).",
    )
    args = parser.parse_args(argv)
    report = verify_file(args.path)
    print(format_report(report, verbose=args.verbose))
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
