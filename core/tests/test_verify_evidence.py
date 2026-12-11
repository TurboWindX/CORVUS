"""Tests for core/scripts/verify_evidence.py using synthetic logs built with the real EvidenceLog."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

from turboharness.evidence.log import EvidenceLog

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "verify_evidence.py"
_spec = importlib.util.spec_from_file_location("verify_evidence", SCRIPT)
assert _spec and _spec.loader
ve = importlib.util.module_from_spec(_spec)
sys.modules["verify_evidence"] = ve
_spec.loader.exec_module(ve)


def _make_log(tmp_path: Path) -> Path:
    path = tmp_path / "evidence.jsonl"
    log = EvidenceLog(path, "eng-test")
    log.append("plan_created", {"plan": "plan-1", "marker": "SECRET_MARKER_XYZ"}, operator="brain")
    log.append("plan_approved", {"plan": "plan-1"}, operator="operator")
    log.append("step_finished", {"plan": "plan-1", "step": "scan"}, operator="system")
    return path


def test_whole_intact_log_via_directory_and_file(tmp_path, capsys):
    path = _make_log(tmp_path)
    before = path.read_bytes()

    assert ve.main([str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "Entries: 3" in out
    assert "brain (1)" in out and "operator (1)" in out and "system (1)" in out
    assert "Hash chain: INTACT" in out
    assert "Torn tail: no" in out
    assert "Verdict: OK" in out
    # Never prints payload values without --verbose
    assert "SECRET_MARKER_XYZ" not in out
    # Strictly read-only
    assert path.read_bytes() == before

    # --verbose warns first, then prints entry contents
    assert ve.main([str(path), "--verbose"]) == 0
    vout = capsys.readouterr().out
    assert "WARNING (--verbose)" in vout
    assert "SECRET_MARKER_XYZ" in vout


def test_trailing_nul_crash_fragment_detected_without_mutating_file(tmp_path):
    path = _make_log(tmp_path)
    with open(path, "ab") as fh:
        fh.write(b"\x00" * 128)
    raw_before = path.read_bytes()

    report = ve.verify_file(path)
    assert report.ok is False
    assert report.entry_count == 3
    assert report.chain_intact is True
    assert report.torn_last_line is True
    assert report.torn_last_line_kind == "trailing_nul"
    assert report.trailing_nul_bytes == 128
    # Verifier must NOT heal/truncate the file
    assert path.read_bytes() == raw_before

    text = ve.format_report(report)
    assert "self-heals" in text and "read-only" in text


def test_truncated_json_last_line_is_reported(tmp_path):
    path = _make_log(tmp_path)
    raw = path.read_bytes()
    # Cut the final record in half
    path.write_bytes(raw[:-25])

    report = ve.verify_file(path)
    assert report.ok is False
    assert report.entry_count == 2
    assert report.torn_last_line is True
    assert report.torn_last_line_kind == "truncated_json"
    assert len(report.parse_problems) == 1
    assert report.parse_problems[0].line == 3
    assert report.parse_problems[0].kind == "truncated_last_line"


def test_middle_line_edited_breaks_chain(tmp_path):
    path = _make_log(tmp_path)
    lines = path.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[1])
    rec["payload"]["plan"] = "plan-tampered"
    lines[1] = json.dumps(rec)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    report = ve.verify_file(path)
    assert report.ok is False
    assert report.chain_intact is False
    assert report.chain_breaks[0].line == 2
    assert report.chain_breaks[0].expected_seq == 2
    assert any("SHA-256 digest mismatch" in r for r in report.chain_breaks[0].reasons)


def test_interior_nul_fragment_reported_as_gap(tmp_path):
    path = _make_log(tmp_path)
    lines = path.read_bytes().splitlines(keepends=True)
    lines.insert(1, b"\x00" * 64 + b"\n")
    path.write_bytes(b"".join(lines))

    report = ve.verify_file(path)
    assert report.ok is False
    assert any(p.kind == "interior_nul" and p.line == 2 for p in report.parse_problems)


def test_empty_file_and_non_json_file(tmp_path):
    empty = tmp_path / "empty.jsonl"
    empty.write_bytes(b"")
    rep_empty = ve.verify_file(empty)
    assert rep_empty.ok is True
    assert rep_empty.empty is True
    assert rep_empty.entry_count == 0
    assert "empty file" in ve.format_report(rep_empty)

    garbage = tmp_path / "garbage.jsonl"
    garbage.write_text("hello world\nnot json either\n", encoding="utf-8")
    rep_bad = ve.verify_file(garbage)
    assert rep_bad.ok is False
    assert [p.line for p in rep_bad.parse_problems] == [1, 2]
    assert ve.main([str(garbage)]) == 1
