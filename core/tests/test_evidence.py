import json
import os

import pytest

from turboharness.evidence.log import EvidenceError, EvidenceLog


def test_failed_sync_rolls_back_entire_append(tmp_path, monkeypatch):
    log = EvidenceLog(tmp_path / "e.jsonl", "eng")
    log.append("first", {})
    before = log.path.read_bytes()
    sync = os.fsync
    attempts = []

    def fail_once(fd):
        attempts.append(fd)
        if len(attempts) == 1:
            raise OSError("sync failed")
        sync(fd)

    monkeypatch.setattr(os, "fsync", fail_once)
    with pytest.raises(OSError, match="sync failed"):
        log.append("harness_issue", {})
    assert log.path.read_bytes() == before and not log.open_harness_issues()
    assert log.append("next", {})["seq"] == 2
    assert log.verify() == (True, None)


def test_verified_tail_rechecks_old_records_and_detects_truncation(tmp_path):
    log = EvidenceLog(tmp_path / "e.jsonl", "eng")
    for i in range(4):
        log.append("note", {"i": i})
    original = log.path.read_bytes()
    assert [r["seq"] for r in log.verified_tail(2)["records"]] == [4, 3]
    log.path.write_bytes(original.replace(b'"i": 0', b'"i": 9'))
    assert log.verified_tail(1)["first_bad_seq"] == 1
    log.path.write_bytes(b"".join(original.splitlines(keepends=True)[:-1]))
    assert log.verify() == (False, 4)
    with pytest.raises(EvidenceError):
        log.append("later", {})


def test_chain_and_tamper_detection(tmp_path):
    path = tmp_path / "e.jsonl"
    log = EvidenceLog(path, "eng")
    for i in range(5):
        log.append("note", {"i": i}, operator="op")
    assert log.verify() == (True, None)

    # reopening continues the chain
    again = EvidenceLog(path, "eng")
    assert again.append("note", {"i": 5})["seq"] == 6
    assert again.verify() == (True, None)

    lines = path.read_text().splitlines()
    record = json.loads(lines[2])
    record["payload"]["i"] = 99
    lines[2] = json.dumps(record)
    path.write_text("\n".join(lines) + "\n")
    assert EvidenceLog(path, "eng").verify() == (False, 3)

    del lines[2]
    path.write_text("\n".join(lines) + "\n")
    assert EvidenceLog(path, "eng").verify()[0] is False


def test_trailing_nul_fragment_is_tolerated_and_healed(tmp_path):
    """An unclean shutdown can leave a never-flushed NUL tail; it must not brick the log."""
    path = tmp_path / "e.jsonl"
    log = EvidenceLog(path, "eng")
    for i in range(3):
        log.append("note", {"i": i})
    good = path.read_bytes()
    with open(path, "ab") as fh:            # crash artifact: a block of zeros after the last record
        fh.write(b"\x00" * 256)

    reopened = EvidenceLog(path, "eng")     # must not raise
    assert reopened.verify() == (True, None)
    assert path.read_bytes() == good        # the fragment was truncated away (self-heal)
    assert reopened.append("note", {"i": 3})["seq"] == 4  # and the next append is clean


def test_interior_nul_fragment_raises(tmp_path):
    """A NUL fragment with a valid record after it is a gap, not a crash tail -- fail loudly."""
    path = tmp_path / "e.jsonl"
    log = EvidenceLog(path, "eng")
    for i in range(3):
        log.append("note", {"i": i})
    lines = path.read_bytes().splitlines(keepends=True)
    lines.insert(1, b"\x00" * 64 + b"\n")
    path.write_bytes(b"".join(lines))
    with pytest.raises(EvidenceError):
        EvidenceLog(path, "eng")


def test_non_nul_garbage_line_raises(tmp_path):
    """Non-NUL, non-JSON content is not a crash artifact; never silently skip it."""
    path = tmp_path / "e.jsonl"
    log = EvidenceLog(path, "eng")
    log.append("note", {"i": 0})
    with open(path, "ab") as fh:
        fh.write(b"not json at all\n")
    with pytest.raises(EvidenceError):
        EvidenceLog(path, "eng")
