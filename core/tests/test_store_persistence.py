"""State that survives a crash, and raw output that is read from the disk once.

Everything here runs in a temporary directory: no runner, no network, no clock to wait for.
A file is made to look old with os.utime where a test needs the cache to trust it.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

import turboharness.store as store_module
from turboharness.evidence.log import EvidenceLog
from turboharness.findings import RACY_NS, FindingError, FindingService, RawCache
from turboharness.models import CoverageEntry, Plan, PlanStatus, StepState, StepStatus, Transport
from turboharness.store import Store, StoreError, atomic_write_text


def temporary_files(folder: Path) -> list[str]:
    return sorted(p.name for p in folder.iterdir() if p.name.endswith(".tmp"))


def saved(tmp_path: Path, level: int = 2) -> Store:
    store = Store(tmp_path / "state.json")
    store.autonomy_level = level
    store.save()
    return store


def age(path: Path, seconds: float = 3600.0) -> None:
    """Give the file a modification time in the past, so a read of it is trusted afterwards."""
    old = time.time_ns() - int(seconds * 1e9)
    os.utime(path, ns=(old, old))


# -- atomic replacement ------------------------------------------------------


def test_save_leaves_a_whole_snapshot_and_no_temporary_file(tmp_path):
    store = saved(tmp_path, level=3)
    raw = store.path.read_bytes()
    assert json.loads(raw)["autonomy_level"] == 3
    assert b"\r\n" not in raw
    assert temporary_files(tmp_path) == []


def test_atomic_write_creates_a_missing_file_and_replaces_an_existing_one(tmp_path):
    target = tmp_path / "notes.json"
    atomic_write_text(target, '{"a": 1}')
    assert target.read_text(encoding="utf-8") == '{"a": 1}'
    atomic_write_text(target, '{"a": 2}')
    assert target.read_text(encoding="utf-8") == '{"a": 2}'
    assert temporary_files(tmp_path) == []


def test_text_is_on_disk_before_it_takes_the_place_of_the_file(tmp_path, monkeypatch):
    target = tmp_path / "state.json"
    target.write_text("old", encoding="utf-8")
    order: list[str] = []
    real_fsync, real_replace = os.fsync, os.replace

    def fsync(fd):
        order.append("fsync")
        return real_fsync(fd)

    def replace(src, dst):
        # At the rename the temporary file already holds all of the new text, the file none of it.
        order.append("replace")
        assert Path(src).read_text(encoding="utf-8") == "new text"
        assert Path(dst).read_text(encoding="utf-8") == "old"
        assert Path(src).parent == Path(dst).parent
        return real_replace(src, dst)

    monkeypatch.setattr(store_module.os, "fsync", fsync)
    monkeypatch.setattr(store_module.os, "replace", replace)
    atomic_write_text(target, "new text")
    assert order[:2] == ["fsync", "replace"]
    assert target.read_text(encoding="utf-8") == "new text"


@pytest.mark.parametrize("broken", ["fsync", "replace"])
def test_a_write_that_fails_keeps_the_previous_snapshot(tmp_path, monkeypatch, broken):
    store = saved(tmp_path, level=2)
    before = store.path.read_bytes()

    def fail(*_args, **_kwargs):
        raise OSError("disk went away")

    store.autonomy_level = 4
    with monkeypatch.context() as patched:
        patched.setattr(store_module.os, broken, fail)
        with pytest.raises(OSError, match="disk went away"):
            store.save()

    assert store.path.read_bytes() == before  # not truncated, not half written
    assert json.loads(before)["autonomy_level"] == 2
    assert temporary_files(tmp_path) == []
    # corvus.db is written first and is what a restart reads: the change is not lost.
    assert Store(store.path).autonomy_level == 4


def test_replace_is_tried_again_while_another_program_holds_the_file(tmp_path, monkeypatch):
    target = tmp_path / "state.json"
    target.write_text("old", encoding="utf-8")
    real_replace = os.replace
    calls: list[int] = []

    def replace(src, dst):
        calls.append(1)
        if len(calls) < 3:
            raise PermissionError(13, "in use")
        return real_replace(src, dst)

    monkeypatch.setattr(store_module.os, "replace", replace)
    monkeypatch.setattr(store_module.time, "sleep", lambda _seconds: None)
    atomic_write_text(target, "new")
    assert len(calls) == 3 and target.read_text(encoding="utf-8") == "new"


def test_replace_gives_up_and_leaves_the_file_as_it_was(tmp_path, monkeypatch):
    target = tmp_path / "state.json"
    target.write_text("old", encoding="utf-8")
    calls: list[int] = []

    def replace(_src, _dst):
        calls.append(1)
        raise PermissionError(13, "in use")

    monkeypatch.setattr(store_module.os, "replace", replace)
    monkeypatch.setattr(store_module.time, "sleep", lambda _seconds: None)
    with pytest.raises(PermissionError):
        atomic_write_text(target, "new")
    assert len(calls) == store_module._REPLACE_ATTEMPTS
    assert target.read_text(encoding="utf-8") == "old" and temporary_files(tmp_path) == []


@pytest.mark.parametrize("initial", ["empty", "populated", "legacy"])
def test_stale_writer_cannot_publish_old_shutdown_state_or_duplicate_coverage(tmp_path, initial):
    path = tmp_path / "state.json"
    if initial != "empty":
        seed = saved(tmp_path)
        if initial == "legacy":
            with sqlite3.connect(seed.db_path) as db:
                db.execute("DELETE FROM meta WHERE key='store_revision'")
    current = Store(path)
    stale = Store(path)
    entry = CoverageEntry(plan="p", step="s", check="fixture", targets=[], profile="test",
                          at=datetime.now(timezone.utc))
    current.kill_switch = True
    current.shutdown_errors = ["jobs"]
    current.coverage.append(entry)
    current.save()
    committed = path.read_bytes()

    stale.coverage.append(entry)
    stale.hosts["stale"] = {"state": "old"}
    with pytest.raises(StoreError, match="stale"):
        stale.save()
    assert path.read_bytes() == committed
    fresh = Store(path)
    assert fresh.kill_switch and fresh.shutdown_errors == ["jobs"]
    assert fresh.coverage == [entry] and not fresh.hosts
    fresh.usage["turns"] = 1
    fresh.save()
    assert Store(path).usage["turns"] == 1


def test_sql_rollback_does_not_advance_the_writer_revision(tmp_path):
    store = saved(tmp_path)
    before = store.path.read_bytes()
    store.kill_switch = True
    store.hosts["fixture"] = {"state": "new"}
    with sqlite3.connect(store.db_path) as db:
        db.execute("CREATE TRIGGER reject BEFORE INSERT ON hosts BEGIN SELECT RAISE(ABORT, 'fixture'); END")
        with pytest.raises(sqlite3.IntegrityError, match="fixture"):
            store.save()
        assert store.path.read_bytes() == before and not Store(store.path).kill_switch
        db.execute("DROP TRIGGER reject")
    store.save()
    assert Store(store.path).kill_switch and Store(store.path).hosts == store.hosts


def test_noop_save_does_not_invalidate_another_handle(tmp_path):
    current = saved(tmp_path)
    other = Store(current.path)
    current.save()
    other.kill_switch = True
    other.save()
    assert Store(current.path).kill_switch


def test_newer_commit_owns_the_mirror_between_sql_commit_and_rename(tmp_path, monkeypatch):
    first = saved(tmp_path)
    first.usage["turns"] = 1
    check = first._lock_revision
    checks = 0

    def interleave(conn):
        nonlocal checks
        checks += 1
        if checks == 2:
            # The first SQL commit is durable, but its JSON snapshot has not been published.
            second = Store(first.path)
            assert second.usage["turns"] == 1
            second.kill_switch = True
            second.shutdown_errors = ["jobs"]
            second.save()
        return check(conn)

    monkeypatch.setattr(first, "_lock_revision", interleave)
    first.save()
    assert checks == 2
    mirror = json.loads(first.path.read_text(encoding="utf-8"))
    assert mirror["kill_switch"] and mirror["shutdown_errors"] == ["jobs"]
    assert Store(first.path).kill_switch
    with pytest.raises(StoreError, match="stale"):
        first.save()


def test_mirror_retry_after_committed_sql_does_not_duplicate_coverage(tmp_path, monkeypatch):
    store = saved(tmp_path)
    store.coverage.append(CoverageEntry(plan="p", step="s", check="fixture", targets=[],
                                        profile="test", at=datetime.now(timezone.utc)))

    def fail(*args):
        raise OSError("mirror unavailable")

    with monkeypatch.context() as patch:
        patch.setattr(store_module, "atomic_write_text", fail)
        with pytest.raises(OSError, match="mirror unavailable"):
            store.save()
    store.save()
    assert Store(store.path).coverage == store.coverage
    assert len(json.loads(store.path.read_bytes())["coverage"]) == 1


# -- restart after a crash ---------------------------------------------------


def test_a_truncated_mirror_does_not_stop_a_restart(tmp_path):
    store = saved(tmp_path, level=3)
    whole = store.path.read_bytes()
    store.path.write_bytes(whole[: len(whole) // 2])  # what a write that was not atomic leaves

    again = Store(store.path)  # corvus.db holds the state; the mirror is not read
    assert again.autonomy_level == 3
    again.save()
    assert json.loads(again.path.read_bytes())["autonomy_level"] == 3


@pytest.mark.parametrize("content", [b'{"kill_switch": true, "plans": {"p', b"", b"[1, 2]", b"\xff\xfe\x00"])
def test_a_snapshot_that_does_not_parse_is_refused_by_name(tmp_path, content):
    path = tmp_path / "state.json"
    path.write_bytes(content)
    with pytest.raises(StoreError, match="state.json"):
        Store(path)
    assert path.read_bytes() == content  # left for the operator to look at
    with pytest.raises(StoreError):  # and refused again, not loaded as empty the second time
        Store(path)


def test_temporary_files_of_a_dead_writer_are_removed_at_start(tmp_path):
    dead = tmp_path / ".state.json.4242.1.tmp"
    legacy = tmp_path / "state.tmp"
    live = tmp_path / ".state.json.4243.1.tmp"
    other = tmp_path / "relays.tmp"
    for leftover in (dead, legacy, live, other):
        leftover.write_text("{", encoding="utf-8")
    for leftover in (dead, legacy, other):
        age(leftover)

    Store(tmp_path / "state.json")
    assert not dead.exists() and not legacy.exists()
    assert live.exists()  # recent: a writer may still be on it
    assert other.exists()  # belongs to another store


# -- raw output: cache and partial lines -------------------------------------


def service(tmp_path: Path, *steps: str) -> FindingService:
    store = Store(tmp_path / "state.json")
    store.plans["plan-raw"] = Plan(
        id="plan-raw",
        kind="kerberoast",
        playbook="kerberoast",
        title="Raw output",
        action_class="intrusive",
        status=PlanStatus.done,
        transport=Transport.execute,
        profile="careful",
        requested_targets=["10.213.77.10"],
        targets=["10.213.77.10/32"],
        scope=[],
        created=datetime(2026, 12, 12, 13, 0, tzinfo=timezone.utc),
        steps=[StepState(id=s, title=s, tool="netexec", status=StepStatus.done) for s in steps or ("log",)],
    )
    store.hosts["10.213.77.10"] = {"address": "10.213.77.10", "state": "up", "ports": {}}
    (tmp_path / "raw" / "plan-raw").mkdir(parents=True)
    return FindingService(store, EvidenceLog(tmp_path / "evidence.jsonl", "test"), tmp_path / "raw")


def raw_file(tmp_path: Path, name: str = "log.txt") -> Path:
    return tmp_path / "raw" / "plan-raw" / name


def test_repeated_lookups_read_the_file_once(tmp_path):
    svc = service(tmp_path)
    path = raw_file(tmp_path)
    path.write_bytes(b"".join(b'{"seq": %d, "user": "user%d"}\n' % (n, n) for n in range(2000)))
    age(path)

    assert svc.search("plan-raw", "log", "USER1999") == ['{"seq": 1999, "user": "user1999"}']
    assert svc.search("plan-raw", "log", "user7", limit=3) == [
        '{"seq": 7, "user": "user7"}', '{"seq": 70, "user": "user70"}', '{"seq": 71, "user": "user71"}'
    ]
    assert svc.search("plan-raw", "log", "nobody") == []
    assert svc.raw_text("plan-raw", "log") == path.read_text(encoding="utf-8")
    finding = svc.propose(
        "Account listed", "info", "10.213.77.10", "Seen in the log.",
        [{"plan_id": "plan-raw", "step_id": "log", "quote": '"user": "user42"'}], "brain",
    )
    assert finding.evidence[0].sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert svc.raw_cache.reads == 1 and svc.raw_cache.hits == 4


def test_an_append_is_seen_by_the_next_lookup(tmp_path):
    svc = service(tmp_path)
    path = raw_file(tmp_path)
    path.write_bytes(b'{"n": 1, "name": "first.record"}\n')
    age(path, 7200)
    assert svc.search("plan-raw", "log", "second.record") == []
    before = svc._raw("plan-raw", "log").sha256

    with open(path, "ab") as handle:
        handle.write(b'{"n": 2, "name": "second.record"}\n')
    age(path, 3600)
    assert svc.search("plan-raw", "log", "second.record") == ['{"n": 2, "name": "second.record"}']
    entry = svc._raw("plan-raw", "log")
    assert entry.sha256 != before and entry.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert svc.raw_cache.reads == 2  # once before the append, once after, however many lookups


def test_a_rewrite_of_the_same_size_is_seen(tmp_path):
    svc = service(tmp_path)
    path = raw_file(tmp_path)
    path.write_bytes(b"password: alpha-one\n")
    age(path, 7200)
    assert svc.search("plan-raw", "log", "alpha-one") == ["password: alpha-one"]
    path.write_bytes(b"password: bravo-two\n")  # same length, later modification time
    age(path, 3600)
    assert svc.search("plan-raw", "log", "alpha-one") == []
    assert svc.search("plan-raw", "log", "bravo-two") == ["password: bravo-two"]


def test_a_file_that_was_just_written_is_not_trusted_from_memory(tmp_path):
    """Two writes inside one tick of the filesystem clock can leave the same size and the same
    modification time. A read made that soon after a write is therefore never served again."""
    svc = service(tmp_path)
    path = raw_file(tmp_path)
    path.write_bytes(b"password: alpha-one\n")
    assert svc.search("plan-raw", "log", "alpha-one") == ["password: alpha-one"]
    stamp = path.stat()
    path.write_bytes(b"password: bravo-two\n")
    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))  # the clock did not move
    assert path.stat().st_mtime_ns == stamp.st_mtime_ns and path.stat().st_size == stamp.st_size
    assert time.time_ns() - stamp.st_mtime_ns < RACY_NS, "the test ran too slowly to mean anything"

    assert svc.search("plan-raw", "log", "bravo-two") == ["password: bravo-two"]
    with pytest.raises(FindingError, match="not found verbatim"):
        svc.propose("Old text", "info", "10.213.77.10", "x",
                    [{"plan_id": "plan-raw", "step_id": "log", "quote": "password: alpha-one"}], "brain")
    assert svc.raw_cache.hits == 0


def test_a_partial_last_line_does_not_break_a_search(tmp_path):
    """A log whose writer died: the last record is cut in the middle of a character and the block
    after it was never written, so it reads back as NUL bytes."""
    svc = service(tmp_path, "log", "blank")
    path = raw_file(tmp_path, "log.json")
    torn = (
        b'{"seq": 1, "share": "\\\\\\\\castelblack\\\\all"}\r\n'
        b"this line is not json at all\n"
        b'{"seq": 2, "share": "caf\xc3\xa9"}\n'
        b'{"seq": 3, "share": "caf\xc3' + b"\x00" * 4096
    )
    path.write_bytes(torn)
    age(path)

    assert svc.search("plan-raw", "log", "castelblack") == ['{"seq": 1, "share": "\\\\\\\\castelblack\\\\all"}']
    assert svc.search("plan-raw", "log", "not json") == ["this line is not json at all"]
    assert svc.search("plan-raw", "log", "café") == ['{"seq": 2, "share": "café"}']
    # The cut record is still found, without the NUL bytes after it.
    assert svc.search("plan-raw", "log", '"seq": 3') == ['{"seq": 3, "share": "caf�']
    assert svc.search("plan-raw", "log", "\x00\x00") == []
    # The text a quote is checked against is the text the file always gave.
    with open(path, encoding="utf-8", errors="replace") as handle:
        assert svc.raw_text("plan-raw", "log") == handle.read()
    assert svc.raw_cache.reads == 1

    # The writer comes back and finishes the record: the next lookup reads the whole line.
    path.write_bytes(torn[: torn.index(b"\x00")][:-1] + b'\xc3\xa9 two"}\n')
    age(path, 1800)
    assert svc.search("plan-raw", "log", '"seq": 3') == ['{"seq": 3, "share": "café two"}']

    # A file of nothing but the unwritten block has no line to search, and says so quietly.
    raw_file(tmp_path, "blank.txt").write_bytes(b"\x00" * 512 + b"\n\n")
    assert svc.search("plan-raw", "blank", "anything") == []


def test_text_is_what_read_text_returned_before(tmp_path):
    svc = service(tmp_path)
    path = raw_file(tmp_path)
    path.write_bytes(b"\xef\xbb\xbfone\r\ntwo\rthree\n\r\nbad \xff\xfe bytes\r")
    with open(path, encoding="utf-8", errors="replace") as handle:
        expected = handle.read()
    assert svc.raw_text("plan-raw", "log") == expected
    assert "\r" not in expected and "�" in expected


def test_cache_keeps_the_most_recent_files_within_its_size(tmp_path):
    files = []
    for name in ("a", "b", "c"):
        path = tmp_path / f"{name}.txt"
        path.write_bytes(name.encode() * 10)
        age(path)
        files.append(path)
    big = tmp_path / "big.txt"
    big.write_bytes(b"x" * 26)
    age(big)

    cache = RawCache(max_bytes=25)  # room for two of the three small files
    a, b, c = files
    assert [cache.get(p).text for p in (a, b, a, c)] == ["a" * 10, "b" * 10, "a" * 10, "c" * 10]
    assert (cache.reads, cache.hits) == (3, 1)
    cache.get(a), cache.get(c)  # both kept: a was used after b
    assert (cache.reads, cache.hits) == (3, 3)
    cache.get(b)  # b was the one dropped
    assert (cache.reads, cache.hits) == (4, 3)

    assert cache.get(big).text == cache.get(big).text == "x" * 26  # larger than the cache: read each time
    assert (cache.reads, cache.hits) == (6, 3)
    cache.clear()
    cache.get(b)
    assert cache.reads == 7


def test_missing_raw_output_is_a_finding_error(tmp_path):
    svc = service(tmp_path)
    with pytest.raises(FindingError, match="is missing"):
        svc.search("plan-raw", "log", "anything")
    path = raw_file(tmp_path)
    path.write_bytes(b"here now\n")
    age(path)
    assert svc.search("plan-raw", "log", "here") == ["here now"]
    path.unlink()
    with pytest.raises(FindingError, match="is missing"):
        svc.raw_text("plan-raw", "log")
