"""A finished job's files, taken into the depot by the engine (PlaybookEngine._take_files).

The contract with the runner: a result carries its files as rows (id, status, size, digest,
where the file was) and never the bytes; the core streams each from the runner and seals it
into the depot; the runner lets go of them when told. Each test is one of the ways this must
not go wrong: a file over the quota, a file that is not what its row said, a stream that breaks,
the depot locked, the runner naming no job."""

from __future__ import annotations

import asyncio
import hashlib
import json
from types import SimpleNamespace

import pytest

import turboharness.depot as D
from turboharness.depot import DepotError
from turboharness.playbooks import acting
from turboharness.runner_client import RunnerError
from turboharness.service import Harness
from test_api import PASSPHRASE

GiB = 1024 ** 3
BIG = b"\x51\x03backup bytes\x00" * 20_000  # 340 KB, with bytes a JSON log would show if it leaked


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def row(fid: str, data: bytes, status: str = "pulled", **more) -> dict:
    return {"id": fid, "status": status, "size": len(data), "sha256": digest(data), "name": f"{fid}.bak",
            "host": "10.213.77.20", "share": "backups", "path": r"\\fs01\backups\file.bak", **more}


class Held:
    def __init__(self, store, fid: str, data: bytes, break_after: int | None = None, lie: bool = False) -> None:
        self.size, self.sha256 = len(data), digest(data)
        if lie:
            self.size += 1
        self._store, self._fid, self._data, self._break = store, fid, data, break_after
        self.closed = False

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_) -> bool:
        self.closed = True
        self._store.closed.append(self._fid)
        return False

    @property
    def chunks(self):
        step = 50_000
        for at in range(0, len(self._data), step):
            if self._break is not None and at >= self._break:
                raise RunnerError("the file broke off on its way from the runner")
            yield self._data[at : at + step]


class FakeRunner:
    """What the engine needs of the runner for files: open one by id, and let go of a job's."""

    def __init__(self) -> None:
        self.holds: dict[tuple[str, str], bytes | Exception] = {}
        self.asked: list[tuple[str, str]] = []
        self.released: list[str] = []
        self.closed: list[str] = []
        self.lie: set[str] = set()
        self.break_at: dict[str, int] = {}

    def hold(self, job_id: str, fid: str, data: bytes) -> None:
        self.holds[(job_id, fid)] = data

    async def job_file(self, job_id: str, file_id: str):
        self.asked.append((job_id, file_id))
        held = self.holds.get((job_id, file_id))
        if held is None:
            raise RunnerError(f"runner has no file {file_id} for job {job_id}: 404 b'not found'")
        if isinstance(held, Exception):
            raise held
        return Held(self, file_id, held, self.break_at.get(file_id), file_id in self.lie)

    async def release_files(self, job_id: str) -> int:
        self.released.append(job_id)
        return sum(1 for job, _ in self.holds if job == job_id)


def engine_for(settings, _unused=None):
    h = Harness(settings, runner=None)
    assert h.loot.unlock(PASSPHRASE)
    return h, h.playbooks


def take(h, runner, raw: dict, *, monkeypatch=None, quota: int | None = None):
    if quota is not None:
        h.loot.set_file_quota_gb(quota, "op")
    desc = acting.get("snaffle")
    h.playbooks.runner = runner  # the engine asks ITS runner for files: ours
    return asyncio.run(h.playbooks._take_files(SimpleNamespace(id="plan-1", kind="snaffle"), SimpleNamespace(id="step-1"), desc, raw))


def blobs(h) -> int:
    return len(h.loot.files.ids())


# -- what it is for -------------------------------------------------------------------------


def test_a_jobs_files_are_sealed_into_the_depot_and_its_rows_say_so(settings):
    h, engine = engine_for(settings)
    runner = FakeRunner()
    a, b, c = BIG, BIG + b"kept", b"a refused row's file that is never asked for"
    runner.hold("job-7", "f1", a)
    runner.hold("job-7", "f2", b)
    raw = take(h, runner, {"hits": [], "job_id": "job-7", "files": [row("f1", a), row("f2", b, status="kept", rules="KeepDbConnStringPw")]})

    assert runner.asked == [("job-7", "f1"), ("job-7", "f2")] and runner.released == ["job-7"]
    assert runner.closed == ["f1", "f2"] and blobs(h) == 2
    first, second = raw["files"]
    assert first["file_kept"] is True and second["file_kept"] is True and first["loot_id"] != second["loot_id"]
    assert first["status"] == "pulled" and second["status"] == "kept"  # the row is the runner's, and more beside
    one, two = h.loot.items[first["loot_id"]], h.loot.items[second["loot_id"]]
    assert one.file.kind == "pulled" and two.file.kind == "kept" and one.file.path == r"\\fs01\backups\file.bak"
    assert one.found_on == ["10.213.77.20"] and one.sources[0].tool == acting.get("snaffle").tool and one.sources[0].by == "runner"
    assert two.note == "KeepDbConnStringPw" and "kept_file" in two.tags
    assert b"".join(h.loot.open_file(one.id, "op")) == a and b"".join(h.loot.open_file(two.id, "op")) == b
    assert h.loot.file_usage()["files"] == 2


def test_nothing_of_a_file_is_in_the_evidence_log(settings):
    h, engine = engine_for(settings)
    runner = FakeRunner()
    runner.hold("job-7", "f1", BIG)
    take(h, runner, {"job_id": "job-7", "files": [row("f1", BIG)]})
    log = (h.dir / "evidence.jsonl").read_text(encoding="utf-8")
    entries = [json.loads(line) for line in log.splitlines() if line.strip()]
    mine = [e for e in entries if e["kind"] == "job_files"]
    assert len(mine) == 1
    said = mine[0]["payload"]
    assert said["plan"] == "plan-1" and said["tool"] == acting.get("snaffle").tool
    assert said["files"] == 1 and len(said["taken"]) == 1 and said["not_taken"] == []
    assert BIG[:64].hex() not in log and BIG[:40].decode("latin-1") not in log
    added = [e for e in entries if e["kind"] == "loot_file_added"]
    assert added and added[0]["payload"]["sha256"] == digest(BIG) and added[0]["payload"]["new"] is True


def test_a_result_with_no_files_is_left_alone_and_the_runner_is_not_asked(settings):
    h, engine = engine_for(settings)
    runner = FakeRunner()
    for raw in ({"hits": [1]}, {"hits": [], "files": []}, {"hits": [], "files": None}, [1, 2], "not a result"):
        before = json.dumps(raw, sort_keys=True, default=str)
        after = take(h, runner, raw)
        assert json.dumps(after, sort_keys=True, default=str) == before
    assert runner.asked == [] and runner.released == [] and blobs(h) == 0


# -- what must not be filed --------------------------------------------------------------------


def test_a_file_over_the_engagements_quota_is_not_even_fetched(settings, monkeypatch):
    h, engine = engine_for(settings, monkeypatch)
    runner = FakeRunner()
    runner.hold("job-7", "f1", BIG)
    runner.hold("job-7", "f2", BIG + b"other")
    h.loot.set_file_quota_gb(1, "op")
    real = h.loot.files.total
    monkeypatch.setattr(h.loot.files, "total", lambda: GiB - 10)
    raw = take(h, runner, {"job_id": "job-7", "files": [row("f1", BIG), row("f2", BIG + b"other")]})
    assert runner.asked == [] and blobs(h) == 0 and runner.released == ["job-7"]  # let go all the same
    for kept in raw["files"]:
        assert kept["file_kept"] is False and "over the engagement's file quota" in kept["file_why"] and "1 GiB" in kept["file_why"]
    assert "loot_id" not in raw["files"][0]


def test_a_file_already_in_the_depot_is_not_fetched_again(settings):
    h, engine = engine_for(settings)
    runner = FakeRunner()
    runner.hold("job-7", "f1", BIG)
    first = take(h, runner, {"job_id": "job-7", "files": [row("f1", BIG)]})["files"][0]
    assert first["file_kept"] and blobs(h) == 1
    runner.hold("job-8", "f9", BIG)  # the same file, pulled by another plan
    runner.asked.clear()
    second = take(h, runner, {"job_id": "job-8", "files": [row("f9", BIG, host="10.213.77.21")]})["files"][0]
    assert second["file_kept"] and second["loot_id"] == first["loot_id"] and "already in the depot" in second["file_why"]
    assert runner.asked == [] and blobs(h) == 1 and runner.released == ["job-7", "job-8"]
    item = h.loot.items[first["loot_id"]]
    assert len(item.sources) == 2 and item.sightings == 2 and sorted(item.found_on) == ["10.213.77.20", "10.213.77.21"]


def test_a_file_that_is_not_what_its_row_said_is_not_taken(settings):
    h, engine = engine_for(settings)
    runner = FakeRunner()
    runner.hold("job-7", "f1", BIG)
    runner.lie.add("f1")  # the runner offers another size than its row
    out = take(h, runner, {"job_id": "job-7", "files": [row("f1", BIG)]})["files"][0]
    assert out["file_kept"] is False and "not the file its row announced" in out["file_why"]
    assert runner.closed == ["f1"] and blobs(h) == 0 and h.loot.files.leftovers() == [] and runner.released == ["job-7"]


def test_a_stream_that_breaks_off_leaves_nothing(settings):
    h, engine = engine_for(settings)
    runner = FakeRunner()
    runner.hold("job-7", "f1", BIG)
    runner.break_at["f1"] = 120_000
    out = take(h, runner, {"job_id": "job-7", "files": [row("f1", BIG)]})["files"][0]
    assert out["file_kept"] is False and "not taken in" in out["file_why"] and "broke off" in out["file_why"]
    assert blobs(h) == 0 and h.loot.files.leftovers() == [] and h.loot.listing(kind="file")["items"] == []
    assert runner.closed == ["f1"] and runner.released == ["job-7"]


def test_a_row_whose_digest_the_runner_does_not_confirm_is_not_fetched(settings):
    """The row says one digest and the runner announces another: the stream is opened, and read
    for nothing. (That
    the depot itself refuses a stream which is not the file it was announced as is
    test_depot_files' to show.)"""
    h, engine = engine_for(settings)
    runner = FakeRunner()
    runner.hold("job-7", "f1", BIG)
    lying = row("f1", BIG)
    lying["sha256"] = digest(BIG + b"x")
    out = take(h, runner, {"job_id": "job-7", "files": [lying]})["files"][0]
    assert out["file_kept"] is False and "not the file its row announced" in out["file_why"]
    assert runner.asked == [("job-7", "f1")] and runner.closed == ["f1"] and blobs(h) == 0 and runner.released == ["job-7"]


def test_a_runner_that_announces_no_digest_is_believed_by_its_row_then_checked_by_the_depot(settings):
    """The endpoint's digest header is optional in the contract: then the row's is what the file
    is announced as, and the depot refuses a stream that is not it, leaving nothing behind."""
    h, engine = engine_for(settings)
    runner = FakeRunner()
    runner.hold("job-7", "f1", BIG)
    real = runner.job_file

    async def no_digest(job_id, file_id):
        held = await real(job_id, file_id)
        held.sha256 = ""
        return held

    runner.job_file = no_digest
    lying = row("f1", BIG)
    lying["sha256"] = digest(BIG + b"x")
    out = take(h, runner, {"job_id": "job-7", "files": [lying]})["files"][0]
    assert out["file_kept"] is False and "not the file that was announced" in out["file_why"]
    assert runner.asked == [("job-7", "f1")] and blobs(h) == 0 and h.loot.files.leftovers() == []
    runner.asked.clear()
    runner.hold("job-8", "f1", BIG)
    honest = take(h, runner, {"job_id": "job-8", "files": [row("f1", BIG)]})["files"][0]
    assert honest["file_kept"] is True and blobs(h) == 1


def test_a_file_the_runner_will_not_serve_is_a_row_that_says_so(settings):
    h, engine = engine_for(settings)
    runner = FakeRunner()
    out = take(h, runner, {"job_id": "job-7", "files": [row("f1", BIG)]})["files"][0]
    assert out["file_kept"] is False and "not taken in" in out["file_why"] and "404" in out["file_why"]
    assert blobs(h) == 0 and runner.released == ["job-7"]


def test_a_file_with_no_job_to_hold_it_is_not_asked_for(settings):
    h, engine = engine_for(settings)
    runner = FakeRunner()
    runner.hold("job-7", "f1", BIG)
    raw = {"files": [row("f1", BIG)]}
    out = take(h, runner, raw)["files"][0]
    assert out["file_kept"] is False and "not the job that holds it" in out["file_why"]
    assert runner.asked == [] and runner.released == [] and blobs(h) == 0


def test_a_row_that_names_no_size_or_digest_is_refused_before_anything_is_fetched(settings):
    h, engine = engine_for(settings)
    runner = FakeRunner()
    bad = [row("f1", BIG, size=None), row("f2", BIG, sha256="zz"), row("f3", BIG, size=-1), "not a row"]
    out = take(h, runner, {"job_id": "job-7", "files": bad})["files"]
    assert runner.asked == [] and blobs(h) == 0
    assert all(kept["file_kept"] is False for kept in out)
    assert "no size or no digest" in out[0]["file_why"] and "cannot read" in out[3]["why"]


def test_rows_the_runner_will_not_serve_are_left_as_they_are(settings):
    h, engine = engine_for(settings)
    runner = FakeRunner()
    refused = row("f2", BIG, status="too big", why="over the size limit")
    refused.pop("sha256")
    out = take(h, runner, {"job_id": "job-7", "files": [refused]})["files"]
    assert out == [{**refused, "file_kept": False}] and runner.asked == [] and runner.released == ["job-7"]


def test_nothing_is_taken_while_the_depot_is_locked_and_the_runner_lets_go_all_the_same(settings):
    h, engine = engine_for(settings)
    runner = FakeRunner()
    runner.hold("job-7", "f1", BIG)
    h.loot._key = None
    out = take(h, runner, {"job_id": "job-7", "files": [row("f1", BIG)]})["files"][0]
    assert out["file_kept"] is False and "depot locked" in out["file_why"]
    assert runner.asked == [] and runner.released == ["job-7"] and blobs(h) == 0


def test_the_disk_is_asked_before_a_file_is_fetched(settings, monkeypatch):
    h, engine = engine_for(settings)
    runner = FakeRunner()
    runner.hold("job-7", "f1", BIG)
    real = D.shutil.disk_usage
    monkeypatch.setattr(D.shutil, "disk_usage", lambda where: real(where)._replace(free=D.FILE_RESERVE + 100))
    out = take(h, runner, {"job_id": "job-7", "files": [row("f1", BIG)]})["files"][0]
    assert out["file_kept"] is False and "not enough disk" in out["file_why"]
    assert runner.asked == [] and runner.released == ["job-7"]


def test_release_failure_is_visible_without_logging_response_body(settings, monkeypatch, caplog):
    h, _ = engine_for(settings)
    runner = FakeRunner()
    runner.hold("job-7", "f1", BIG)

    async def fail(job_id):
        raise RunnerError("sensitive response body")

    monkeypatch.setattr(runner, "release_files", fail)
    result = take(h, runner, {"job_id": "job-7", "files": [row("f1", BIG)]})
    assert result["files"][0]["file_kept"]
    events = [e["payload"] for e in h.evidence.read() if e["kind"] == "job_files_release_failed"]
    assert len(events) == 1 and events[0]["job"] == "job-7" and events[0]["error"] == "RunnerError"
    assert "release" in caplog.text and "sensitive response body" not in caplog.text + json.dumps(events)


def test_the_runner_lets_go_even_when_taking_fails_in_a_way_not_foreseen(settings, monkeypatch):
    h, engine = engine_for(settings)
    runner = FakeRunner()
    runner.hold("job-7", "f1", BIG)

    def explode(*_, **__):
        raise RuntimeError("a defect in the depot")

    monkeypatch.setattr(h.loot, "has_file", explode)
    with pytest.raises(RuntimeError):
        take(h, runner, {"job_id": "job-7", "files": [row("f1", BIG)]})
    assert runner.released == ["job-7"] and blobs(h) == 0


def test_the_whole_run_does_not_stop_for_one_file(settings):
    h, engine = engine_for(settings)
    runner = FakeRunner()
    runner.hold("job-7", "f1", BIG)
    runner.hold("job-7", "f2", BIG + b"two")
    runner.hold("job-7", "f3", BIG + b"three")
    runner.break_at["f2"] = 10_000
    rows = take(h, runner, {"job_id": "job-7", "files": [row("f1", BIG), row("f2", BIG + b"two"), row("f3", BIG + b"three")]})["files"]
    assert [kept["file_kept"] for kept in rows] == [True, False, True] and blobs(h) == 2
    entries = [json.loads(line) for line in (h.dir / "evidence.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    said = [e["payload"] for e in entries if e["kind"] == "job_files"][0]
    assert said["files"] == 3 and len(said["taken"]) == 2 and len(said["not_taken"]) == 1


def test_the_plan_kind_and_tool_travel_with_the_file(settings):
    h, engine = engine_for(settings)
    runner = FakeRunner()
    runner.hold("job-7", "f1", BIG)
    out = take(h, runner, {"job_id": "job-7", "files": [row("f1", BIG)]})["files"][0]
    source = h.loot.items[out["loot_id"]].sources[0]
    assert source.tool == acting.get("snaffle").tool and source.by == "runner"
    assert h.loot.items[out["loot_id"]].sources[0].origin == "snaffle"  # the plan's kind
