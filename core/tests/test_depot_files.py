"""Files in the depot (Depot.add_file, open_file, the quota): a file too large, or simply not
small enough to be worth, sealing as an item's value, kept as a sealed file of its own."""

import errno
import hashlib
import json

import pytest

import turboharness.depot as depot_module
from turboharness import depot as D
from turboharness.depot import DepotError
from turboharness.service import Harness
from test_api import PASSPHRASE

GiB = 1024 ** 3


def opened(settings, monkeypatch=None):
    h = Harness(settings, runner=None)
    assert h.loot.unlock(PASSPHRASE)
    if monkeypatch is not None:  # a test machine's disk is not ours to fill: no reserve to keep
        monkeypatch.setattr(D, "FILE_RESERVE", 0)
    return h


def pieces(data: bytes, step: int = 100_000):
    for at in range(0, len(data), step):
        yield data[at : at + step]


def announced(data: bytes) -> dict:
    return {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def blob_count(h: Harness) -> int:
    return len(h.loot.files.ids())


# -- what it is for -------------------------------------------------------------------------


def test_a_file_is_taken_in_as_an_item_and_comes_back_whole(settings):
    h = opened(settings)
    data = bytes(range(256)) * 40_000  # about 10 MB: no maximum, and far past a value's 64 KiB
    where = r"\fs01\backups\backup.bak"
    view, new = h.loot.add_file(pieces(data), name="backup.bak", kind="pulled", path=where,
                                found_on="10.213.77.20", operator="op", tool="pull_file", **announced(data))
    assert new is True and view["kind"] == "file" and "value" not in view and "sealed" not in view
    assert view["file"] == {"name": "backup.bak", "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                            "kind": "pulled", "path": where, "mime": ""}
    assert view["found_on"] == ["10.213.77.20"] and view["sources"][0]["tool"] == "pull_file"
    assert blob_count(h) == 1
    assert b"".join(h.loot.open_file(view["id"], "op")) == data
    # it is a file item like the small ones in the listing, and it holds no value to reveal
    rows = h.loot.listing(kind="file")["items"]
    assert [row["id"] for row in rows] == [view["id"]] and rows[0]["file"]["name"] == "backup.bak"
    with pytest.raises(DepotError, match="it is downloaded, not read"):
        h.loot.reveal([view["id"]], "op")
    with pytest.raises(DepotError, match="it is downloaded, not read"):
        h.loot.reveal([view["id"]], "worker-1", kinds=("file",))  # a tool's narrow read: refused the same
    # every record of it says what it is and never what is in it
    log = json.dumps([entry for entry in h.evidence.read() if entry["kind"] in ("loot_file_added", "loot_file_read")])
    assert "backup.bak" in log and str(len(data)) in log and "sha256" in log
    assert "sealed" not in log and data[:64].hex() not in log and data[:64].decode("latin-1") not in log


def test_failed_metadata_replace_leaves_no_item_or_staging_file(settings, monkeypatch):
    depot = opened(settings).loot
    data = b"synthetic file"
    initial = depot.file_usage()
    replace = D.os.replace

    def full(src, dst):
        if dst == depot.path:
            raise OSError(errno.ENOSPC, "metadata disk full")
        replace(src, dst)

    with monkeypatch.context() as patch:
        patch.setattr(D.os, "replace", full)
        with pytest.raises(OSError, match="metadata disk full"):
            depot.add_file([data], name="sample", **announced(data))
    assert not depot.items and not depot._index
    assert depot.file_usage() == initial and depot._in_flight_bytes == 0
    assert not depot.path.with_suffix(".tmp").exists()
    assert not depot.files.leftovers()
    view, new = depot.add_file([data], name="retry", **announced(data))
    assert new and b"".join(depot.open_file(view["id"], "op")) == data


def test_audit_failure_after_metadata_commit_preserves_the_file(settings, monkeypatch):
    depot = opened(settings).loot
    data = b"committed before audit"

    def fail(kind, *args, **kwargs):
        assert kind == "loot_file_added"
        raise OSError("audit unavailable")

    monkeypatch.setattr(depot.evidence, "append", fail)
    with pytest.raises(OSError, match="audit unavailable"):
        depot.add_file([data], name="sample", **announced(data))
    assert depot._in_flight_bytes == 0
    again = opened(settings).loot
    item = again.has_file(announced(data)["sha256"])
    assert again.file_usage()["files"] == 1
    assert b"".join(again.open_file(item.id, "op")) == data


def test_it_survives_a_restart(settings):
    h = opened(settings)
    data = b"pulled across a restart" * 10_000
    view, _ = h.loot.add_file([data], name="notes.txt", **announced(data))
    again = Harness(settings, runner=None)
    with pytest.raises(DepotError, match="depot locked"):  # after a restart: locked, nothing handed out
        list(again.loot.open_file(view["id"], "op"))
    with pytest.raises(DepotError, match="depot locked"):
        again.loot.has_file(announced(data)["sha256"])  # the digest is keyed: locked means not even "is it there"
    assert again.loot.unlock(PASSPHRASE)
    assert b"".join(again.loot.open_file(view["id"], "op")) == data
    assert again.loot.has_file(announced(data)["sha256"]).id == view["id"]


def test_an_empty_file_is_a_file(settings):
    h = opened(settings)
    view, _ = h.loot.add_file([], name="empty", **announced(b""))
    assert view["file"]["size"] == 0 and b"".join(h.loot.open_file(view["id"], "op")) == b""


# -- what must not be filed --------------------------------------------------------------------


def test_what_arrives_is_checked_against_what_was_announced(settings):
    h = opened(settings)
    data = b"a backup" * 20_000
    other = b"a diffrent backup" * 20_000
    said = announced(data)
    with pytest.raises(DepotError, match="not the file that was announced"):
        h.loot.add_file(pieces(other), name="backup.bak", **said)
    with pytest.raises(DepotError, match="not the file that was announced"):
        h.loot.add_file(pieces(data[:-5]), name="backup.bak", **said)
    with pytest.raises(DepotError, match="SHA-256"):
        h.loot.add_file(pieces(data), name="backup.bak", size=len(data), sha256="no")
    assert blob_count(h) == 0 and h.loot.listing(kind="file")["items"] == []
    assert h.loot.files.leftovers() == []


def test_a_stream_that_breaks_off_leaves_nothing(settings):
    h = opened(settings)
    data = b"x" * 5_000_000

    def source():
        yield data[:3_000_000]
        raise OSError(104, "the runner went away")

    with pytest.raises(OSError):
        h.loot.add_file(source(), name="cut.bak", **announced(data))
    assert blob_count(h) == 0 and h.loot.files.leftovers() == [] and not h.loot.files.directory.exists() or h.loot.files.ids() == []


def test_the_quota_bounds_the_engagement_and_nothing_bounds_a_file(settings, monkeypatch):
    h = opened(settings, monkeypatch)
    assert h.loot.file_usage()["quota_gb"] == 20 and h.loot.file_usage()["stored_bytes"] == 0
    assert h.loot.set_file_quota_gb(1, "op")["quota_gb"] == 1
    real_total = h.loot.files.total
    monkeypatch.setattr(h.loot.files, "total", lambda: GiB - 10)
    with pytest.raises(DepotError, match=r"over the engagement's file quota: 1\.0 GiB is stored, the quota is 1 GiB, and this file is 0\.0 GiB"):
        h.loot.add_file([b"y" * 1000], name="one-more.bak", **announced(b"y" * 1000))
    assert blob_count(h) == 0
    monkeypatch.setattr(h.loot.files, "total", real_total)
    # no maximum of a file's own: 256 MiB is nothing special, and the quota is the only bound
    data = bytes(range(256)) * 1024 * 1024
    view, _ = h.loot.add_file(iter([data[i : i + 4_000_000] for i in range(0, len(data), 4_000_000)]), name="big.vhdx", **announced(data))
    assert view["file"]["size"] == 256 * 1024 * 1024 and h.loot.file_usage()["stored_bytes"] >= len(data)


def test_the_disk_it_lands_on_is_checked_with_a_reserve(settings, monkeypatch):
    h = opened(settings)
    real = depot_module.shutil.disk_usage
    monkeypatch.setattr(depot_module.shutil, "disk_usage", lambda where: real(where)._replace(free=D.FILE_RESERVE + 900))
    with pytest.raises(DepotError, match="not enough disk"):
        h.loot.add_file([b"z" * 1000], name="x.bak", **announced(b"z" * 1000))
    monkeypatch.setattr(depot_module.shutil, "disk_usage", lambda where: real(where)._replace(free=D.FILE_RESERVE + 5000))
    view, _ = h.loot.add_file([b"z" * 1000], name="x.bak", **announced(b"z" * 1000))
    assert view["file"]["size"] == 1000
    assert h.loot.file_room(-1) and h.loot.file_room("big")  # not a size: refused, not believed


def test_the_quota_is_the_operators_to_set(settings):
    h = opened(settings)
    assert h.loot.file_usage() == {"quota_gb": 20, "quota_bytes": 20 * GiB, "stored_bytes": 0, "files": 0}
    for bad in (0, -1, 2.5, "20", D.FILE_QUOTA_MAX_GB + 1, None):
        with pytest.raises(DepotError, match="whole number of GiB"):
            h.loot.set_file_quota_gb(bad, "op")
    assert h.loot.set_file_quota_gb(50, "op")["quota_gb"] == 50
    again = Harness(settings, runner=None)  # kept beside the depot, and not in its locked contents
    assert again.loot.file_usage()["quota_gb"] == 50
    kinds = [entry["kind"] for entry in again.evidence.read()]
    assert kinds.count("depot_file_quota_set") == 1


def test_nothing_of_a_file_happens_while_the_depot_is_locked(settings):
    h = Harness(settings, runner=None)
    assert h.loot.unlock(PASSPHRASE)
    view, _ = h.loot.add_file([b"secret backup"], name="b.bak", **announced(b"secret backup"))
    h.loot._key = None  # what the operator's lock does: the key leaves memory
    with pytest.raises(DepotError):
        h.loot.add_file([b"more"], name="c.bak", **announced(b"more"))
    with pytest.raises(DepotError):
        list(h.loot.open_file(view["id"], "op"))


# -- the same file twice, and taking one out ------------------------------------------------------


def test_the_same_file_pulled_twice_is_one_item_with_two_sources(settings):
    h = opened(settings)
    data = b"the same backup" * 20_000
    first, new = h.loot.add_file(pieces(data), name="backup.bak", found_on="fs01", tool="pull_file", **announced(data))
    second, new_again = h.loot.add_file(pieces(data), name="backup.bak", found_on="fs02", tool="pull_file", **announced(data))
    assert new and not new_again and second["id"] == first["id"]
    assert sorted(second["found_on"]) == ["fs01", "fs02"] and len(second["sources"]) == 2
    assert blob_count(h) == 1 and h.loot.file_usage()["files"] == 1
    assert h.loot.has_file(announced(b"somewhere else")["sha256"]) is None
    assert h.loot.has_file("not a digest") is None


def test_deleting_an_item_deletes_its_file_and_wiping_deletes_them_all(settings):
    h = opened(settings)
    a, _ = h.loot.add_file([b"aaa" * 10_000], name="a.bak", **announced(b"aaa" * 10_000))
    b, _ = h.loot.add_file([b"bbb" * 10_000], name="b.bak", **announced(b"bbb" * 10_000))
    small = h.loot.add_manual("file", "the text around a match", origin="runner", tool="snaffle")  # a value, as before
    assert blob_count(h) == 2 and h.loot.summary()["total"] == 3
    h.loot.delete(a["id"], "op")
    assert blob_count(h) == 1 and h.loot.has_file(announced(b"aaa" * 10_000)["sha256"]) is None
    h.loot.delete(small["id"], "op")  # an item with a value has no file: nothing to remove, no error
    assert blob_count(h) == 1 and b"".join(h.loot.open_file(b["id"], "op")) == b"bbb" * 10_000
    with pytest.raises(DepotError, match="unknown loot item"):
        h.loot.open_file(a["id"], "op")
    plain = h.loot.add_manual("password", "Winter-is-coming", origin="operator")
    with pytest.raises(DepotError, match="holds no file"):
        list(h.loot.open_file(plain["id"], "op"))
    h.loot.wipe("op")
    assert blob_count(h) == 0 and not h.loot.files.directory.exists() and h.loot.file_usage() == {
        "quota_gb": 20, "quota_bytes": 20 * GiB, "stored_bytes": 0, "files": 0}


def test_an_interrupted_seal_is_on_show_and_never_counted(settings):
    h = opened(settings)
    stray = h.loot.files.directory / "aa" / "loot-zz00000001.beef.part"
    stray.parent.mkdir(parents=True)
    stray.write_bytes(b"..." * 1000)
    assert [path.name for path in h.loot.files.leftovers()] == [stray.name]
    assert h.loot.file_usage() == {"quota_gb": 20, "quota_bytes": 20 * GiB, "stored_bytes": 0, "files": 0}


def test_the_depot_file_stays_small_no_matter_what_is_pulled(settings):
    """The reason the files are kept apart: loot.json is written again on every add, so a file
    must never be in it."""
    h = opened(settings)
    data = b"q" * 3_000_000
    view, _ = h.loot.add_file([data], name="q.bak", **announced(data))
    h.loot.add_manual("password", "a-password", origin="operator")
    size = h.loot.path.stat().st_size
    assert size < 200_000 and b"".join(h.loot.open_file(view["id"], "op")) == data
    with pytest.raises(DepotError, match="no uncracked hashes"):
        h.loot.export_hashes("op")  # a file is not a hash: there was nothing at all to export
