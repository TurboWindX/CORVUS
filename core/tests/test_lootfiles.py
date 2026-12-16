"""The depot's sealed files (turboharness.lootfiles): a file too large for an item's value,
sealed in chunks on disk. Every test here is something that must not pass: a changed byte, a
chunk moved, a file cut short, a file of another depot."""

import hashlib
import os
import struct
from pathlib import Path

import pytest

from turboharness import lootfiles
from turboharness.lootfiles import CHUNK, HEADER, FileStore, FileStoreError

ID = "loot-abcdef1234"
KEY = bytes(range(32))


def store(tmp_path: Path, key: bytes = KEY) -> FileStore:
    return FileStore(tmp_path / "loot-files", lambda: key)


def pieces(total: int, step: int = 100_000):
    """`total` bytes of a fixed pattern, in pieces of `step`: not random, so two runs agree."""
    block = bytes(range(256)) * (step // 256)
    given = 0
    while given < total:
        part = block[: min(step, total - given)]
        given += len(part)
        yield part


def sealed(tmp_path: Path, total: int = 1_500_000, chunk: int = 4096) -> tuple[FileStore, dict, bytes]:
    data = b"".join(pieces(total))
    mine = store(tmp_path)
    record = mine.seal(ID, pieces(total), chunk_size=chunk)
    return mine, record, data


def rebuilt(tmp_path: Path) -> FileStore:
    """The same store opened again, as the depot is after a restart."""
    return store(tmp_path)


# -- what it is for -------------------------------------------------------------------------


def test_a_file_is_sealed_and_comes_back_whole(tmp_path: Path):
    mine, record, data = sealed(tmp_path)
    assert record == {"size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "chunks": -(-len(data) // 4096)}
    assert b"".join(mine.open_verified(ID, record["size"], record["sha256"])) == data
    assert b"".join(rebuilt(tmp_path).open_verified(ID, record["size"], record["sha256"])) == data  # after a restart


def test_nothing_large_is_ever_held_whole(tmp_path: Path):
    """The point of the format: a file many times a chunk is sealed and read chunk by chunk. This
    is 320 chunks with the default size kept small; what it bounds is the size of any one buffer."""
    total = 320 * 64 * 1024
    mine, record, data = sealed(tmp_path, total, chunk=64 * 1024)
    assert record["chunks"] == 320 and b"".join(mine.open_verified(ID, record["size"], record["sha256"])) == data
    biggest = max(map(len, mine.open_verified(ID, record["size"], record["sha256"])))
    assert biggest <= 64 * 1024


def test_an_empty_file_is_a_file(tmp_path: Path):
    mine = store(tmp_path)
    record = mine.seal(ID, [])
    assert record == {"size": 0, "sha256": hashlib.sha256(b"").hexdigest(), "chunks": 1}
    assert list(mine.open_verified(ID, 0, record["sha256"])) == [b""]


def test_pieces_of_any_size_are_cut_into_chunks(tmp_path: Path):
    """A source hands over what it has: one byte at a time, or far more than a chunk."""
    mine = store(tmp_path)
    data = b"x" * 3000
    record = mine.seal(ID, [bytes([b]) for b in data], chunk_size=1024)  # 3000 pieces of one byte
    assert record["chunks"] == 3 and record["size"] == 3000
    assert b"".join(mine.open_verified(ID, 3000, hashlib.sha256(data).hexdigest())) == data
    mine.seal("loot-other00001", [b"y" * 9000], chunk_size=1024)  # one piece of nearly nine chunks
    assert b"".join(mine.open_verified("loot-other00001", 9000, hashlib.sha256(b"y" * 9000).hexdigest())) == b"y" * 9000


def test_a_seal_that_stops_part_way_leaves_nothing(tmp_path: Path):
    mine = store(tmp_path)

    def source():
        yield b"a" * 5000
        raise OSError(68, "a share went away")

    with pytest.raises(OSError):
        mine.seal(ID, source(), chunk_size=1024)
    assert not mine.exists(ID) and mine.leftovers() == [] and mine.total() == 0
    assert list((tmp_path / "loot-files").rglob("*.part")) == []


def test_failed_partial_cleanup_logs_without_masking_source_error(tmp_path, monkeypatch, caplog):
    mine = store(tmp_path)

    def source():
        yield b"x" * 5000
        raise OSError("stream interrupted")

    def denied(path, **kwargs):
        assert path.suffix == ".part"
        raise PermissionError("private path")

    with monkeypatch.context() as patch:
        patch.setattr(Path, "unlink", denied)
        with pytest.raises(OSError, match="stream interrupted"):
            mine.seal(ID, source(), chunk_size=1024)
    assert len(mine.leftovers()) == 1 and not mine.exists(ID) and mine.total() == 0
    assert ID in caplog.text and "PermissionError" in caplog.text and "private path" not in caplog.text


def test_an_existing_file_is_replaced_only_by_a_whole_one(tmp_path: Path):
    mine, record, data = sealed(tmp_path, 3000, chunk=1024)

    def broken():
        yield b"b" * 5000
        raise OSError(28, "no space left")

    with pytest.raises(OSError):
        mine.seal(ID, broken(), chunk_size=1024)
    assert b"".join(mine.open_verified(ID, record["size"], record["sha256"])) == data  # the first, untouched


def test_the_item_decides_what_the_file_must_be(tmp_path: Path):
    """The header is in the clear. What the depot's item says (size, digest) is what is checked."""
    mine, record, data = sealed(tmp_path)
    with pytest.raises(FileStoreError, match="not the size"):
        list(mine.open_verified(ID, record["size"] + 1, record["sha256"]))
    with pytest.raises(FileStoreError, match="not the file the item records"):
        list(mine.open_verified(ID, record["size"], "0" * 64))
    assert mine.verify(ID, record["size"], record["sha256"].upper()) is None  # the digest as it is printed


# -- what must not pass -----------------------------------------------------------------------


def the_file(tmp_path: Path) -> Path:
    return tmp_path / "loot-files" / ID[-2:] / f"{ID}.blob"


FIELDS = ("magic", "version", "chunk", "count", "total", "digest", "prefix")


def rehead(path: Path, **changes) -> None:
    """Rewrite a file's header with some fields changed, padding and all: the header record is
    69 bytes in a 128-byte header, and a header written without its padding moves every chunk
    after it. (Two tests here once did that and were refused for the wrong reason.)"""
    raw = path.read_bytes()
    fields = dict(zip(FIELDS, lootfiles._ENVELOPE.unpack(raw[: lootfiles._ENVELOPE.size])))
    unknown = set(changes) - set(FIELDS)
    assert not unknown, unknown
    fields.update(changes)
    path.write_bytes(
        lootfiles._ENVELOPE.pack(*(fields[name] for name in FIELDS)) + bytes(HEADER - lootfiles._ENVELOPE.size) + raw[HEADER:]
    )


def chunk_spans(record: dict, raw: bytes) -> list[tuple[int, int]]:
    """Where each chunk is in the file: (start, length) of its length field and its sealed body."""
    at, spans = HEADER, []
    for _ in range(record["chunks"]):
        (length,) = struct.unpack(">I", raw[at : at + 4])
        spans.append((at, 4 + length))
        at += 4 + length
    return spans


def test_a_changed_byte_does_not_open(tmp_path: Path):
    mine, record, _ = sealed(tmp_path)
    path = the_file(tmp_path)
    raw = bytearray(path.read_bytes())
    raw[HEADER + 60] ^= 0x01  # inside the first sealed chunk
    path.write_bytes(bytes(raw))
    with pytest.raises(FileStoreError, match="does not open"):
        mine.verify(ID, record["size"], record["sha256"])


def test_a_chunk_moved_to_another_place_does_not_open(tmp_path: Path):
    """The second chunk put where the first was: its place is part of what it was sealed with."""
    mine, record, _ = sealed(tmp_path, 3000, chunk=1024)
    path = the_file(tmp_path)
    raw = path.read_bytes()
    first = HEADER + 4 + 1024 + 16  # the length, the chunk, the tag
    (a,) = struct.unpack(">I", raw[HEADER : HEADER + 4])
    (b,) = struct.unpack(">I", raw[first : first + 4])
    head, chunk_a, chunk_b, tail = raw[:HEADER], raw[HEADER : first], raw[first : first + 4 + b], raw[first + 4 + b :]
    path.write_bytes(head + chunk_b + chunk_a + tail)
    with pytest.raises(FileStoreError):
        mine.verify(ID, record["size"], record["sha256"])


def test_a_chunk_of_another_file_does_not_open(tmp_path: Path):
    mine, record, _ = sealed(tmp_path, 3000, chunk=1024)
    other = "loot-other00001"
    mine.seal(other, pieces(3000), chunk_size=1024)
    path, that = the_file(tmp_path), mine._path(other)
    path.write_bytes(path.read_bytes()[:HEADER] + that.read_bytes()[HEADER:])  # its chunks, my header
    with pytest.raises(FileStoreError):
        mine.verify(ID, record["size"], record["sha256"])


def test_a_file_cut_short_does_not_pass_for_whole(tmp_path: Path):
    """The header says three chunks. Take the last one away and edit the header to say two and a
    smaller size, and let the item be edited to agree: the second chunk was sealed as
    not-a-last-one, and that is what refuses it."""
    mine, record, data = sealed(tmp_path, 3000, chunk=1024)
    assert record["chunks"] == 3
    path = the_file(tmp_path)
    raw = path.read_bytes()
    spans = chunk_spans(record, raw)
    kept = 2
    shorter = data[: 1024 * kept]
    path.write_bytes(raw[: spans[kept - 1][0] + spans[kept - 1][1]])
    rehead(path, count=kept, total=len(shorter), digest=hashlib.sha256(shorter).digest())
    with pytest.raises(FileStoreError, match="does not open"):
        mine.verify(ID, len(shorter), hashlib.sha256(shorter).hexdigest())


def test_a_dropped_middle_chunk_does_not_pass_for_whole(tmp_path: Path):
    """The second of three chunks taken away, the header's size left whole: the count and the
    total no longer agree with what is there."""
    mine, record, _ = sealed(tmp_path, 3000, chunk=1024)
    path = the_file(tmp_path)
    raw = path.read_bytes()
    (start, length), = chunk_spans(record, raw)[1:2]
    path.write_bytes(raw[:start] + raw[start + length :])
    with pytest.raises(FileStoreError, match="does not open"):  # the third chunk is not the second
        mine.verify(ID, record["size"], record["sha256"])


def test_a_last_chunk_used_twice_does_not_open(tmp_path: Path):
    """The last chunk (sealed as one) put in the place of one before it."""
    mine, record, _ = sealed(tmp_path, 3000, chunk=1024)
    path = the_file(tmp_path)
    raw = path.read_bytes()
    at, starts = HEADER, []
    for _ in range(record["chunks"]):
        (length,) = struct.unpack(">I", raw[at : at + 4])
        starts.append((at, 4 + length))
        at += 4 + length
    (s0, n0), (s2, n2) = starts[0], starts[2]
    path.write_bytes(raw[:s0] + raw[s2 : s2 + n2] + raw[s0 + n0 : s2] + raw[s0 : s0 + n0] + raw[s2 + n2 :])
    with pytest.raises(FileStoreError):
        mine.verify(ID, record["size"], record["sha256"])


def test_more_after_the_last_chunk_is_refused(tmp_path: Path):
    mine, record, _ = sealed(tmp_path, 1000, chunk=1024)
    path = the_file(tmp_path)
    path.write_bytes(path.read_bytes() + b"\x00" * 40)
    with pytest.raises(FileStoreError, match="more after the last chunk"):
        mine.verify(ID, record["size"], record["sha256"])


def test_a_file_of_another_depot_does_not_open(tmp_path: Path):
    mine, record, _ = sealed(tmp_path)
    other = store(tmp_path, key=bytes(32))  # the same files, another key
    with pytest.raises(FileStoreError, match="does not open"):
        other.verify(ID, record["size"], record["sha256"])


def test_a_file_sealed_under_another_items_id_does_not_open(tmp_path: Path):
    mine, record, _ = sealed(tmp_path)
    the_other = "loot-0000000009"
    mine._path(the_other).parent.mkdir(parents=True, exist_ok=True)
    mine._path(the_other).write_bytes(the_file(tmp_path).read_bytes())
    with pytest.raises(FileStoreError, match="does not open"):
        mine.verify(the_other, record["size"], record["sha256"])


def test_what_is_not_a_sealed_file_does_not_open(tmp_path: Path):
    mine, record, _ = sealed(tmp_path)
    path = the_file(tmp_path)
    for junk in (b"", b"x" * HEADER, bytes(HEADER), b"THLOOTF1" + bytes(HEADER - 8), path.read_bytes()[: HEADER + 10]):
        path.write_bytes(junk)
        with pytest.raises(FileStoreError):
            mine.verify(ID, record["size"], record["sha256"])


def test_a_version_or_shape_this_depot_does_not_read_is_refused(tmp_path: Path):
    mine, record, data = sealed(tmp_path)
    path = the_file(tmp_path)
    good = path.read_bytes()
    for changed in ({"version": 2}, {"version": 0}, {"chunk": 1023}, {"chunk": 64 * 1024 * 1024 + 1}, {"count": 0}):
        path.write_bytes(good)
        rehead(path, **changed)
        with pytest.raises(FileStoreError, match="does not read"):
            mine.verify(ID, record["size"], record["sha256"])
    path.write_bytes(good)  # and the file itself was never the problem
    mine.verify(ID, record["size"], record["sha256"])


def test_a_header_edited_to_another_digest_is_not_believed(tmp_path: Path):
    """The digest in the header is in the clear. Editing it is refused: the file is compared
    with what it was sealed from, and a download is compared with the item besides."""
    mine, record, data = sealed(tmp_path)
    path = the_file(tmp_path)
    rehead(path, digest=bytes(32))
    with pytest.raises(FileStoreError, match="not the file it was sealed from"):
        mine.verify(ID, record["size"], record["sha256"])


def test_an_inline_value_is_not_a_file_and_a_file_is_not_an_inline_value(tmp_path: Path):
    """The depot seals inline values whole under its own domain, with the same key. The two
    cannot be offered one as the other: a value is not a sealed file, and the bytes of a sealed
    file do not open as a value."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from turboharness.depot import _AAD as INLINE_DOMAIN

    assert INLINE_DOMAIN != lootfiles.AAD_DOMAIN
    nonce = os.urandom(12)
    value = nonce + AESGCM(KEY).encrypt(nonce, b"a password", INLINE_DOMAIN)  # as depot._seal_bytes does
    mine = store(tmp_path)
    mine._path(ID).parent.mkdir(parents=True, exist_ok=True)
    mine._path(ID).write_bytes(value)
    with pytest.raises(FileStoreError, match="not a sealed file"):
        mine.verify(ID, 10, "0" * 64)
    mine, record, _ = sealed(tmp_path, 3000, chunk=1024)
    blob = the_file(tmp_path).read_bytes()[HEADER + 4 :]  # a sealed chunk's nonce and ciphertext
    with pytest.raises(InvalidTag):
        AESGCM(KEY).decrypt(blob[:12], blob[12:], INLINE_DOMAIN)


def test_an_id_can_carry_no_path(tmp_path: Path):
    mine = store(tmp_path)
    for bad in ("", "ab", "../x", "a/b", "A", "-lead", "a" * 64 + "b", "loot.ok", "x y"):
        with pytest.raises(FileStoreError):
            mine.seal(bad, [b"x"])
        with pytest.raises(FileStoreError):
            mine.verify(bad, 1, "0" * 64)
    assert not (tmp_path / "loot-files").exists() or list((tmp_path / "loot-files").rglob("*")) == []


# -- housekeeping ------------------------------------------------------------------------------


def test_removing_housekeeping_and_what_is_counted(tmp_path: Path):
    mine, record, _ = sealed(tmp_path, 3000, chunk=1024)
    other = "loot-other00001"
    mine.seal(other, pieces(500), chunk_size=1024)
    assert mine.ids() == sorted([ID, other]) and mine.total() == sum(p.stat().st_size for p in (tmp_path / "loot-files").rglob("*.blob"))
    assert mine.leftovers() == []
    assert mine.remove(ID) is True and mine.exists(ID) is False
    assert not (tmp_path / "loot-files" / ID[-2:]).exists()  # its directory went with it: empty now
    assert mine._path(other).is_file()
    assert mine.remove(ID) is False and mine.remove("no-such") is False and mine.remove("../x") is False
    assert mine.ids() == [other]
    # a temporary file left by an interrupted seal is on show, and never counted as a file
    stray = mine._path(other).parent / "loot-zz00000001.deadbeef.part"
    stray.write_bytes(b"..." * 100)
    assert [p.name for p in mine.leftovers()] == [stray.name] and mine.ids() == [other]
    assert mine.total() == sum(p.stat().st_size for p in (tmp_path / "loot-files").rglob("*.blob"))


def test_a_directory_that_is_not_there_is_empty_not_an_error(tmp_path: Path):
    mine = store(tmp_path / "nowhere")
    assert mine.ids() == [] and mine.total() == 0 and mine.leftovers() == [] and mine.exists(ID) is False
    assert mine.remove(ID) is False


def test_the_default_chunk_is_a_sensible_size():
    assert CHUNK == 4 * 1024 * 1024 and HEADER == 128 and lootfiles._ENVELOPE.size <= HEADER


def test_a_bad_chunk_size_is_refused_before_anything_is_written(tmp_path: Path):
    mine = store(tmp_path)
    for size in (0, 1023, 64 * 1024 * 1024 + 1):
        with pytest.raises(FileStoreError, match="chunk size"):
            mine.seal(ID, [b"x"], chunk_size=size)
    assert not mine.exists(ID)
