"""Sealed files for the depot: loot too large to be an item's value.

WHY THIS EXISTS. A depot item's value lives in `loot.json`, sealed whole and written again on
every change (depot.py), so it is at most 64 KiB (MAX_VALUE). An engagement also finds files: a
database backup, a directory dump, a disk image, a configuration tree pulled off a share. They
are loot the same way, and they are gigabytes. They are kept here instead, one sealed file each
on disk beside the depot, with an ordinary item in the depot holding their name, size and digest
and pointing at them. Nothing large is ever held whole in memory, put in JSON, or written to the
evidence log.

HOW A FILE IS SEALED (format 1). The depot's key seals items with AES-GCM whole-message, which
needs the message in memory. So a file is sealed in chunks (4 MiB by default), each under AES-GCM
with its own nonce and bound to its place:

    header, 128 bytes, in the clear:
        magic "THLOOTF1" (8) | version (1) | chunk size (4) | chunk count (8) | total size (8)
        | SHA-256 of the whole plain file (32) | nonce prefix, random per file (8) | zero to 128
    then, for each chunk in order: length (4) | ciphertext and tag

    nonce of chunk i: the file's 8-byte prefix followed by i as 4 bytes
    additional data of chunk i: this format's domain, the item's id, i, and whether the writer
    knew the chunk was the last one it had (1) or not (0)

WHAT THAT RULES OUT. Each has a test in tests/test_lootfiles.py.
  * A changed byte in any chunk: the tag.
  * A chunk swapped for another of the same file, or dropped into another place: i is in the
    additional data and in the nonce.
    A chunk of one file put into another, or a file sealed under another item's id: the id and
    the nonce prefix are in the additional data.
  * A blob offered where an inline value is expected, and the other way round: the two formats
    use different domains.
  * A file cut short. The header is in the clear and could be edited to a smaller count, so the
    count is not what the reader trusts: a reader takes a file as whole only when its last chunk
    (by the header's count) was sealed as a last one, and every chunk before it as not one. A
    writer sealing a stream does not know the count as it goes, but it does know which chunk is
    its last, so this holds for a file pulled off a share as much as for one on disk.
  * A file that is not the one the item records: the size is checked against the item before
    anything is read, and the digest of the plain file against the item after the last chunk.

A download is verified whole before its first byte is sent (open_verified): one extra pass over
a local file, so that a damaged seal is an error and never a short download.

The order of the chunks' checks is deliberate: the last chunk's flag and the file's digest are
checked inside the stream, where a reader that counts bytes would otherwise stop early and
never learn that the end was missing.
"""
from __future__ import annotations

import contextlib
import hashlib
import logging
import os
import re
import struct
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import BinaryIO

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"THLOOTF1"
VERSION = 1
HEADER = 128
CHUNK = 4 * 1024 * 1024
CHUNK_MIN, CHUNK_MAX = 1024, 64 * 1024 * 1024
PREFIX = 8
AAD_DOMAIN = b"turboharness-depot-file-v1"
TAG = 16  # what AES-GCM adds to a chunk
_ID = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")
_ENVELOPE = struct.Struct(">8sBIQQ32s8s")  # every field of the header but the padding
_LENGTH = struct.Struct(">I")


class FileStoreError(ValueError):
    """A file was not sealed, or is not what it claims to be. The message never has content."""


def _nonce(prefix: bytes, index: int) -> bytes:
    """The AES-GCM nonce for chunk `index`: the file's 8-byte prefix followed by the index as 4 bytes."""
    return prefix + struct.pack(">I", index)


def _aad(item_id: str, index: int, last: bool) -> bytes:
    """Additional authenticated data for a chunk: domain, item id, index, and whether it is the last."""
    return AAD_DOMAIN + b"\0" + item_id.encode("ascii") + struct.pack(">QB", index, 1 if last else 0)


def _check_id(item_id: str) -> str:
    """Validate an item id and return it; raises FileStoreError when it is not letters, digits and dashes."""
    if not _ID.match(item_id or ""):
        raise FileStoreError("an item's id: letters, digits and dashes only")
    return item_id


class FileStore:
    """Sealed files under one directory (an engagement's), in subdirectories named by the LAST two
    characters of the ids: a depot id is "loot-" and a random tail, so its last characters are
    what spread the files over directories (256 of them), and no one directory holds every file
    of an engagement."""

    def __init__(self, directory: Path, key: Callable[[], bytes]) -> None:
        """Open the store over `directory`; `key` returns the depot key used to seal and open files."""
        self.directory = Path(directory)
        self._key = key

    def _path(self, item_id: str) -> Path:
        """The sealed file's path for an id, under the subdirectory named by the id's last two characters."""
        item_id = _check_id(item_id)
        return self.directory / item_id[-2:] / f"{item_id}.blob"

    # -- writing -----------------------------------------------------------------------------

    def seal(self, item_id: str, chunks: Iterable[bytes], *, chunk_size: int = CHUNK,
             max_bytes: int | None = None) -> dict:
        """Seal what `chunks` yields as the file of item `item_id`, and return what the item
        records: size, sha256 and the number of chunks. Written under a temporary name and
        renamed when whole, so a seal that stops part-way (a full disk, a source that broke off)
        leaves nothing behind. An existing file of this id is replaced only at the end."""
        item_id = _check_id(item_id)
        if not CHUNK_MIN <= chunk_size <= CHUNK_MAX:
            raise FileStoreError("chunk size: 1 KiB to 64 MiB")
        path = self._path(item_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f"{item_id}.{os.urandom(4).hex()}.part")
        prefix = os.urandom(PREFIX)
        aead = AESGCM(self._key())
        digest, total, count = hashlib.sha256(), 0, 0
        held = bytearray()
        try:
            with open(temporary, "wb") as out:
                out.write(bytes(HEADER))  # its place kept for the header, known only at the end
                for piece in chunks:
                    if not isinstance(piece, (bytes, bytearray, memoryview)):
                        raise FileStoreError("a chunk is bytes")
                    held += piece
                    digest.update(piece)
                    total += len(piece)
                    if max_bytes is not None and total > max_bytes:
                        raise FileStoreError("stream exceeded announced file size")
                    # one full chunk is held back while more may come: only a chunk that is known
                    # to be the last is sealed as one, so a file of exactly so many chunks has
                    # that many, with no empty one after them
                    while len(held) > chunk_size:
                        self._write(out, aead, prefix, item_id, bytes(held[:chunk_size]), count, last=False)
                        del held[:chunk_size]
                        count += 1
                # the last chunk: what is held, which is less than a chunk (or one whole chunk, or
                # nothing at all: an empty file is one chunk of nothing)
                self._write(out, aead, prefix, item_id, bytes(held), count, last=True)
                count += 1
                del held[:]
                out.seek(0)
                out.write(_ENVELOPE.pack(MAGIC, VERSION, chunk_size, count, total, digest.digest(), prefix))
                out.flush()
                os.fsync(out.fileno())
            os.replace(temporary, path)
        except BaseException:
            try:
                temporary.unlink(missing_ok=True)
            except OSError as exc:
                logging.getLogger(__name__).error("Partial file cleanup failed for %s (%s)", item_id, type(exc).__name__)
            raise
        return {"size": total, "sha256": digest.hexdigest(), "chunks": count}

    @staticmethod
    def _write(
        out: BinaryIO, aead: AESGCM, prefix: bytes, item_id: str, block: bytes, index: int, *, last: bool
    ) -> None:
        """Seal one chunk with its nonce and AAD, then write its length and ciphertext to `out`."""
        sealed = aead.encrypt(_nonce(prefix, index), block, _aad(item_id, index, last))
        out.write(_LENGTH.pack(len(sealed)))
        out.write(sealed)

    # -- reading -----------------------------------------------------------------------------

    def verify(self, item_id: str, size: int, sha256: str) -> None:
        """Read the whole file and check it against the item that points here. Raises on the
        first thing that is wrong; says nothing when all is right."""
        for _ in self._chunks(item_id, size, sha256):
            pass

    def open_verified(self, item_id: str, size: int, sha256: str) -> Iterator[bytes]:
        """The plain file in chunks, after the whole of it was checked against the item."""
        self.verify(item_id, size, sha256)
        yield from self._chunks(item_id, size, sha256)

    def verified_chunks(self, item_id: str, size: int, sha256: str) -> Iterator[bytes]:
        """The plain file in chunks for a caller that has just run verify() itself and wants
        something done between the two (the depot records the read only once the file proved
        whole): the same checks run again on every chunk as it is yielded."""
        return self._chunks(item_id, size, sha256)

    def _chunks(self, item_id: str, size: int, sha256: str = "") -> Iterator[bytes]:
        """Yield the plain chunks of a sealed file after checking its header, every chunk, its end and digests."""
        path = self._path(item_id)
        try:
            stored = open(path, "rb")
        except OSError as exc:
            raise FileStoreError("the sealed file is not there") from exc
        with stored:
            head = stored.read(HEADER)
            if len(head) != HEADER or not head.startswith(MAGIC):
                raise FileStoreError("not a sealed file of this depot")
            magic, version, chunk_size, count, total, digest, prefix = _ENVELOPE.unpack(head[: _ENVELOPE.size])
            if version != VERSION or not CHUNK_MIN <= chunk_size <= CHUNK_MAX or count < 1 or len(prefix) != PREFIX:
                raise FileStoreError("a sealed file of a version or shape this depot does not read")
            if total != size:
                raise FileStoreError("the sealed file is not the size the item records")
            aead = AESGCM(self._key())
            seen, got, plain = 0, 0, hashlib.sha256()
            while seen < count:
                raw = stored.read(_LENGTH.size)
                if len(raw) != _LENGTH.size:
                    raise FileStoreError("the sealed file is cut short")
                (length,) = _LENGTH.unpack(raw)
                if not TAG <= length <= chunk_size + TAG:
                    raise FileStoreError("a chunk of a length this depot did not write")
                body = stored.read(length)
                if len(body) != length:
                    raise FileStoreError("the sealed file is cut short")
                # the reader states what each chunk must be: not a last one, or the last one
                block = self._open(aead, prefix, item_id, seen, body, last=seen == count - 1)
                if seen < count - 1 and len(block) != chunk_size:
                    raise FileStoreError("a chunk is shorter than the file says its chunks are")
                plain.update(block)
                got += len(block)
                seen += 1
                yield block
            if stored.read(1):
                raise FileStoreError("there is more after the last chunk")
            if got != total or plain.hexdigest() != digest.hex():
                raise FileStoreError("the sealed file is not the file it was sealed from")
            if sha256 and plain.hexdigest() != sha256.lower():
                raise FileStoreError("the sealed file is not the file the item records")

    @staticmethod
    def _open(aead: AESGCM, prefix: bytes, item_id: str, index: int, body: bytes, *, last: bool) -> bytes:
        """Open one chunk with its nonce and AAD; raises FileStoreError when the chunk does not authenticate."""
        try:
            return aead.decrypt(_nonce(prefix, index), body, _aad(item_id, index, last))
        except Exception as exc:  # the library's own error (InvalidTag): its text says nothing we want
            raise FileStoreError("a chunk does not open: the file was changed, moved, or sealed elsewhere") from exc

    # -- housekeeping ----------------------------------------------------------------------

    def exists(self, item_id: str) -> bool:
        """Whether a sealed file for the id is on disk."""
        with contextlib.suppress(FileStoreError):
            return self._path(item_id).is_file()
        return False

    def remove(self, item_id: str) -> bool:
        """Delete the sealed file, and say whether there was one. Its directory goes when it is
        empty now."""
        with contextlib.suppress(FileStoreError):
            path = self._path(item_id)
            if path.is_file():
                path.unlink()
                with contextlib.suppress(OSError):
                    path.parent.rmdir()
                return True
        return False

    def total(self) -> int:
        """Bytes on disk: sealed files only, never a temporary one."""
        return sum(path.stat().st_size for path in self._blobs())

    def ids(self) -> list[str]:
        """The ids of the sealed files present, sorted."""
        return sorted(path.stem for path in self._blobs())

    def leftovers(self) -> list[Path]:
        """What a seal that was interrupted left behind (`.part`): never a file of an item."""
        if not self.directory.is_dir():
            return []
        return sorted(path for path in self.directory.glob("*/*.part") if path.is_file())

    def _blobs(self) -> list[Path]:
        """Every sealed file under the directory that has a valid id name."""
        if not self.directory.is_dir():
            return []
        return [path for path in self.directory.glob("*/*.blob") if _ID.match(path.stem or "") and path.is_file()]


__all__ = ["CHUNK", "FileStore", "FileStoreError", "HEADER"]
