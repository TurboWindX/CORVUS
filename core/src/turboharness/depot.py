"""Loot depot: credentials, hashes, keys, tickets and secret-bearing files.

What it guarantees
- Every item says where it came from (an import and the line in it, the operator,
  or a step of a plan) and keeps every later sighting.
- Secret values are encrypted at rest (AES-256-GCM).  The data key is wrapped by a
  key derived from the operator passphrase and lives in memory only after the
  operator has signed in once since the core started.  Copying the data volume
  does not give the values away.
- Values never go into the evidence log.  The log records that something was
  imported, read, exported or deleted, and by whom.
- Hashes are kept with their type so they can be exported, grouped the way
  hashcat wants them, cracked elsewhere, and the results brought back.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import io
import json
import os
import secrets
import threading
import uuid
import zipfile
from collections import defaultdict
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import BaseModel, Field

from .evidence.log import EvidenceLog
from .loot_parsers import HASH_TYPES, Parsed, hashcat_mode, identify_hash, parse

MAX_IMPORT_BYTES = 32 * 1024 * 1024
MAX_ITEMS = 500_000
MAX_SOURCES = 50
MAX_VALUE = 64 * 1024
REVEAL_MAX = 50  # items per read; a longer list is read in batches (PlaybookEngine._reveal_many)
_AAD = b"turboharness-depot-v1"


class LootKind(str, Enum):
    password = "password"
    hash = "hash"
    key = "key"  # Kerberos keys, DPAPI keys, SSH private keys
    ticket = "ticket"
    certificate = "certificate"
    token = "token"  # API keys, cookies, bearer tokens
    file = "file"  # a file that holds secrets (Snaffler hit, config, script)
    share = "share"  # a readable share or directory worth a look
    other = "other"


class LootStatus(str, Enum):
    untested = "untested"
    valid = "valid"
    invalid = "invalid"
    expired = "expired"
    locked_out = "locked_out"


class WorksOn(BaseModel):
    asset: str
    service: str = ""
    privilege: str = ""  # "admin", "user" or free text from the operator
    at: datetime
    source: str = ""


class LootSource(BaseModel):
    origin: str  # import id, "operator", or "<plan>/<step>"
    tool: str = ""
    file: str = ""
    line: int | None = None
    at: datetime
    by: str


class LootItem(BaseModel):
    id: str
    kind: LootKind
    account: str = ""
    realm: str = ""
    hash_type: str = ""
    hashcat_mode: int | None = None
    label: str = ""
    sealed: str  # encrypted {"value", "context"}
    fingerprint: str  # keyed digest: equal secrets share it, and it reveals nothing
    found_on: list[str] = Field(default_factory=list)
    works_on: list[WorksOn] = Field(default_factory=list)
    status: LootStatus = LootStatus.untested
    tags: list[str] = Field(default_factory=list)
    meta: dict[str, str] = Field(default_factory=dict)
    note: str = ""
    cracked_as: str | None = None  # on a hash: the password item it cracked to
    cracked_from: list[str] = Field(default_factory=list)  # on a password: the hashes
    sources: list[LootSource] = Field(default_factory=list)
    sightings: int = 1
    first_seen: datetime
    last_seen: datetime


class LootImport(BaseModel):
    id: str
    parser: str
    file: str = ""
    sha256: str
    size: int
    records: int
    added: int
    merged: int
    at: datetime
    by: str


class DepotError(ValueError):
    def __init__(self, message: str, status: int = 422) -> None:
        super().__init__(message)
        self.status = status


# Where a password is a candidate rather than a login: read as text out of a file on a share
# (read_files: a line that looks like `user = password`), or noticed in a step's output. The
# pattern that found it cannot tell a real password from an example, a placeholder or a comment.
# It is worth a spray; until something logs in with it, no route starts from it.
TEXT_FIND_TOOLS = {"smbclient.py", "evidence"}


def is_text_find(item: LootItem) -> bool:
    """Whether everything known about an item comes from text that was read, not from a tool
    that recovered the secret itself."""
    return bool(item.sources) and all(source.tool in TEXT_FIND_TOOLS for source in item.sources)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _unhex(plain: str) -> str:
    """hashcat writes passwords with odd bytes as $HEX[...]."""
    if plain.startswith("$HEX[") and plain.endswith("]"):
        try:
            raw = bytes.fromhex(plain[5:-1])
        except ValueError:
            return plain
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.decode("latin-1")
    return plain


class Depot:
    def __init__(
        self,
        directory: Path,
        evidence: EvidenceLog,
        raw_text: Callable[[str, str], str] | None = None,
    ) -> None:
        self.path = directory / "loot.json"
        self.key_path = directory / "depot.key"
        self.imports_dir = directory / "loot"
        self.evidence = evidence
        self.raw_text = raw_text
        self._lock = threading.RLock()
        self._key: bytes | None = None
        self._stale_key = False
        self.items: dict[str, LootItem] = {}
        self.imports: dict[str, LootImport] = {}
        self._index: dict[tuple, str] = {}
        directory.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.items = {k: LootItem.model_validate(v) for k, v in data.get("items", {}).items()}
            self.imports = {k: LootImport.model_validate(v) for k, v in data.get("imports", {}).items()}
            self._index = {self._slot(item): item.id for item in self.items.values()}

    # -- key handling --------------------------------------------------------

    @property
    def locked(self) -> bool:
        return self._key is None

    @property
    def lock_reason(self) -> str:
        if self._key is not None:
            return ""
        if self._stale_key:
            return (
                "The depot was sealed with a different operator passphrase, so its values cannot be read. "
                "Wipe the depot to start a new one."
            )
        if not self.key_path.exists():
            return "The depot gets its key the first time the operator signs in."
        return "Locked since the core restarted. It unlocks when the operator signs in."

    @staticmethod
    def _kek(passphrase: str, salt: bytes) -> bytes:
        return hashlib.scrypt(
            passphrase.encode("utf-8"), salt=salt, n=2**15, r=8, p=1, dklen=32, maxmem=2**27
        )

    def unlock(self, passphrase: str) -> bool:
        """Called when the operator signs in. Creates the data key on first use."""
        with self._lock:
            if self._key is not None:
                return True
            if not self.key_path.exists():
                key, salt, nonce = secrets.token_bytes(32), secrets.token_bytes(16), secrets.token_bytes(12)
                wrapped = AESGCM(self._kek(passphrase, salt)).encrypt(nonce, key, _AAD)
                record = {"v": 1, "salt": salt.hex(), "nonce": nonce.hex(), "wrapped": wrapped.hex()}
                self.key_path.write_text(json.dumps(record), encoding="utf-8")
                try:
                    self.key_path.chmod(0o600)
                except OSError:
                    pass
                self._key = key
                return True
            record = json.loads(self.key_path.read_text(encoding="utf-8"))
            try:
                self._key = AESGCM(self._kek(passphrase, bytes.fromhex(record["salt"]))).decrypt(
                    bytes.fromhex(record["nonce"]), bytes.fromhex(record["wrapped"]), _AAD
                )
            except InvalidTag:
                self._stale_key = True
                return False
            self._stale_key = False
            return True

    def _need_key(self) -> bytes:
        if self._key is None:
            raise DepotError(f"depot locked. {self.lock_reason}", status=423)
        return self._key

    def _seal_bytes(self, data: bytes) -> bytes:
        nonce = secrets.token_bytes(12)
        return nonce + AESGCM(self._need_key()).encrypt(nonce, data, _AAD)

    def _open_bytes(self, blob: bytes) -> bytes:
        return AESGCM(self._need_key()).decrypt(blob[:12], blob[12:], _AAD)

    def _seal(self, value: str, context: str) -> str:
        body = json.dumps({"value": value, "context": context}, ensure_ascii=False).encode("utf-8")
        return base64.b64encode(self._seal_bytes(body)).decode("ascii")

    def _open(self, item: LootItem) -> dict:
        return json.loads(self._open_bytes(base64.b64decode(item.sealed)))

    def _fingerprint(self, scope: str, value: str) -> str:
        message = f"{scope}\0{value}".encode("utf-8")
        return hmac.new(self._need_key(), message, hashlib.sha256).hexdigest()[:32]

    # -- storage -------------------------------------------------------------

    def _save(self) -> None:
        data = {
            "items": {k: v.model_dump(mode="json") for k, v in self.items.items()},
            "imports": {k: v.model_dump(mode="json") for k, v in self.imports.items()},
        }
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        os.replace(tmp, self.path)

    @staticmethod
    def _slot(item: LootItem) -> tuple:
        """Two records land on the same item when all of this is equal."""
        return (item.kind.value, item.hash_type, item.realm.lower(), item.account.lower(), item.fingerprint)

    def _print_of(self, record: Parsed) -> str:
        if record.kind in ("file", "share"):
            return self._fingerprint(record.kind, f"{record.label.lower()}\0{record.meta.get('rule', '')}")
        value = record.value.lower() if record.kind == "hash" else record.value
        return self._fingerprint(record.hash_type if record.kind == "hash" else "secret", value)

    def _add(self, record: Parsed, source: LootSource) -> tuple[LootItem, bool]:
        """Store a parsed record, or merge it into the item it repeats."""
        try:
            kind = LootKind(record.kind)
        except ValueError as exc:
            raise DepotError(f"kind: {' | '.join(k.value for k in LootKind)}") from exc
        if len(record.value) > MAX_VALUE or len(record.context) > MAX_VALUE:
            raise DepotError("value too large for the depot")
        fingerprint = self._print_of(record)
        now = source.at
        slot = (kind.value, record.hash_type, record.realm.lower(), record.account.lower(), fingerprint)
        item = self.items.get(self._index.get(slot, ""))
        created = item is None
        if item is None:
            if len(self.items) >= MAX_ITEMS:
                raise DepotError("depot is full")
            item = LootItem(
                id=f"loot-{uuid.uuid4().hex[:10]}",
                kind=kind,
                account=record.account.strip(),
                realm=record.realm.strip(),
                hash_type=record.hash_type,
                hashcat_mode=hashcat_mode(record.hash_type) if kind is LootKind.hash else None,
                label=record.label.strip()[:1000],
                sealed=self._seal(record.value, record.context),
                fingerprint=fingerprint,
                first_seen=now,
                last_seen=now,
                sightings=0,
            )
            self.items[item.id] = item
            self._index[slot] = item.id
        item.sightings += 1
        item.last_seen = now
        item.label = item.label or record.label.strip()[:1000]
        for host in record.found_on:
            host = host.strip()
            if host and host.lower() not in {h.lower() for h in item.found_on}:
                item.found_on.append(host)
        for tag in record.tags:
            if tag and tag not in item.tags:
                item.tags.append(tag)
        for key, value in record.meta.items():
            item.meta.setdefault(key, str(value)[:500])
        for works in record.works_on:
            self._works(item, works["asset"], works.get("service", ""), works.get("privilege", ""), source.origin, now)
        if record.valid:
            item.status = LootStatus.valid
        if len(item.sources) < MAX_SOURCES:
            item.sources.append(source)
        return item, created

    @staticmethod
    def _works(item: LootItem, asset: str, service: str, privilege: str, source: str, at: datetime) -> None:
        asset, service = asset.strip(), service.strip().lower()
        if not asset:
            return
        for known in item.works_on:
            if known.asset.lower() == asset.lower() and known.service == service:
                known.at = at
                if privilege == "admin" or not known.privilege:
                    known.privilege = privilege
                return
        item.works_on.append(WorksOn(asset=asset, service=service, privilege=privilege, at=at, source=source))

    # -- reading -------------------------------------------------------------

    def _shared(self) -> dict[str, int]:
        """How many accounts hold the same secret, per fingerprint."""
        accounts: dict[str, set] = defaultdict(set)
        for item in self.items.values():
            if item.kind in (LootKind.password, LootKind.hash, LootKind.key) and "blank" not in item.tags:
                accounts[item.fingerprint].add((item.realm.lower(), item.account.lower()))
        return {fp: len(who) for fp, who in accounts.items() if len(who) > 1}

    def view(self, item: LootItem, shared: dict[str, int] | None = None) -> dict:
        data = item.model_dump(mode="json", exclude={"sealed", "fingerprint"})
        data["hash_name"] = HASH_TYPES.get(item.hash_type, (None, ""))[1] if item.kind is LootKind.hash else ""
        data["shared_by"] = (shared if shared is not None else self._shared()).get(item.fingerprint, 1)
        data["cracked"] = item.cracked_as is not None
        return data

    def summary(self) -> dict:
        kinds: dict[str, int] = defaultdict(int)
        hashes: dict[str, dict] = {}
        valid = 0
        for item in self.items.values():
            kinds[item.kind.value] += 1
            valid += item.status is LootStatus.valid
            if item.kind is not LootKind.hash:
                continue
            row = hashes.setdefault(
                item.hash_type or "unknown",
                {
                    "type": item.hash_type or "unknown",
                    "name": HASH_TYPES.get(item.hash_type, (None, "not recognised"))[1],
                    "hashcat_mode": item.hashcat_mode,
                    "total": 0, "cracked": 0, "blank": 0, "machine": 0, "to_crack": 0,
                },
            )
            row["total"] += 1
            if item.cracked_as:
                row["cracked"] += 1
            elif "blank" in item.tags:
                row["blank"] += 1
            elif "machine" in item.tags:
                row["machine"] += 1
            else:
                row["to_crack"] += 1
        return {
            "locked": self.locked,
            "lock_reason": self.lock_reason,
            "total": len(self.items),
            "kinds": dict(kinds),
            "valid": valid,
            "hashes": sorted(hashes.values(), key=lambda r: -r["total"]),
            "imports": len(self.imports),
        }

    def listing(self, kind: str = "", q: str = "", host: str = "", offset: int = 0, limit: int = 200) -> dict:
        q, host = q.strip().lower(), host.strip().lower()
        with self._lock:
            rows = []
            for item in self.items.values():
                if kind and item.kind.value != kind:
                    continue
                if host and host not in {h.lower() for h in item.found_on} | {w.asset.lower() for w in item.works_on}:
                    continue
                if q and q not in " ".join(
                    (item.id, item.account, item.realm, item.label, item.hash_type, item.status.value, item.note,
                     *item.tags, *item.found_on, *(w.asset for w in item.works_on))
                ).lower():
                    continue
                rows.append(item)
            rows.sort(key=lambda i: i.last_seen, reverse=True)  # stable: file order within one import
            shared = self._shared()
            page = rows[max(0, offset) : max(0, offset) + max(1, min(limit, 1000))]
            return {
                "summary": self.summary(),
                "matching": len(rows),
                "items": [self.view(item, shared) for item in page],
                "imports": [i.model_dump(mode="json") for i in sorted(self.imports.values(), key=lambda i: i.at)][-20:],
            }

    def reveal(self, ids: list[str], who: str, kinds: tuple[str, ...] | None = None) -> list[dict]:
        """The secret values themselves. Every read is recorded, without the values.

        kinds: when given, only items of these kinds may be read; anything else is refused and
        nothing is read (the narrow read a worker is given: a file's text, never a password)."""
        with self._lock:
            self._need_key()
            if not 1 <= len(ids) <= REVEAL_MAX:
                raise DepotError(f"ask for 1 to {REVEAL_MAX} items at a time")
            out = []
            for loot_id in ids:
                item = self.items.get(loot_id)
                if item is None:
                    raise DepotError(f"unknown loot item: {loot_id}", status=404)
                if kinds is not None and item.kind.value not in kinds:
                    raise DepotError(f"item {loot_id} is a {item.kind.value}, not one of: {', '.join(kinds)}", status=403)
                out.append({**self.view(item), **self._open(item)})
            self.evidence.append("loot_read", {"items": ids}, operator=who)
            return out

    def for_host(self, names: set[str], limit: int = 100) -> dict:
        names = {n.lower() for n in names if n}
        names |= {n.split(".")[0] for n in names if not n.replace(".", "").isdigit() and ":" not in n}
        with self._lock:
            shared = self._shared()
            found = [i for i in self.items.values() if names & {h.lower() for h in i.found_on}]
            works = [i for i in self.items.values() if names & {w.asset.lower() for w in i.works_on}]
            return {
                "found_here": [self.view(i, shared) for i in found[:limit]],
                "found_here_total": len(found),
                "works_here": [self.view(i, shared) for i in works[:limit]],
                "works_here_total": len(works),
            }

    def host_counts(self) -> dict[str, int]:
        counts: dict[str, int] = defaultdict(int)
        for item in self.items.values():
            for name in {h.lower() for h in item.found_on} | {w.asset.lower() for w in item.works_on}:
                counts[name] += 1
        return counts

    # -- writing -------------------------------------------------------------

    def import_text(self, parser: str, text: str, filename: str, found_on: str, operator: str) -> dict:
        """Parse tool output the operator brought in, and keep the file itself, sealed."""
        with self._lock:
            self._need_key()
            raw = text.encode("utf-8", errors="replace")
            if not text.strip():
                raise DepotError("nothing to import")
            if len(raw) > MAX_IMPORT_BYTES:
                raise DepotError("file too large (32 MB max); split it")
            try:
                used, records = parse(parser, text)
            except ValueError as exc:
                raise DepotError(str(exc)) from exc
            if not records:
                raise DepotError(
                    f"nothing recognised in this file (read as {used}). Pick the parser by hand, "
                    "or add the item manually."
                )
            now, import_id = _now(), f"imp-{uuid.uuid4().hex[:8]}"
            added = merged = 0
            for record in records:
                if found_on.strip() and not record.found_on and not record.works_on:
                    record.found_on = [found_on.strip()]
                source = LootSource(
                    origin=import_id, tool=used, file=filename[:200], line=record.line or None, at=now, by=operator
                )
                _, created = self._add(record, source)
                added, merged = added + created, merged + (not created)
            self.imports_dir.mkdir(parents=True, exist_ok=True)
            (self.imports_dir / f"{import_id}.enc").write_bytes(self._seal_bytes(raw))
            entry = LootImport(
                id=import_id, parser=used, file=filename[:200], sha256=hashlib.sha256(raw).hexdigest(),
                size=len(raw), records=len(records), added=added, merged=merged, at=now, by=operator,
            )
            self.imports[import_id] = entry
            self._save()
            self.evidence.append("loot_imported", entry.model_dump(mode="json", exclude={"at", "by"}), operator=operator)
            return entry.model_dump(mode="json")

    def add_records(
        self,
        records: list[dict],
        *,
        origin: str,
        tool: str,
        found_on: str = "",
        note: str = "",
        operator: str = "runner",
        with_ids: bool = False,
    ) -> dict:
        """Store what a tool recovered in a job, parsed where the tool ran: each entry is a
        loot_parsers.Parsed as a dict. It is the path an import takes -- the kind, the hash type,
        the tags (machine, history, blank) and the metadata (the RID) are the parser's, not a
        caller's -- except that nothing raw is kept: the output was consumed in the job's workspace
        and shredded there. Returns counts and account names only, never a value."""
        with self._lock:
            self._need_key()
            now, added, merged, accounts = _now(), 0, 0, []
            source = LootSource(origin=origin, tool=tool, at=now, by=operator)
            ids: list[str] = []
            for record in records:
                parsed = Parsed(**{key: value for key, value in record.items()
                                  if key in Parsed.__dataclass_fields__})
                if found_on.strip() and not parsed.found_on and not parsed.works_on:
                    parsed.found_on = [found_on.strip()]
                item, created = self._add(parsed, source)
                ids.append(item.id)
                if note.strip():
                    item.note = (item.note + "\n" + note.strip()).strip()[:4000]
                added, merged = added + created, merged + (not created)
                accounts.append(item.account)
            self._save()
            self.evidence.append(
                "loot_added",
                {"records": len(records), "added": added, "merged": merged, "origin": origin},
                operator=operator,
            )
            out = {"records": len(records), "added": added, "merged": merged,
                   "accounts": sorted({name for name in accounts if name})}
            if with_ids:
                out["ids"] = ids  # one per record, in the order given: to name the item from a plan
            return out

    def add_manual(
        self,
        kind: str,
        value: str,
        account: str = "",
        realm: str = "",
        hash_type: str = "",
        label: str = "",
        found_on: str = "",
        note: str = "",
        operator: str = "operator",
        origin: str = "operator",
        tool: str = "",
    ) -> dict:
        with self._lock:
            self._need_key()
            value = value.strip("\r\n")
            if not value and kind not in ("share", "file"):
                raise DepotError("a value is required")
            if kind == "hash":
                detected, who, where = identify_hash(value)
                hash_type = hash_type or detected or ("nt" if len(value) == 32 else "unknown")
                if hash_type not in HASH_TYPES:
                    raise DepotError(f"hash type: {' | '.join(HASH_TYPES)}")
                account, realm = account or who, realm or where
            else:
                hash_type = ""
            record = Parsed(kind, value, account, realm, hash_type, label, found_on=[found_on] if found_on.strip() else [])
            item, created = self._add(record, LootSource(origin=origin, tool=tool, at=_now(), by=operator))
            if note.strip():
                item.note = (item.note + "\n" + note.strip()).strip()[:4000]
            self._save()
            self.evidence.append(
                "loot_added",
                {"item": item.id, "kind": item.kind.value, "account": item.account, "realm": item.realm,
                 "origin": origin, "new": created},
                operator=operator,
            )
            return self.view(item)

    def add_from_evidence(
        self, kind: str, value: str, plan_id: str, step_id: str, account: str, realm: str, note: str, by: str
    ) -> dict:
        """For the assistant: a secret it noticed in tool output. The program checks it is really there."""
        if self.raw_text is None:
            raise DepotError("raw output is not available")
        if kind not in ("password", "hash", "key", "token", "other"):
            raise DepotError("kind: password | hash | key | token | other")
        if not 4 <= len(value) <= 4000:
            raise DepotError("value must be 4 to 4000 characters")
        raw = self.raw_text(plan_id, step_id)  # raises for an unknown or unfinished step
        for name, text in (("value", value), ("account", account), ("realm", realm)):
            if text and text not in raw:
                raise DepotError(
                    f"{name} not found verbatim in the output of {plan_id}/{step_id}. "
                    "Use evidence_search and copy the text exactly."
                )
        return self.add_manual(
            kind, value, account, realm, note=note, operator=by, origin=f"{plan_id}/{step_id}", tool="evidence"
        )

    def update(
        self,
        loot_id: str,
        operator: str,
        status: str | None = None,
        note: str | None = None,
        tags: list[str] | None = None,
        works_on: dict | None = None,
    ) -> dict:
        with self._lock:
            item = self.items.get(loot_id)
            if item is None:
                raise DepotError(f"unknown loot item: {loot_id}", status=404)
            changed = {}
            if status is not None:
                try:
                    item.status = LootStatus(status)
                except ValueError as exc:
                    raise DepotError(f"status: {' | '.join(s.value for s in LootStatus)}") from exc
                changed["status"] = status
            if note is not None:
                item.note, changed["note"] = note.strip()[:4000], True
            if tags is not None:
                item.tags = sorted({t.strip().lower()[:40] for t in tags if t.strip()})[:20]
                changed["tags"] = item.tags
            if works_on is not None:
                self._works(
                    item, str(works_on.get("asset", "")), str(works_on.get("service", "")),
                    str(works_on.get("privilege", ""))[:60], operator, _now(),
                )
                changed["works_on"] = str(works_on.get("asset", ""))
            self._save()
            self.evidence.append("loot_updated", {"item": loot_id, **changed}, operator=operator)
            return self.view(item)

    def delete(self, loot_id: str, operator: str) -> None:
        with self._lock:
            item = self.items.pop(loot_id, None)
            if item is None:
                raise DepotError(f"unknown loot item: {loot_id}", status=404)
            self._index.pop(self._slot(item), None)
            for other in self.items.values():
                if other.cracked_as == loot_id:
                    other.cracked_as = None
                if loot_id in other.cracked_from:
                    other.cracked_from.remove(loot_id)
            self._save()
            self.evidence.append(
                "loot_deleted", {"item": loot_id, "kind": item.kind.value, "account": item.account}, operator=operator
            )

    def wipe(self, operator: str) -> None:
        """Destroy every item, every kept import file and the key."""
        with self._lock:
            count = len(self.items)
            self.items, self.imports, self._index = {}, {}, {}
            self._key, self._stale_key = None, False
            if self.imports_dir.is_dir():
                for path in self.imports_dir.glob("*.enc"):
                    path.unlink()
            for path in (self.path, self.key_path):
                if path.exists():
                    path.unlink()
            self.evidence.append("depot_wiped", {"items": count}, operator=operator)

    # -- cracking hand-off ---------------------------------------------------

    def export_hashes(self, operator: str, include_machine: bool = False) -> tuple[bytes, dict]:
        """A zip with one file per hashcat mode, ready to run. Uncracked hashes only."""
        with self._lock:
            self._need_key()
            groups: dict[str, dict[str, str]] = defaultdict(dict)
            rows = []
            for item in self.items.values():
                if item.kind is not LootKind.hash or item.cracked_as or "blank" in item.tags:
                    continue
                if "machine" in item.tags and not include_machine:
                    continue
                kind = item.hash_type or "unknown"
                mode = item.hashcat_mode
                name = f"hashcat-{mode}-{kind}.txt" if mode is not None else f"no-hashcat-mode-{kind}.txt"
                value = self._open(item)["value"]
                groups[name].setdefault(value.lower(), value)
                rows.append((name, mode if mode is not None else "", kind, item.account, item.realm,
                             ";".join(item.found_on), item.id))
            if not rows:
                raise DepotError("no uncracked hashes to export", status=409)

            readme = [
                "TurboHarness hash export",
                "",
                "One file per hash type, duplicates removed. index.csv says which account each",
                "hash belongs to (the hashes themselves are not repeated there).",
                "",
            ]
            for name in sorted(groups):
                kind = name.rsplit("-", 1)[-1][:-4]
                mode = hashcat_mode(kind)
                readme.append(f"{name}: {len(groups[name])} unique, {HASH_TYPES.get(kind, (None, kind))[1]}")
                if mode is not None:
                    readme.append(f"  hashcat -m {mode} {name} <wordlist> [-r <rules>]")
                    readme.append(f"  hashcat -m {mode} {name} --show > cracked-{mode}.txt")
                readme.append("")
            readme += [
                "Bring the results back on the Depot tab, 'Import cracked': the cracked-*.txt files",
                "or your hashcat.potfile. Each recovered password is stored and linked to every",
                "account that had the hash.",
            ]
            index = io.StringIO()
            writer = csv.writer(index, lineterminator="\n")
            writer.writerow(["file", "hashcat_mode", "type", "account", "realm", "found_on", "loot_id"])
            writer.writerows(sorted(rows, key=lambda r: (r[0], r[4].lower(), r[3].lower())))

            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
                for name, values in sorted(groups.items()):
                    archive.writestr(name, "\n".join(values.values()) + "\n")
                archive.writestr("index.csv", index.getvalue())
                archive.writestr("README.txt", "\n".join(readme) + "\n")
            summary = {"files": {name: len(values) for name, values in groups.items()}, "accounts": len(rows)}
            self.evidence.append("hashes_exported", summary, operator=operator)
            return buffer.getvalue(), summary

    # -- recovered passwords ------------------------------------------------------
    # Shared by import_cracked (a potfile the operator brings back) and crack_apply (what a crack
    # plan found inside the harness): the same matching and the same linking, so it makes no
    # difference to the depot where a password was recovered.

    def _crack_index(self) -> dict[str, list[LootItem]]:
        """Every hash in the depot by the lower-cased hash text. One password belongs to each account
        that had the hash, and the index is built at the moment of the call: a hash added since a
        long run started is linked like the rest."""
        by_value: dict[str, list[LootItem]] = defaultdict(list)
        for item in self.items.values():
            if item.kind is LootKind.hash:
                by_value[self._open(item)["value"].lower()].append(item)
        return by_value

    @staticmethod
    def _crack_match(line: str, by_value: dict[str, list[LootItem]]) -> tuple[list[LootItem], str] | None:
        """One line of hashcat's output -- `hash:password`, or `user:hash:password` (hashcat
        --username) -- against the depot's hashes. The hash is tried at every ':' in the line, so a
        hash that itself contains colons (NetNTLMv2) is found whole. Returns the items holding the
        hash and the password, or None when the line names no hash in the depot. A password hashcat
        wrote as $HEX[...] is decoded."""
        first = line.find(":")
        for body in (line, line[first + 1 :] if first >= 0 else ""):
            for at in (i for i, char in enumerate(body) if char == ":"):
                if body[:at].lower() in by_value:
                    return by_value[body[:at].lower()], _unhex(body[at + 1 :])
        return None

    def _cracked(self, owner: LootItem, password: str, source: LootSource) -> tuple[str, int]:
        """Store one recovered password for one of the accounts that had the hash, and link the two.
        Returns the password's id, and 1 when the hash was not cracked already."""
        record = Parsed(
            "password", password, owner.account, owner.realm, label=f"cracked from {owner.hash_type} hash",
            found_on=list(owner.found_on), tags=[t for t in owner.tags if t in ("machine", "disabled")],
        )
        if owner.hash_type == "nt":
            # an NT hash is a function of the password alone: where the hash logs in, so does the password
            record.works_on = [w.model_dump(include={"asset", "service", "privilege"}) for w in owner.works_on]
            record.valid = owner.status is LootStatus.valid
        item, _ = self._add(record, source)
        if owner.id not in item.cracked_from:
            item.cracked_from.append(owner.id)
        fresh = owner.cracked_as is None
        owner.cracked_as = item.id
        return item.id, int(fresh)

    def crack_apply(self, found: list[dict], origin: str, tool: str = "hashcat", operator: str = "runner") -> dict:
        """Passwords a crack plan recovered inside the harness, linked to the depot's hashes exactly
        as an operator's potfile is. `found` is what the runner read out of hashcat's outfile, one
        {"hash", "password"} per line. Called again and again while a long run finds more: a hash
        that is cracked already is left as it is, and a line that names no hash in the depot is
        counted and dropped. The evidence entry is left to the caller, which writes one summary per
        batch rather than one per line."""
        with self._lock:
            self._need_key()
            by_value = self._crack_index()
            now = _now()
            matched = fresh = 0
            passwords: set[str] = set()
            for number, entry in enumerate(found, 1):
                hit = self._crack_match(f"{entry.get('hash', '')}:{entry.get('password', '')}", by_value)
                if hit is None:
                    continue
                matched += 1
                for owner in hit[0]:
                    password_id, count = self._cracked(
                        owner, hit[1], LootSource(origin=origin, tool=tool, line=number, at=now, by=operator))
                    passwords.add(password_id)
                    fresh += count
            if matched:
                self._save()
            return {"matched": matched, "not_in_depot": len(found) - matched,
                    "hashes_cracked": fresh, "passwords": len(passwords)}

    def import_cracked(self, text: str, filename: str, operator: str) -> dict:
        """hashcat potfile or --show output: `hash:password` per line."""
        with self._lock:
            self._need_key()
            raw = text.encode("utf-8", errors="replace")
            if len(raw) > MAX_IMPORT_BYTES:
                raise DepotError("file too large (32 MB max); split it")
            by_value = self._crack_index()
            if not by_value:
                raise DepotError("the depot holds no hashes", status=409)

            now, import_id = _now(), f"imp-{uuid.uuid4().hex[:8]}"
            lines = matched = unmatched = cracked = 0
            passwords: set[str] = set()
            for number, line in enumerate(text.splitlines(), 1):
                line = line.rstrip("\r\n")
                if not line.strip():
                    continue
                lines += 1
                hit = self._crack_match(line, by_value)
                if hit is None:
                    unmatched += 1
                    continue
                matched += 1
                source = LootSource(origin=import_id, tool="hashcat", file=filename[:200], line=number, at=now, by=operator)
                for owner in hit[0]:
                    password_id, count = self._cracked(owner, hit[1], source)
                    cracked += count
                    passwords.add(password_id)
            if matched:
                self.imports_dir.mkdir(parents=True, exist_ok=True)
                (self.imports_dir / f"{import_id}.enc").write_bytes(self._seal_bytes(raw))
                self.imports[import_id] = LootImport(
                    id=import_id, parser="hashcat", file=filename[:200], sha256=hashlib.sha256(raw).hexdigest(),
                    size=len(raw), records=matched, added=len(passwords), merged=0, at=now, by=operator,
                )
                self._save()
            result = {
                "import": import_id if matched else None,
                "lines": lines,
                "matched": matched,
                "not_in_depot": unmatched,
                "hashes_cracked": cracked,
                "passwords": len(passwords),
            }
            self.evidence.append("hashes_cracked", result, operator=operator)
            return result
