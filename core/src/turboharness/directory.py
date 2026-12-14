"""Active Directory data from a SharpHound collection.

The zip the collector wrote is read as it is; no BloodHound is needed for this
part. What is kept: users, computers, groups and domains with the properties
that matter for a test, group members, local group members and sessions per
computer, and -- on every collected object -- the access rights: who may write
to it, read its password, add members to it, and so on. From that the harness
answers the questions it can answer exactly: which scanned host is which
computer object, who is a local administrator where (through groups too),
where privileged accounts have sessions, what each account may do to which
object, and where an account the depot holds a credential for can go next
(paths.py).

The names of the rights are the collector's own, read from its source
(bloodhound-ce-python 1.9.1, enumeration/acls.py): GenericAll, GenericWrite,
WriteDacl, WriteOwner, Owns, AddMember, AddSelf, AddAllowedToAct,
AddKeyCredentialLink, WriteSPN, WriteAccountRestrictions, ReadLAPSPassword,
ReadGMSAPassword, AllExtendedRights, GetChanges, GetChangesAll,
GetChangesInFilteredSet, ForceChangePassword, WriteGPLink.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import threading
import zipfile
from collections import defaultdict
from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from pathlib import Path

from .depot import LootItem, is_text_find
from .evidence.log import EvidenceLog

MAX_ARCHIVE = 512 * 1024 * 1024  # bytes of zip accepted
MAX_UNPACKED = 2 * 1024 * 1024 * 1024  # bytes of JSON inside it
MAX_FILES = 200
MAX_TEXT = 300  # characters kept of a free-text property

# Well-known groups whose members control the domain. Matched on the end of the SID.
TIER_ZERO = {
    "-512": "Domain Admins",
    "-518": "Schema Admins",
    "-519": "Enterprise Admins",
    "-516": "Domain Controllers",
    "-526": "Key Admins",
    "-527": "Enterprise Key Admins",
    "-S-1-5-32-544": "Administrators",
    "-S-1-5-32-548": "Account Operators",
    "-S-1-5-32-549": "Server Operators",
    "-S-1-5-32-551": "Backup Operators",
    "-S-1-5-9": "Enterprise Domain Controllers",
}
WELL_KNOWN = {**TIER_ZERO, "-513": "Domain Users", "-514": "Domain Guests", "-515": "Domain Computers"}
# Local groups on a computer, by the end of their SID, and the older field names.
LOCAL_GROUPS = {"-544": "admin", "-555": "rdp", "-562": "dcom", "-580": "psremote"}
LEGACY_LOCAL = {"LocalAdmins": "admin", "RemoteDesktopUsers": "rdp", "DcomUsers": "dcom", "PSRemoteUsers": "psremote"}
KINDS = {"users": "user", "computers": "computer", "groups": "group", "domains": "domain"}
# What else the collector writes an ACL for. A right on a group policy reaches every computer it
# applies to, and which those are is read from where the policy is linked and what sits under it.
CONTAINERS = {"ous": "ou", "containers": "container", "gpos": "gpo"}
# What lets a tool log in as an account, as things stand. A certificate is not here: no tool logs
# in WITH one directly -- cert_auth turns one into an NT hash and a ticket, and from then on the
# account is held. Until that has run, a route over the account could not take its first step.
USABLE_SECRETS = {"password", "key", "ticket"}
# What makes a collected computer a file-server candidate without asking it anything: an SMB/file
# service principal name (the strongest sign), a share-like name or description, or a server OS.
# The OS alone is the weakest: every Windows Server answers it, so it only ranks a computer when
# nothing better does.
FILE_SERVICE_SPN = ("cifs/", "smb/", "file/", "netdfs/", "dfs/")
FILE_SERVER_NAME = re.compile(r"^(?:fs|file|files|filr|nas|storage)(?:[-_.0-9]|$)")
FILE_SERVER_DESC = ("file server", "fileserver", "file-server", "nas", "dfs")
MAX_FILE_SERVER_ROWS = 256


class DirectoryError(ValueError):
    """Bad or unreadable collection data; `status` is the HTTP status to answer with."""

    def __init__(self, message: str, status: int = 422) -> None:
        """Store the message and the HTTP status to answer with."""
        super().__init__(message)
        self.status = status


def _results(value: dict | list | None) -> list[dict]:
    """SharpHound wraps collected lists as {"Results": [...], "Collected": bool}; older files use a bare list."""
    if isinstance(value, dict):
        value = value.get("Results")
    return [item for item in (value or []) if isinstance(item, dict)]


def _collected(value: object) -> bool:
    """Whether the collector marked a field as collected."""
    return bool(value.get("Collected")) if isinstance(value, dict) else bool(value)


def _text(value: object) -> str:
    """A free-text property cut to MAX_TEXT characters, or empty for None or an empty value."""
    return str(value)[:MAX_TEXT] if value not in (None, "") else ""


class Directory:
    """The collected directory: objects, membership, local groups, sessions and ACLs, kept in directory.json."""

    def __init__(self, directory: Path, evidence: EvidenceLog) -> None:
        """Open the store under `directory`, load directory.json if it exists, and build the indexes."""
        self.path = directory / "directory.json"
        self.imports_dir = directory / "directory"
        self.evidence = evidence
        self._lock = threading.RLock()
        self.data: dict = {
            "imports": [], "objects": {}, "members": {}, "local": {}, "sessions": {}, "collected": {}, "trusts": {},
            "aces": {},
        }
        self._reading: dict = {}  # the rights read from the archive being imported
        self._reading_any = False
        directory.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            self.data.update(json.loads(self.path.read_text(encoding="utf-8")))
        self._index()

    # -- reading a collection ------------------------------------------------

    def import_archive(self, content: bytes, filename: str, operator: str) -> dict:
        """Import a SharpHound zip or JSON file; returns the import record and the current summary."""
        if not content:
            raise DirectoryError("empty file")
        if len(content) > MAX_ARCHIVE:
            raise DirectoryError(f"file is larger than {MAX_ARCHIVE // 1024 // 1024} MB", 413)
        digest = hashlib.sha256(content).hexdigest()
        documents = self._documents(content)
        counts: dict[str, int] = defaultdict(int)
        skipped: list[str] = []
        with self._lock:
            self._reading, self._reading_any = {}, False
            for name, document in documents:
                kind = str((document.get("meta") or {}).get("type", "")).lower()
                rows = document.get("data")
                if kind not in KINDS and kind not in CONTAINERS or not isinstance(rows, list):
                    skipped.append(f"{name} ({kind or 'no type'})")
                    continue
                what = KINDS.get(kind) or CONTAINERS[kind]
                for row in rows:
                    if not isinstance(row, dict):
                        continue
                    taken, rights = self._take(what, row)
                    if taken:
                        counts[what] += 1
                        counts["rights"] += rights
            if not counts["rights"]:  # a collection made without the ACL method carries none
                del counts["rights"]
            if not any(counts[k] for k in KINDS.values()):
                raise DirectoryError(
                    "no SharpHound users, computers, groups or domains found in this file"
                    + (f"; saw: {', '.join(skipped[:8])}" if skipped else "")
                )
            # A collection that carries rights replaces the rights held from the one before it:
            # two snapshots of who may write to what, merged, describe no single moment. One that
            # collected none (the ACL method was off) leaves what is held alone.
            if self._reading_any:
                self.data["aces"] = self._reading
            self._reading, self._reading_any = {}, False
            now = datetime.now(timezone.utc).isoformat(timespec="seconds")
            safe = re.sub(r"[^A-Za-z0-9._-]", "_", Path(filename or "collection.zip").name)[-80:]
            self.imports_dir.mkdir(parents=True, exist_ok=True)
            kept = self.imports_dir / f"{digest[:12]}-{safe}"
            kept.write_bytes(content)
            record = {
                "file": safe, "kept_as": f"directory/{kept.name}", "sha256": digest, "size": len(content),
                "at": now, "by": operator, "counts": dict(counts), "not_used": skipped[:50],
            }
            self.data["imports"].append(record)
            self._save()
            self._index()
        self.evidence.append("directory_import", record, operator=operator)
        return {**record, "summary": self.summary()}

    @staticmethod
    def _documents(content: bytes) -> list[tuple[str, dict]]:
        """Read the JSON documents from a SharpHound zip or a single JSON file; returns (name, document) pairs."""
        def parse(name: str, raw: bytes) -> tuple[str, dict]:
            """Decode one file as a JSON object; raises DirectoryError when it is not valid JSON or not an object."""
            try:
                document = json.loads(raw.decode("utf-8-sig"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise DirectoryError(f"{name}: not valid JSON ({exc})") from exc
            if not isinstance(document, dict):
                raise DirectoryError(f"{name}: not a SharpHound file")
            return name, document

        if not zipfile.is_zipfile(io.BytesIO(content)):
            return [parse("file", content)]
        out, total = [], 0
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            members = [m for m in archive.infolist() if not m.is_dir() and m.filename.lower().endswith(".json")]
            if len(members) > MAX_FILES:
                raise DirectoryError(f"more than {MAX_FILES} files in the archive")
            for member in members:
                total += member.file_size
                if total > MAX_UNPACKED:
                    raise DirectoryError("archive unpacks to more than 2 GB", 413)
                # read through the archive only: member names are never used as paths
                out.append(parse(Path(member.filename).name, archive.read(member)))
        return out

    def _take(self, kind: str, row: dict) -> tuple[bool, int]:
        """Take one collected object into the store. Returns whether there was one to take, and how
        many rights on it were read."""
        sid = str(row.get("ObjectIdentifier") or "").upper()
        if not sid:
            return False, 0
        props = row.get("Properties") if isinstance(row.get("Properties"), dict) else {}
        item = self.data["objects"].get(sid, {})
        item.update({"t": kind, "name": _text(props.get("name")) or item.get("name") or sid})
        if kind in CONTAINERS.values():
            # A unit, a container or a group policy: named by a GUID, and what matters is what sits
            # under it and, for the first two, which policies are linked to it.
            for key, source in (("domain", "domain"), ("dn", "distinguishedname")):
                if props.get(source) not in (None, ""):
                    item[key] = _text(props[source])
            if props.get("gpcfilesyspath"):
                item["path"] = _text(props["gpcfilesyspath"])
            if isinstance(row.get("ChildObjects"), list):
                item["children"] = sorted({str(c.get("ObjectIdentifier") or "").upper() for c in row["ChildObjects"]
                                           if isinstance(c, dict) and c.get("ObjectIdentifier")})
            if isinstance(row.get("Links"), list):
                item["gpos"] = sorted({str(link.get("GUID") or "").upper() for link in row["Links"]
                                       if isinstance(link, dict) and link.get("GUID")})
        else:
            for key, source in (
                ("domain", "domain"), ("sam", "samaccountname"), ("dn", "distinguishedname"),
                ("desc", "description"), ("os", "operatingsystem"), ("level", "functionallevel"),
                ("dns", "dnshostname"),  # where a collector writes it apart from the name
            ):
                if props.get(source) not in (None, ""):
                    item[key] = _text(props[source])
            for key, source in (
                ("enabled", "enabled"), ("spn", "hasspn"), ("asrep", "dontreqpreauth"), ("admincount", "admincount"),
                ("unconstrained", "unconstraineddelegation"), ("laps", "haslaps"), ("nopwd", "passwordnotreqd"),
                ("pwdnoexpire", "pwdneverexpires"), ("sensitive", "sensitive"), ("dc", "isdc"),
            ):
                if isinstance(props.get(source), bool):
                    item[key] = props[source]
            # The SPN strings, when the collector wrote them (bloodhound-ce-python does, apart from
            # the hasspn bool): a computer with cifs/ or smb/ is a file server candidate. Older
            # collectors write only the bool, and file_servers() falls back to the other signs.
            spns = props.get("serviceprincipalnames")
            if isinstance(spns, str):
                spns = [spns]
            if isinstance(spns, list):
                kept = sorted({_text(spn).strip().lower() for spn in spns if _text(spn).strip()})
                if kept:
                    item["spns"] = kept[:64]
            if isinstance(row.get("IsDC"), bool):
                item["dc"] = row["IsDC"]
            if isinstance(props.get("lastlogontimestamp"), (int, float)) and props["lastlogontimestamp"] > 0:
                item["lastlogon"] = int(props["lastlogontimestamp"])
            primary = str(row.get("PrimaryGroupSID") or "").upper()
            if primary:
                item["primary"] = primary
                # bloodhound-ce-python marks a domain controller by its primary group and nothing else:
                # it writes no IsDC or isdc key, and applies this very test to its own records
                # (ad/computer.py: "if self.primarygroup.endswith('-516')" -- Domain Controllers).
                # -521 is the same group on a read-only domain controller.
                if kind == "computer" and primary.rsplit("-", 1)[-1] in ("516", "521"):
                    item["dc"] = True
            delegate = [_text(d.get("ObjectIdentifier") if isinstance(d, dict) else d) for d in row.get("AllowedToDelegate") or []]
            if delegate:
                item["delegates_to"] = [d.upper() for d in delegate if d][:50]
            if isinstance(row.get("AllowedToAct"), list):
                # resource-based constrained delegation, already set: who may act for this computer
                item["allowed_to_act"] = sorted({str(a.get("ObjectIdentifier") or "").upper() for a in row["AllowedToAct"]
                                                 if isinstance(a, dict) and a.get("ObjectIdentifier")})
            if isinstance(row.get("HasSIDHistory"), list):
                item["sid_history"] = sorted({str(a.get("ObjectIdentifier") or "").upper() for a in row["HasSIDHistory"]
                                              if isinstance(a, dict) and a.get("ObjectIdentifier")})

        # The rights on the object, as the collector resolved them: {PrincipalSID, PrincipalType,
        # RightName, IsInherited} (enumeration/acls.py build_relation, ad/utils.py AceResolver).
        rights = sorted({
            (str(a.get("PrincipalSID") or "").upper(), _text(a.get("RightName")), bool(a.get("IsInherited")))
            for a in row.get("Aces") or [] if isinstance(a, dict) and a.get("RightName") and a.get("PrincipalSID")
        })
        if "Aces" in row:
            self._reading[sid] = [{"p": p, "r": right, "i": inherited} for p, right, inherited in rights]
            self._reading_any = self._reading_any or bool(rights)
        if isinstance(row.get("IsACLProtected"), bool):
            item["acl_protected"] = row["IsACLProtected"]
        self.data["objects"][sid] = item

        if kind == "group":
            members = sorted({str(m.get("ObjectIdentifier") or "").upper() for m in _results(row.get("Members"))} - {""})
            self.data["members"][sid] = members
        if kind == "computer":
            local = self.data["local"].setdefault(sid, {})
            seen = self.data["collected"].setdefault(sid, {})
            for group in row.get("LocalGroups") or []:
                if not isinstance(group, dict):
                    continue
                role = next((r for end, r in LOCAL_GROUPS.items() if str(group.get("ObjectIdentifier", "")).endswith(end)), "")
                if role and _collected(group):
                    local[role] = sorted({str(m.get("ObjectIdentifier") or "").upper() for m in _results(group)} - {""})
                    seen[role] = True
            for field, role in LEGACY_LOCAL.items():
                if field in row and _collected(row[field]):
                    local[role] = sorted({str(m.get("ObjectIdentifier") or "").upper() for m in _results(row[field])} - {""})
                    seen[role] = True
            users: set[str] = set(self.data["sessions"].get(sid, []))
            for field in ("Sessions", "PrivilegedSessions", "RegistrySessions"):
                if field in row and _collected(row[field]):
                    seen["sessions"] = True
                    users |= {str(s.get("UserSID") or "").upper() for s in _results(row[field])} - {""}
            if users:
                self.data["sessions"][sid] = sorted(users)
        if kind == "domain":
            trusts = [
                {
                    "target": _text(t.get("TargetDomainName")),
                    "direction": _text(t.get("TrustDirection")),
                    "type": _text(t.get("TrustType")),
                    "transitive": bool(t.get("IsTransitive")),
                    "sid_filtering": bool(t.get("SidFilteringEnabled")),
                }
                for t in row.get("Trusts") or []
                if isinstance(t, dict)
            ]
            if trusts:
                self.data["trusts"][sid] = trusts
        return True, len(rights)

    def _save(self) -> None:
        """Write the collected data to directory.json through a temporary file and replace it."""
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, separators=(",", ":")), encoding="utf-8")
        tmp.replace(self.path)

    # -- derived lookups -----------------------------------------------------

    def _index(self) -> None:
        """Rebuild the in-memory indexes and derived sets from the collected data."""
        objects = self.data["objects"]
        parents: dict[str, set[str]] = defaultdict(set)
        for group, members in self.data["members"].items():
            for member in members:
                parents[member].add(group)
        for sid, item in objects.items():
            if item.get("primary"):
                parents[sid].add(item["primary"])
        self._parents = parents
        self._groups_cache: dict[str, frozenset[str]] = {}
        self._by_name: dict[str, str] = {}
        self._by_sam: dict[str, list[str]] = defaultdict(list)
        for sid, item in objects.items():
            self._by_name[item["name"].lower()] = sid
            if item.get("sam"):
                self._by_sam[item["sam"].lower()].append(sid)
        self._admin_of: dict[str, set[str]] = defaultdict(set)
        for computer, roles in self.data["local"].items():
            for principal in roles.get("admin", []):
                self._admin_of[principal].add(computer)
        zero_groups = {sid for sid in objects if any(sid.endswith(end) for end in TIER_ZERO)}
        zero, queue = set(zero_groups), list(zero_groups)
        while queue:
            for member in self.data["members"].get(queue.pop(), []):
                if member not in zero:
                    zero.add(member)
                    queue.append(member)
        for sid, item in objects.items():
            # primary group membership is not in the member lists, and the group object may be missing
            primary = item.get("primary", "")
            if primary in zero or any(primary.endswith(end) for end in TIER_ZERO) or item.get("dc"):
                zero.add(sid)
        self._tier_zero = zero
        # Who may do what to which object, by the principal holding the right. A principal has the
        # rights of every group it is in (groups_of expands them when asked).
        by_principal: dict[str, list[tuple[str, str, bool]]] = defaultdict(list)
        for obj, rights in self.data["aces"].items():
            for right in rights:
                by_principal[right["p"]].append((obj, right["r"], right["i"]))
        self._rights_of = dict(by_principal)
        # Containment: what sits under which unit or container, from their child lists.
        self._within: dict[str, str] = {}
        for obj, item in objects.items():
            for child in item.get("children", []) or []:
                self._within.setdefault(child, obj)

    def rights_of(self, sid: str) -> list[dict]:
        """What this principal may do to which objects, with the groups it is in. One row per
        (object, right): {object, right, through, inherited}."""
        found: dict[tuple[str, str], dict] = {}
        for principal in {sid} | set(self.groups_of(sid)):
            for obj, right, inherited in self._rights_of.get(principal, ()):
                found.setdefault((obj, right), {"object": obj, "right": right, "through": principal,
                                                "inherited": inherited, "direct": principal == sid})
        return sorted(found.values(), key=lambda row: (row["object"], row["right"]))

    def rights_on(self, obj: str) -> list[dict]:
        """The rights on one object as the collector resolved them: {principal, right, inherited}."""
        return [{"principal": right["p"], "right": right["r"], "inherited": right["i"]}
                for right in self.data["aces"].get(obj, [])]

    def computers_to_resolve(self, refresh: bool = False) -> list[str]:
        """The names of the collected computers that have no address yet (all of them with
        `refresh`), as the directory holds them: the FQDN, lower-cased. An address that is not a
        name is not asked for."""
        names = []
        for sid, item in sorted(self.data["objects"].items(), key=lambda kv: kv[1]["name"]):
            if item["t"] != "computer" or (item.get("address") and not refresh):
                continue
            name = str(item.get("dns") or item["name"]).strip().lower().rstrip(".")
            if "." in name and not name.replace(".", "").isdigit():
                names.append(name)
        return names

    def file_servers(self, limit: int | None = None) -> list[dict]:
        """Collected computers that look like file servers, strongest first.

        A candidate needs a sign found in the collection alone: an SMB/file SPN (`cifs/`, `smb/`,
        `file/`, `netdfs/`), a share-like short name (fs01, file02, nas01), a description that says
        file server or NAS, or a server operating system. The OS is the weakest sign and only
        ranks a computer: it is kept because a collected domain often has no SPN strings at all
        (older collectors write only `hasspn`). Disabled computers and duplicates -- the same DNS
        name or the same address twice -- are left out. `address` is the one the collector resolved
        (set_addresses); a candidate without one cannot be walked and the caller drops it.

        Rows: {sid, name, dns, address, addresses, why: [sign, ...], score}. Read-only; nothing
        is asked of any host."""
        rows: list[dict] = []
        for sid, item in self.data["objects"].items():
            if item.get("t") != "computer" or item.get("enabled") is False:
                continue
            why: list[str] = []
            score = 0
            for spn in item.get("spns") or []:
                if spn.startswith(FILE_SERVICE_SPN):
                    score = max(score, 3)
                    why.append("spn " + spn)
                    break
            dns = str(item.get("dns") or "").strip().lower().rstrip(".")
            short = (dns or str(item.get("name") or "")).split(".")[0].lower()
            if FILE_SERVER_NAME.match(short):
                score = max(score, 2)
                why.append("name like a file server")
            description = str(item.get("desc") or "").lower()
            if any(word in description for word in FILE_SERVER_DESC):
                score = max(score, 2)
                why.append("description says file server")
            os_name = str(item.get("os") or "").lower()
            if "server" in os_name and not ("windows 10" in os_name or "windows 11" in os_name):
                score = max(score, 1)
                why.append("server operating system")
            if score == 0:
                continue
            name = dns or str(item.get("name") or sid)
            rows.append({
                "sid": sid, "name": str(item.get("name") or name), "dns": dns or None,
                "address": str(item.get("address") or "") or None,
                "addresses": list(item.get("addresses") or []),
                "why": why, "score": score,
            })
        # Strongest first; at one strength a candidate with an address first, so that when two
        # objects are the same host the one that can actually be walked survives the dedupe.
        rows.sort(key=lambda row: (-row["score"], 0 if row["address"] else 1, row["name"].lower()))
        kept: list[dict] = []
        seen_names: set[str] = set()
        seen_addresses: set[str] = set()
        for row in rows:
            name = str(row["dns"] or row["name"]).lower()
            address = row["address"] or ""
            if name in seen_names or (address and address in seen_addresses):
                continue
            seen_names.add(name)
            if address:
                seen_addresses.add(address)
            kept.append(row)
        return kept[:limit] if limit is not None else kept[:MAX_FILE_SERVER_ROWS]

    def set_addresses(self, addresses: dict, operator: str = "runner") -> dict:
        """Give the collected computers the addresses their names resolved to. `addresses` is
        {name: [IPv4 address, ...]} as the runner resolved it. A name that is no computer here is
        counted and skipped. An address already held is replaced: DNS changes, and a stale address
        is worse than none."""
        with self._lock:
            by_name = {str(item.get("dns") or item["name"]).strip().lower().rstrip("."): sid
                       for sid, item in self.data["objects"].items() if item["t"] == "computer"}
            matched, not_computers = 0, []
            for name, rows in addresses.items():
                sid = by_name.get(str(name).lower())
                if sid is None or not rows:
                    if sid is None:
                        not_computers.append(name)
                    continue
                item = self.data["objects"][sid]
                item["address"], item["addresses"] = rows[0], list(rows[:8])
                matched += 1
            self._save()
        record = {"asked": len(addresses), "matched": matched, "not_computers": len(not_computers)}
        self.evidence.append("directory_resolved", record, operator=operator)
        return record

    def within(self, obj: str) -> list[str]:
        """The units and containers an object sits under, innermost first."""
        chain, guard = [], 0
        parent = self._within.get(obj)
        while parent and guard < 64 and parent not in chain:
            chain.append(parent)
            parent = self._within.get(parent)
            guard += 1
        return chain

    def gpo_reaches(self, gpo: str) -> list[str]:
        """The computers a group policy applies to: those under a unit it is linked to. A unit
        carries a policy down to everything under it, units included."""
        linked = [unit for unit, item in self.data["objects"].items() if gpo in (item.get("gpos") or [])]
        found = set()
        for sid, item in self.data["objects"].items():
            if item["t"] != "computer":
                continue
            if any(unit in self.within(sid) for unit in linked):
                found.add(sid)
        return sorted(found, key=self.name)

    @property
    def loaded(self) -> bool:
        """Whether the collection holds any object."""
        return bool(self.data["objects"])

    def groups_of(self, sid: str) -> frozenset[str]:
        """Every group a principal is in, through nested groups too."""
        cached = self._groups_cache.get(sid)
        if cached is not None:
            return cached
        seen: set[str] = set()
        queue = [sid]
        while queue:
            for group in self._parents.get(queue.pop(), ()):
                if group not in seen:
                    seen.add(group)
                    queue.append(group)
        self._groups_cache[sid] = frozenset(seen)
        return self._groups_cache[sid]

    def is_tier_zero(self, sid: str) -> bool:
        """Whether the SID is in the collected tier-zero set."""
        return sid in self._tier_zero

    def name(self, sid: str) -> str:
        """A display name for a SID: the object's name, a well-known group name, or the SID itself."""
        item = self.data["objects"].get(sid)
        if item:
            return item["name"]
        # a group every collection refers to but may not contain
        known = next((label for end, label in WELL_KNOWN.items() if sid.endswith(end)), "")
        return f"{known} ({sid})" if known else sid

    def admin_on(self, sid: str) -> list[str]:
        """Computers where this principal is a local administrator, directly or through a group."""
        found: set[str] = set()
        for principal in {sid} | self.groups_of(sid):
            found |= self._admin_of.get(principal, set())
        return sorted(found, key=self.name)

    def computer_for(self, names: set[str]) -> str | None:
        """The computer object a scanned host is, matched on its full name or its short name."""
        names = {n.lower() for n in names if n and not n.replace(".", "").isdigit() and ":" not in n}
        for name in sorted(names, key=len, reverse=True):
            sid = self._by_name.get(name)
            if sid and self.data["objects"][sid]["t"] == "computer":
                return sid
        short = {n.split(".")[0] for n in names}
        hits = [sid for n in short for sid in self._by_sam.get(f"{n}$", []) if self.data["objects"][sid]["t"] == "computer"]
        return hits[0] if len(set(hits)) == 1 else None

    def find(self, wanted: str) -> str | None:
        """Resolve a SID, name, domain\\account or sAMAccountName to exactly one object SID."""
        wanted = wanted.strip()
        if wanted.upper() in self.data["objects"]:
            return wanted.upper()
        if wanted.lower() in self._by_name:
            return self._by_name[wanted.lower()]
        account = wanted.split("\\")[-1].lower()
        hits = self._by_sam.get(account, [])
        return hits[0] if len(hits) == 1 else None

    def held(self, items: Iterable[LootItem]) -> dict[str, list[str]]:
        """Directory accounts the depot holds a usable secret for: {sid: [loot ids]}.

        Usable means a password that is known to work, a key, a ticket, an NT hash, or a
        hash that was cracked. A Kerberos or NetNTLM hash that is not cracked does not let
        anyone log in, so it does not count. Neither does a password that was only READ
        somewhere: one picked out of a share file or a line of output is a candidate (see
        candidates()), not a login, until a spray or a login shows that it works.
        """
        return {sid: opens for sid, (opens, _) in self._by_account(items).items() if opens}

    def candidates(self, items: Iterable[LootItem]) -> dict[str, list[str]]:
        """Directory accounts the depot holds only a candidate password for: {sid: [loot ids]}.

        Passwords read as text (depot.is_text_find) that nothing has logged in with yet. They
        are what a spray is for; they are kept apart from held() so that a false positive in a
        share file does not become the first step of an attack path."""
        return {sid: found for sid, (_, found) in self._by_account(items).items() if found}

    def _by_account(self, items: Iterable[LootItem]) -> dict[str, tuple[list[str], list[str]]]:
        """{sid: ([loot ids that open the account], [candidate password ids])}."""
        out: dict[str, tuple[list[str], list[str]]] = defaultdict(lambda: ([], []))
        for item in items:
            status = getattr(item.status, "value", item.status)
            kind = getattr(item.kind, "value", item.kind)
            if not item.account or status in ("invalid", "expired", "locked_out"):
                continue
            if kind == "password" and status != "valid" and is_text_find(item):
                candidate = True
            elif kind in USABLE_SECRETS or (kind == "hash" and (item.hash_type == "nt" or item.cracked_as)):
                candidate = False
            else:
                continue
            sid = self._account(item.account, item.realm)
            if sid:
                out[sid][1 if candidate else 0].append(item.id)
        return dict(out)

    def _account(self, account: str, realm: str) -> str | None:
        """The unique user or computer SID for an account and realm, or None when it is not unique."""
        account, realm = account.strip().lower(), realm.strip().lower()
        if "@" in account and account in self._by_name:
            return self._by_name[account]
        if "\\" in account:
            realm, account = account.split("\\", 1)
        hits = [s for s in self._by_sam.get(account, []) if self.data["objects"][s]["t"] in ("user", "computer")]
        if realm:
            hits = [
                s for s in hits
                if (d := self.data["objects"][s].get("domain", "").lower()) == realm or d.split(".")[0] == realm
            ]
        return hits[0] if len(hits) == 1 else None

    # -- the engagement's objective: domain admin, per domain ------------------------------------------

    def domain_of(self, sid: str) -> str:
        """The domain an object belongs to, as its name is written for the domain object: lower
        case, no trailing dot. Empty when the collection does not say."""
        item = self.data["objects"].get(sid)
        if item is None:
            return ""
        if item["t"] == "domain":
            return item["name"].lower().rstrip(".")
        return str(item.get("domain", "")).lower().rstrip(".")

    def domains(self) -> list[dict]:
        """Every collected domain, with its domain controllers (by SID) and how many accounts it
        has. What the objective is judged against: mission.objective_status."""
        objects = self.data["objects"]
        out = []
        for sid, item in sorted(objects.items(), key=lambda kv: kv[1]["name"]):
            if item["t"] != "domain":
                continue
            name = self.domain_of(sid)
            dcs = [c for c, other in objects.items() if other["t"] == "computer" and other.get("dc")
                   and self.domain_of(c) == name]
            users = sum(1 for u, other in objects.items() if other["t"] == "user" and self.domain_of(u) == name)
            out.append({
                "sid": sid, "name": name, "domain_controllers": sorted(dcs, key=self.name),
                "domain_controller_names": [self.name(c) for c in sorted(dcs, key=self.name)],
                "accounts": users,
            })
        return out

    def held_admins(self, items: Iterable[LootItem]) -> list[dict]:
        """The accounts the depot holds a usable secret for that are local administrator somewhere,
        and where each is (computers by SID, domain controllers first). Nothing is revealed: held()
        reads the depot's metadata."""
        out = []
        for sid, loot in sorted(self.held(items).items(), key=lambda kv: self.name(kv[0])):
            admin_on = self.admin_on(sid)
            if not admin_on:
                continue
            out.append({"sid": sid, "name": self.name(sid), "loot": loot, "admin_on": admin_on,
                        "domain_controller_names": [self.name(c) for c in admin_on
                                                   if self.data["objects"].get(c, {}).get("dc")]})
        return out

    # -- views ---------------------------------------------------------------

    def interesting_users(self, minimum: int = 6) -> dict:
        """The accounts Snaffler's -u looks for in files' text, by Snaffler's own tests: one with
        adminCount set, a password that never expires, no Kerberos pre-authentication, or trusted
        for (constrained) delegation; or one whose sAMAccountName contains a service-like string
        (sql, svc, service, backup, ccm, scom, opsmgr, adm, adc, MSOL, adsync, thycotic,
        secretserver, cyberark, configmgr). Returns {users, total, by}; `users` are the names of at
        least `minimum` characters, which is Snaffler's DomainUserMinLen, sorted."""
        match = ("sql", "svc", "service", "backup", "ccm", "scom", "opsmgr", "adm", "adc", "msol", "adsync",
                 "thycotic", "secretserver", "cyberark", "configmgr")
        by: dict[str, int] = {}
        users: set[str] = set()
        for item in self.data["objects"].values():
            if item.get("t") != "user":
                continue
            name = str(item.get("sam") or item.get("name") or "").strip()
            if not name:
                continue
            lowered = name.lower()
            for why in ("admincount", "pwdnoexpire", "asrep", "unconstrained"):
                if item.get(why):
                    by[why] = by.get(why, 0) + 1
                    users.add(name)
                    break
            else:
                if item.get("delegates_to"):
                    by["constrained"] = by.get("constrained", 0) + 1
                    users.add(name)
                elif any(part in lowered for part in match):
                    by["name"] = by.get("name", 0) + 1
                    users.add(name)
        kept = sorted(name for name in users if len(name) >= minimum)
        return {"users": kept, "total": len(kept), "by": dict(sorted(by.items()))}

    def _brief(self, sid: str) -> dict:
        """The short {sid, name, type, tier_zero, enabled} view of an object, or an unknown stub."""
        item = self.data["objects"].get(sid)
        if item is None:
            return {"sid": sid, "name": sid, "type": "unknown"}
        return {
            "sid": sid, "name": item["name"], "type": item["t"],
            "tier_zero": sid in self._tier_zero, "enabled": item.get("enabled", True),
        }

    def summary(self) -> dict:
        """Counts, name lists and domain details for the directory view."""
        objects = self.data["objects"]

        def names(test: Callable[[dict], bool], limit: int = 100) -> dict:
            """Count and list, up to `limit`, the object names whose item satisfies `test`."""
            hits = sorted(item["name"] for item in objects.values() if test(item))
            return {"total": len(hits), "names": hits[:limit]}

        users = [i for i in objects.values() if i["t"] == "user"]
        computers = [i for i in objects.values() if i["t"] == "computer"]
        live = lambda item: item.get("enabled", True)  # noqa: E731
        aces = self.data["aces"]
        resolved = [i for i in computers if i.get("address")]
        return {
            "loaded": self.loaded,
            "imports": self.data["imports"][-10:],
            "addresses": {
                "computers": len(computers), "resolved": len(resolved),
                "unresolved": {"total": len(computers) - len(resolved),
                               "names": sorted(i["name"] for i in computers if not i.get("address"))[:50]},
            },
            "rights": {
                # off when the collection ran without the ACL method: nothing may be read into its absence
                "collected": any(aces.values()),
                "objects": sum(1 for rights in aces.values() if rights),
                "edges": sum(len(rights) for rights in aces.values()),
                "group_policies": sum(1 for i in objects.values() if i["t"] == "gpo"),
            },
            "domains": [
                {"name": item["name"], "functional_level": item.get("level", ""), "trusts": self.data["trusts"].get(sid, [])}
                for sid, item in sorted(objects.items(), key=lambda kv: kv[1]["name"])
                if item["t"] == "domain"
            ],
            "counts": {
                "users": len(users), "users_enabled": sum(1 for u in users if live(u)),
                "computers": len(computers), "groups": sum(1 for i in objects.values() if i["t"] == "group"),
                "computers_with_local_admins_collected": sum(1 for c in self.data["collected"].values() if c.get("admin")),
                "computers_with_sessions_collected": sum(1 for c in self.data["collected"].values() if c.get("sessions")),
                "tier_zero_principals": sum(1 for s in self._tier_zero if objects.get(s, {}).get("t") in ("user", "computer")),
            },
            "domain_controllers": names(lambda i: i["t"] == "computer" and i.get("dc")),
            "kerberoastable": names(lambda i: i["t"] == "user" and i.get("spn") and live(i) and not i["name"].lower().startswith("krbtgt@")),
            "asrep_roastable": names(lambda i: i["t"] == "user" and i.get("asrep") and live(i)),
            "unconstrained_delegation": names(lambda i: i.get("unconstrained") and not i.get("dc") and live(i)),
            "password_not_required": names(lambda i: i["t"] == "user" and i.get("nopwd") and live(i)),
            "computers_without_laps": names(lambda i: i["t"] == "computer" and i.get("laps") is False and not i.get("dc") and live(i), 0),
        }

    def _rights_view(self, sid: str) -> dict:
        """The rights on an object and of a principal, as names -- cut, with the total beside."""
        on = self.rights_on(sid)
        mine = self.rights_of(sid) if sid in self.data["objects"] else []
        return {
            "rights_on": {"total": len(on), "list": [
                {"principal": self._brief(right["principal"]), "right": right["right"], "inherited": right["inherited"]}
                for right in on[:100]]},
            "rights_of": {"total": len(mine), "list": [
                {"object": self.name(right["object"]), "type": self.data["objects"].get(right["object"], {}).get("type", "unknown"),
                 "right": right["right"], "through": self.name(right["through"]) if right["through"] != sid else "",
                 "inherited": right["inherited"]}
                for right in mine[:100]]},
        }

    def computer_view(self, sid: str) -> dict:
        """The full view of a collected computer: properties, groups, sessions and rights."""
        item = self.data["objects"][sid]
        local = self.data["local"].get(sid, {})
        seen = self.data["collected"].get(sid, {})
        sessions = self.data["sessions"].get(sid, [])
        return {
            **self._brief(sid),
            "os": item.get("os", ""), "dn": item.get("dn", ""), "description": item.get("desc", ""),
            "dns_name": item.get("dns", ""), "address": item.get("address", ""), "addresses": item.get("addresses", []),
            "domain_controller": bool(item.get("dc")), "laps": item.get("laps"),
            "unconstrained_delegation": bool(item.get("unconstrained")),
            "delegates_to": [self.name(s) for s in item.get("delegates_to", [])],
            "allowed_to_act": [self._brief(s) for s in item.get("allowed_to_act", [])[:100]],
            "acl_protected": bool(item.get("acl_protected")),
            "local_groups": {role: [self._brief(s) for s in local.get(role, [])[:200]] for role in ("admin", "rdp", "dcom", "psremote")},
            "local_groups_collected": {role: bool(seen.get(role)) for role in ("admin", "rdp", "dcom", "psremote")},
            "sessions": [self._brief(s) for s in sessions[:200]],
            "sessions_collected": bool(seen.get("sessions")),
            "groups": sorted(self.name(g) for g in self.groups_of(sid))[:100],
            **self._rights_view(sid),
        }

    def principal_view(self, sid: str) -> dict:
        """The view of any collected object: computers use computer_view, other types add their fields."""
        item = self.data["objects"][sid]
        if item["t"] == "computer":
            return self.computer_view(sid)
        if item["t"] in CONTAINERS.values():
            return {
                **self._brief(sid), "dn": item.get("dn", ""),
                "group_policies": [self.name(g) for g in item.get("gpos", [])[:100]],
                "applies_to": {"total": len(reached := self.gpo_reaches(sid)), "computers": [self.name(c) for c in reached[:100]]}
                if item["t"] == "gpo" else {},
                **self._rights_view(sid),
            }
        admin = self.admin_on(sid)
        logged_on = sorted((c for c, users in self.data["sessions"].items() if sid in users), key=self.name)
        out = {
            **self._brief(sid),
            "description": item.get("desc", ""), "dn": item.get("dn", ""),
            "groups": sorted(self.name(g) for g in self.groups_of(sid))[:200],
            "admin_on": {"total": len(admin), "computers": [self.name(c) for c in admin[:200]]},
            "sid_history": [self._brief(s) for s in item.get("sid_history", [])[:100]],
            "acl_protected": bool(item.get("acl_protected")),
            **self._rights_view(sid),
        }
        if item["t"] == "user":
            out |= {
                "kerberoastable": bool(item.get("spn")), "asrep_roastable": bool(item.get("asrep")),
                "admin_count": bool(item.get("admincount")), "password_never_expires": bool(item.get("pwdnoexpire")),
                "sessions_on": {"total": len(logged_on), "computers": [self.name(c) for c in logged_on[:200]]},
            }
        if item["t"] == "group":
            members = self.data["members"].get(sid, [])
            out["members"] = {"total": len(members), "list": [self._brief(m) for m in members[:200]]}
        return out
