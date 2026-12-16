"""Typed wrapper around adidnsdump (dirkjanm): a domain's DNS records, read over LDAP.

Any authenticated user asks the domain controller for the records of its DNS zone (the lab author's
own step in part 3 of the GOAD walkthrough; where LDAP will not show a record, the DNS server can be
asked with -r). A third-party tool the runner image carries at one commit (1.5.0, c6bff9a,
/opt/adidnsdump/adidnsdump/dnsdump.py), read on 2026-12-10 -- not from a recipe and not from memory.

The command:
    adidnsdump.py <dc> -u 'DOMAIN\\user' -p <password | lm:nt> [--forest | --zone ZONE] [-r] [--srv]
                    [--include-tombstoned] --outfile <file>
It prints its progress to STDERR with its own bullets (`[-]`, `[+]`, `[!]`) and writes the records
to the file as plain lines `type,name,value` under a first line `type,name,value` (no quoting):
  success   the file, after `[+] Found <n> records, saving to <file>`
  refused   `[!] Could not bind with specified credentials: ...`, exit 1, and no file
So the file is the result; no file is the error, and whatever the tool printed is quoted.

It is a login by password or NT hash only here: the tool's Kerberos mode wants a cache by file name.

HYGIENE: no secret is recovered. The login is revealed from the depot at run time, starred in every
masked or logged command, and passed only in the argv the runner execs (no shell). The records are
the directory's own text (names and addresses): they go to the plan's result as bounded metadata,
and the evidence log keeps counts. None of this has been compared with a real domain controller.
"""

from __future__ import annotations

import ipaddress
import re

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

from ..policy.scope import ActionClass

_SAFE_ARG = re.compile(r"^[A-Za-z0-9_.,:/@=-]+$")   # structural args only; never the secret
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_FQDN = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$"
)
_USERNAME = re.compile(r"^[^-@\s\\/:*?\"<>|\x00-\x1f][^@\s\\/:*?\"<>|\x00-\x1f]{0,255}$")
_LOOT_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_ZONE = re.compile(r"^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$")
_BLANK_LM = "aad3b435b51404eeaad3b435b51404ee"
_STARS = "********"
MAX_RECORDS = 5000
RECORD_TYPES = {"A", "AAAA", "CNAME", "NS", "PTR", "SRV", "SOA", "MX", "TXT", "?"}
OUTFILE = "records.csv"   # where adidnsdump writes, inside the job's workspace


# -- validators shared with tools/gpoabuse.py (it runs with the same kind of login) ---------------
def _address(value: str) -> str:
    return str(ipaddress.ip_address(value.strip()))


def _domain(value: str) -> str:
    value = value.strip().rstrip(".").lower()
    if not _FQDN.match(value) or "." not in value:
        raise ValueError("domain must be a fully qualified AD domain, e.g. corp.example")
    return value


def _username(value: str) -> str:
    value = value.strip()
    if not _USERNAME.match(value):
        raise ValueError("username: sAMAccountName, no spaces or control characters")
    return value


def _password(value: str | None) -> str | None:
    if value is None:
        return None
    if not value or _CONTROL.search(value):
        raise ValueError("password must not be empty or contain control characters")
    return value


def _nt(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip().lower()
    if len(value) != 32 or not _HEX.match(value):
        raise ValueError("hash must be 32 hex characters (one half of an LM:NT pair)")
    return value


class DnsRecordsRequest(BaseModel):
    """A runnable adidnsdump call: the domain controller's address, the login (password or NT hash),
    and what to read. A ticket is not offered: the tool's Kerberos mode wants a cache by name."""

    model_config = ConfigDict(extra="forbid")

    dc_ip: str
    domain: str
    username: str
    zone: str | None = None      # --zone: a zone other than the domain's own
    forest: bool = False         # --forest: the ForestDnsZones partition
    resolve: bool = False        # -r: ask the DNS server for records LDAP will not show
    srv: bool = False            # --srv: SRV records too
    include_tombstoned: bool = False
    # exactly one secret (the login)
    password: str | None = None
    nt_hash: str | None = None
    lm_hash: str | None = None

    _dc = field_validator("dc_ip")(_address)
    _domain = field_validator("domain")(_domain)
    _username = field_validator("username")(_username)
    _password = field_validator("password")(_password)
    _nt = field_validator("nt_hash", "lm_hash")(_nt)

    @field_validator("zone")
    @classmethod
    def _zone(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip().rstrip(".").lower()
        if not _ZONE.match(value):
            raise ValueError("zone: a DNS zone name")
        return value

    @model_validator(mode="after")
    def _coherent(self) -> DnsRecordsRequest:
        if (self.password is None) == (self.nt_hash is None):
            raise ValueError("give exactly one of: password, nt_hash")
        if self.lm_hash is not None and self.nt_hash is None:
            raise ValueError("lm_hash only pairs with nt_hash")
        if self.forest and self.zone:
            raise ValueError("forest and zone name different partitions: one of them")
        return self

    def action_class(self) -> ActionClass:
        return ActionClass.auth_traverse   # an LDAP read as the login; nothing is written

    def identity(self) -> str:
        """adidnsdump's `-u`: DOMAIN\\username, the domain by its NetBIOS-style first label."""
        return f"{self.domain.split('.')[0].upper()}\\{self.username}"

    def _secret(self, *, mask: bool) -> str:
        if self.password is not None:
            return _STARS if mask else self.password
        return _STARS if mask else f"{self.lm_hash or _BLANK_LM}:{self.nt_hash}"


class DnsRecordsSpec(BaseModel):
    """The persistable part: everything but the secret."""

    model_config = ConfigDict(extra="forbid")

    dc_ip: str
    domain: str
    username: str
    zone: str | None = None
    forest: bool = False
    resolve: bool = False
    srv: bool = False
    include_tombstoned: bool = False
    credential_id: str   # a depot item: a password or an NT hash

    _dc = field_validator("dc_ip")(_address)
    _domain = field_validator("domain")(_domain)
    _username = field_validator("username")(_username)
    _zone = field_validator("zone")(DnsRecordsRequest._zone.__func__)

    @field_validator("credential_id")
    @classmethod
    def _credential(cls, value: str) -> str:
        value = value.strip()
        if not _LOOT_ID.match(value):
            raise ValueError("credential_id must be a depot loot id")
        return value

    def action_class(self) -> ActionClass:
        return ActionClass.auth_traverse

    def to_request(self, **secret) -> DnsRecordsRequest:
        return DnsRecordsRequest(dc_ip=self.dc_ip, domain=self.domain, username=self.username,
                                 zone=self.zone, forest=self.forest, resolve=self.resolve,
                                 srv=self.srv, include_tombstoned=self.include_tombstoned, **secret)


def build_dns_argv(req: DnsRecordsRequest, *, outfile: str = OUTFILE, mask: bool = False) -> list[str]:
    """The exact adidnsdump argument vector. mask=True stars the login's secret."""
    argv = ["adidnsdump.py", req.dc_ip, "-u", req.identity(), "-p", req._secret(mask=mask),
            "--outfile", outfile]
    if req.forest:
        argv += ["--forest"]
    elif req.zone:
        argv += ["--zone", req.zone]
    if req.resolve:
        argv += ["-r"]
    if req.srv:
        argv += ["--srv"]
    if req.include_tombstoned:
        argv += ["--include-tombstoned"]
    exempt = {req.password, _STARS, req.identity(), outfile}
    if req.nt_hash:
        exempt.add(f"{req.lm_hash or _BLANK_LM}:{req.nt_hash}")
    for arg in argv:
        if arg in exempt:
            continue
        if not _SAFE_ARG.match(arg):
            raise ValueError(f"refusing unsafe argument: {arg!r}")
    return argv


def render_dns_command(req: DnsRecordsRequest) -> str:
    """The masked command line for the operator to run by hand."""
    return " ".join(build_dns_argv(req, mask=True))


def parse_dns_records(text: str, shown_error: str = "") -> dict:
    """The records out of the file adidnsdump wrote: one {type, name, value} per line. The file is
    the directory's own text, kept as bounded metadata. With no record, the tool's own words."""
    out: dict = {"records": [], "count": 0, "by_type": {}, "hidden": 0, "error": None}
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if lines and lines[0].lower() == "type,name,value":
        lines = lines[1:]
    for line in lines[:MAX_RECORDS]:
        cells = line.split(",")
        if len(cells) != 3:
            continue
        rtype, name, value = (c.strip().strip("\"'") for c in cells)
        rtype = _CONTROL.sub("", rtype)[:16]
        if rtype not in RECORD_TYPES:
            continue
        out["records"].append({"type": rtype, "name": _CONTROL.sub("", name)[:255],
                               "value": _CONTROL.sub("", value)[:255]})
        if rtype == "?" or value == "?":
            out["hidden"] += 1
    out["count"] = len(out["records"])
    for record in out["records"]:
        out["by_type"][record["type"]] = out["by_type"].get(record["type"], 0) + 1
    if not out["count"]:
        out["error"] = (_CONTROL.sub("", shown_error).strip()[:400] or "adidnsdump wrote no record")
    return out
