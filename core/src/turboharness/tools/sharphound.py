"""Typed wrapper around a Python remote SharpHound collector (BloodHound.py).

SharpHound is the BloodHound data collector. BloodHound.py Community Edition
(`bloodhound-ce-python`, the `bloodhound-ce` package) is its remote, agentless
twin: it runs on the operator's host and talks to a domain controller over LDAP
(and, for the computer-touching methods, to member computers over SMB), writing
the BloodHound CE JSON that `directory.py` reads. Nothing is dropped on the
target. CE is the edition BloodHound Community (and GOAD) ingests; the legacy
`bloodhound-python` emits the old SharpHound format and is not used here.

Like `nmap.py`, the request model is the allowlist: every flag the collector can
receive is a field defined here, so no caller (operator or model) can pass a
switch that does not exist, and there is no free-form argument. One definition
feeds two transports:
  execute - the runner starts bloodhound-ce-python with build_argv()
  render  - render_command() hands the operator the same line to run by hand,
            with the secret masked.
Both drop a `*_bloodhound.zip` that `directory.import_archive()` ingests;
collection_summary() reads it back for a result without needing BloodHound.

The secret (password, NT hash, AES key) is the one value that is never written
to a log or shown to the operator: build_argv(mask=True) and render_command()
replace it with stars, and the runner uses build_argv() (unmasked) only to exec,
which takes an argument vector, not a shell line.
"""

from __future__ import annotations

import io
import ipaddress
import json
import re
import zipfile
from collections import defaultdict
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .ticketlogin import TicketLogin

from ..policy.scope import ActionClass

# The collector logs in with issued credentials. The pure-LDAP methods only query
# the DC (auth_traverse); the methods that reach into member computers enumerate
# them (active_safe). ACTION_CLASS is the conservative default a caller gets
# without inspecting the request; action_class() below is the exact answer.
ACTION_CLASS = ActionClass.active_safe

MAX_ARCHIVE = 512 * 1024 * 1024  # bytes of zip read back by collection_summary
MAX_FILES = 200
MAX_UNPACKED = 2 * 1024 * 1024 * 1024
_SAFE_ARG = re.compile(r"^[A-Za-z0-9_.,:/@=-]+$")  # structural args only, never the secret
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_FQDN = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$"
)
_USERNAME = re.compile(r"^[^-@\s\\/:*?\"<>|\x00-\x1f][^@\s\\/:*?\"<>|\x00-\x1f]{0,255}(@[A-Za-z0-9_.-]{1,253})?$")
_PREFIX = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_LOOT_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_BLANK_LM = "aad3b435b51404eeaad3b435b51404ee"  # the empty-LM placeholder impacket expects


class CollectionMethod(str, Enum):
    # Spelled exactly as bloodhound-ce-python's -c accepts them.
    group = "Group"
    local_admin = "LocalAdmin"
    session = "Session"
    logged_on = "LoggedOn"
    trusts = "Trusts"
    acl = "ACL"
    container = "Container"
    object_props = "ObjectProps"
    rdp = "RDP"
    dcom = "DCOM"
    psremote = "PSRemote"
    dc_only = "DCOnly"  # LDAP to the DC only, no computer connections
    default = "Default"  # Group, LocalAdmin, Session, Trusts
    all = "All"  # everything except LoggedOn


# Methods that open a connection to every member computer (SMB/RPC), not just the
# DC's LDAP. Their presence is what lifts the action class to active_safe.
COMPUTER_TOUCHING = {
    CollectionMethod.local_admin,
    CollectionMethod.session,
    CollectionMethod.logged_on,
    CollectionMethod.rdp,
    CollectionMethod.dcom,
    CollectionMethod.psremote,
    CollectionMethod.default,
    CollectionMethod.all,
}


# What a collection gathers when nobody says. The collector's own "Default" is Group, LocalAdmin,
# Session and Trusts (its --help: "Default (all previous)"): it leaves out the rights on objects,
# and those are what most paths to domain admin run over. So a collection here adds the three
# DC-only methods that read them and what they hang on -- ACL, Container (units and group
# policies), ObjectProps -- and touches no more member computers than before. RDP, DCOM and
# PSRemote are asked for by name (or with "All").
DEFAULT_METHODS = [
    CollectionMethod.default, CollectionMethod.acl, CollectionMethod.container, CollectionMethod.object_props,
]


def action_class_for(methods: list[CollectionMethod]) -> ActionClass:
    """auth_traverse for DC-only LDAP; active_safe once a method reaches member computers."""
    touches = any(m in COMPUTER_TOUCHING for m in methods)
    return ActionClass.active_safe if touches else ActionClass.auth_traverse


class AuthMethod(str, Enum):
    auto = "auto"  # Kerberos, with NTLM fallback
    ntlm = "ntlm"
    kerberos = "kerberos"


class SharphoundRequest(TicketLogin):
    model_config = ConfigDict(extra="forbid")

    domain: str
    username: str
    # exactly one secret
    password: str | None = None
    nt_hash: str | None = None
    lm_hash: str | None = None  # optional, pairs with nt_hash
    aes_key: str | None = None
    use_ccache: bool = False  # Kerberos ticket from the KRB5CCNAME ccache (-k)

    methods: list[CollectionMethod] = Field(default_factory=lambda: list(DEFAULT_METHODS), max_length=16)
    auth_method: AuthMethod = AuthMethod.auto

    domain_controller: str | None = None  # -dc, hostname (FQDN for Kerberos)
    global_catalog: str | None = None  # -gc, hostname
    nameserver: str | None = None  # -ns, an IP (usually the DC)
    dns_tcp: bool = False
    dns_timeout: int = Field(default=3, ge=1, le=60)
    workers: int = Field(default=10, ge=1, le=50)
    exclude_dcs: bool = False
    use_ldaps: bool = False
    ldap_channel_binding: bool = False
    output_prefix: str | None = None

    @field_validator("domain")
    @classmethod
    def _domain(cls, value: str) -> str:
        value = value.strip().rstrip(".").lower()
        if not _FQDN.match(value) or "." not in value:
            raise ValueError("domain must be a fully qualified AD domain, e.g. corp.example")
        return value

    @field_validator("username")
    @classmethod
    def _username(cls, value: str) -> str:
        value = value.strip()
        if not _USERNAME.match(value):
            raise ValueError("username: sAMAccountName or user@domain, no spaces or control characters")
        return value

    @field_validator("domain_controller", "global_catalog")
    @classmethod
    def _host(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip().rstrip(".").lower()
        if not value or not _FQDN.match(value):
            raise ValueError("expected a hostname, e.g. dc01.corp.example")
        return value

    @field_validator("nameserver")
    @classmethod
    def _nameserver(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return str(ipaddress.ip_address(value.strip()))

    @field_validator("output_prefix")
    @classmethod
    def _prefix(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not _PREFIX.match(value):
            raise ValueError("output_prefix: letters, digits, '_', '.', '-' only (max 64)")
        return value

    @field_validator("password")
    @classmethod
    def _password(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if _CONTROL.search(value) or not value:
            raise ValueError("password must not be empty or contain control characters")
        return value

    @field_validator("nt_hash", "lm_hash")
    @classmethod
    def _nt(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip().lower()
        if len(value) != 32 or not _HEX.match(value):
            raise ValueError("hash must be 32 hex characters (one half of an LM:NT pair)")
        return value

    @field_validator("aes_key")
    @classmethod
    def _aes(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip().lower()
        if len(value) not in (32, 64) or not _HEX.match(value):
            raise ValueError("aes_key must be 32 (AES-128) or 64 (AES-256) hex characters")
        return value

    @field_validator("methods")
    @classmethod
    def _methods(cls, values: list[CollectionMethod]) -> list[CollectionMethod]:
        if not values:
            raise ValueError("choose at least one collection method")
        seen: list[CollectionMethod] = []
        for method in values:  # dedupe, keep order
            if method not in seen:
                seen.append(method)
        return seen

    @model_validator(mode="after")
    def _one_secret(self) -> SharphoundRequest:
        secrets = [
            self.password is not None,
            self.nt_hash is not None,
            self.aes_key is not None,
            self.use_ccache,
        ]
        if sum(secrets) != 1:
            raise ValueError(
                "give exactly one of: password, nt_hash, aes_key, use_ccache (Kerberos ccache)"
            )
        if self.lm_hash is not None and self.nt_hash is None:
            raise ValueError("lm_hash only pairs with nt_hash")
        if self.use_ccache and "@" in self.username:
            # bloodhound wants the bare sAMAccountName for ccache auth; the realm comes from -d
            raise ValueError("for use_ccache give the plain username, not user@domain")
        if self.ldap_channel_binding and not self.use_ldaps:
            # the tool forces ldaps when channel binding is on; be explicit so the plan reads true
            raise ValueError("ldap_channel_binding requires use_ldaps")
        return self

    # -- derived -------------------------------------------------------------

    def action_class(self) -> ActionClass:
        return action_class_for(self.methods)

    def method_label(self) -> str:
        """What was collected, for the coverage ledger."""
        return ",".join(m.value for m in self.methods)

    def _hashes(self) -> str:
        return f"{self.lm_hash or _BLANK_LM}:{self.nt_hash}"

    def output_glob(self) -> str:
        """The zip bloodhound-ce-python drops in its working directory."""
        return f"{self.output_prefix}_*_bloodhound.zip" if self.output_prefix else "*_bloodhound.zip"


class CollectionSpec(BaseModel):
    """The part of a collection that is safe to persist: everything but the secret.

    A plan on disk and the evidence log must never hold a credential, so the plan
    stores this instead. It names a depot item (credential_id) that holds the
    secret; the engine reveals it at run time and calls to_request() to assemble
    the SharphoundRequest that reaches the runner. nameserver is the DC's address,
    which is also the plan's policy target, so scope and the egress lock check it.
    """

    model_config = ConfigDict(extra="forbid")

    domain: str
    username: str
    credential_id: str  # the depot loot item that holds the password / NT hash / AES key
    nameserver: str  # the DC's IP; the plan's policy target and the collector's -ns
    methods: list[CollectionMethod] = Field(default_factory=lambda: list(DEFAULT_METHODS), max_length=16)
    auth_method: AuthMethod = AuthMethod.auto
    domain_controller: str | None = None
    global_catalog: str | None = None
    dns_tcp: bool = False
    use_ldaps: bool = False
    ldap_channel_binding: bool = False
    output_prefix: str | None = None

    # The collector params reuse SharphoundRequest's validators by round-tripping through it.
    _domain = field_validator("domain")(SharphoundRequest._domain.__func__)
    _username = field_validator("username")(SharphoundRequest._username.__func__)
    _host = field_validator("domain_controller", "global_catalog")(SharphoundRequest._host.__func__)
    _nameserver = field_validator("nameserver")(SharphoundRequest._nameserver.__func__)
    _prefix = field_validator("output_prefix")(SharphoundRequest._prefix.__func__)
    _methods = field_validator("methods")(SharphoundRequest._methods.__func__)

    @field_validator("credential_id")
    @classmethod
    def _credential(cls, value: str) -> str:
        value = value.strip()
        if not _LOOT_ID.match(value):
            raise ValueError("credential_id must be a depot loot id")
        return value

    def action_class(self) -> ActionClass:
        return action_class_for(self.methods)

    def method_label(self) -> str:
        return ",".join(m.value for m in self.methods)

    def to_request(self, **secret) -> SharphoundRequest:
        """Build the runnable request by adding exactly one secret keyword
        (password=, nt_hash= [+lm_hash=], or aes_key=) resolved from the depot."""
        return SharphoundRequest(
            domain=self.domain,
            username=self.username,
            nameserver=self.nameserver,
            methods=self.methods,
            auth_method=self.auth_method,
            domain_controller=self.domain_controller,
            global_catalog=self.global_catalog,
            dns_tcp=self.dns_tcp,
            use_ldaps=self.use_ldaps,
            ldap_channel_binding=self.ldap_channel_binding,
            output_prefix=self.output_prefix,
            **secret,
        )


def build_argv(req: SharphoundRequest, *, mask: bool = False) -> list[str]:
    """The exact argument vector. mask=True stars the secret for display/logging.

    The runner passes this list straight to exec (no shell), so the secret needs
    no shell-quoting and may hold any character a password can.
    """
    stars = "********"
    argv = [
        "bloodhound-ce-python",
        "-c", req.method_label(),
        "-d", req.domain,
        "-u", req.username,
        "--auth-method", req.auth_method.value,
        "--zip",
    ]
    if req.password is not None:
        argv += ["-p", stars if mask else req.password]
    elif req.nt_hash is not None:
        argv += ["--hashes", stars if mask else req._hashes()]
    elif req.aes_key is not None:
        argv += ["-aesKey", stars if mask else req.aes_key]
    else:  # use_ccache
        argv += ["-k", "-no-pass"]

    if req.domain_controller:
        argv += ["-dc", req.domain_controller]
    if req.global_catalog:
        argv += ["-gc", req.global_catalog]
    if req.nameserver:
        argv += ["-ns", req.nameserver]
    if req.dns_tcp:
        argv += ["--dns-tcp"]
    if req.dns_timeout != 3:
        argv += ["--dns-timeout", str(req.dns_timeout)]
    if req.workers != 10:
        argv += ["-w", str(req.workers)]
    if req.exclude_dcs:
        argv += ["--exclude-dcs"]
    if req.use_ldaps:
        argv += ["--use-ldaps"]
    if req.ldap_channel_binding:
        argv += ["--ldap-channel-binding"]
    if req.output_prefix:
        argv += ["-op", req.output_prefix]

    # Guard every structural argument (not the secret, which exec passes verbatim).
    secret_values = {req.password, req.aes_key, req._hashes() if req.nt_hash else None, stars}
    for arg in argv:
        if arg in secret_values:
            continue
        if not _SAFE_ARG.match(arg):
            raise ValueError(f"refusing unsafe argument: {arg!r}")
    return argv


def render_command(req: SharphoundRequest) -> str:
    """Command line for the operator to run by hand, with the secret masked."""
    return " ".join(build_argv(req, mask=True))


# -- reading the collection back ---------------------------------------------
#
# directory.import_archive() is the real ingest. This is the lightweight counterpart
# the runner can show as a job result: that a zip is genuine SharpHound output and
# how many of each object it holds. No object text is kept here, only counts.

_KINDS = {"users": "users", "computers": "computers", "groups": "groups", "domains": "domains",
          "gpos": "gpos", "ous": "ous", "containers": "containers"}


class CollectionResult(BaseModel):
    files: list[str] = Field(default_factory=list)
    counts: dict[str, int] = Field(default_factory=dict)
    command: str = ""

    def total(self) -> int:
        return sum(self.counts.values())


class CollectionParseError(ValueError):
    pass


def collection_summary(content: bytes, command: str = "") -> CollectionResult:
    """Validate a SharpHound zip (or a single JSON file) and count objects by type."""
    if not content:
        raise CollectionParseError("empty collection")
    if len(content) > MAX_ARCHIVE:
        raise CollectionParseError(f"collection larger than {MAX_ARCHIVE // 1024 // 1024} MB")

    documents: list[tuple[str, bytes]] = []
    if zipfile.is_zipfile(io.BytesIO(content)):
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            members = [m for m in archive.infolist() if not m.is_dir() and m.filename.lower().endswith(".json")]
            if not members:
                raise CollectionParseError("zip holds no JSON files; is this a SharpHound collection?")
            if len(members) > MAX_FILES:
                raise CollectionParseError(f"more than {MAX_FILES} files in the archive")
            total = 0
            for member in members:
                total += member.file_size
                if total > MAX_UNPACKED:
                    raise CollectionParseError("archive unpacks to more than 2 GB")
                # read through the archive only; member names are never used as paths
                documents.append((member.filename.rsplit("/", 1)[-1], archive.read(member)))
    else:
        documents.append(("file", content))

    counts: dict[str, int] = defaultdict(int)
    files: list[str] = []
    for name, raw in documents:
        try:
            document = json.loads(raw.decode("utf-8-sig"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise CollectionParseError(f"{name}: not valid JSON ({exc})") from exc
        if not isinstance(document, dict):
            raise CollectionParseError(f"{name}: not a SharpHound file")
        kind = str((document.get("meta") or {}).get("type", "")).lower()
        rows = document.get("data")
        if kind in _KINDS and isinstance(rows, list):
            counts[_KINDS[kind]] += len(rows)
            files.append(name)
    if not counts:
        raise CollectionParseError("no SharpHound users, computers, groups or domains found")
    return CollectionResult(files=sorted(files), counts=dict(counts), command=command)
