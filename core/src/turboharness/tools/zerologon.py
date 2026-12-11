"""Typed wrapper around NetExec's `zerologon` module — DETECTION ONLY (CVE-2020-1472).

Zerologon is a flaw in the Netlogon secure-channel handshake: a client can authenticate to a DC
using an all-zero challenge and credential, bypassing authentication entirely (MITRE ATT&CK T1210).
The nxc `zerologon` module is a *check*: it runs `try_zero_authenticate` against the DC's Netlogon
RPC (anonymous, up to ~2000 attempts) and reports whether the zero handshake succeeds. It NEVER
resets anything — verified from the module source: on a hit it only logs "VULNERABLE" and a link to
the external exploit; the module has no options and performs no write.

SAFETY SCOPE — this tool is check-only, by construction:
  * The full Zerologon *exploit* resets the DC machine-account password to empty, which breaks the
    domain until the password is restored from a backup / registry. This tool does NOT perform it and
    does NOT expose it. The underlying nxc module cannot perform it either (it is an ENUMERATION-class
    check with no options), so there is nothing destructive to pass through.
  * To make that guarantee explicit and testable, the request carries a `reset` flag that is REFUSED:
    setting it True raises, with a message pointing at the out-of-scope destructive exploit. build_argv
    never emits anything but the check. If nxc ever grows a destructive option, it would have to be
    added here deliberately — `extra="forbid"` blocks smuggling one in through the request.

The check runs over a NetExec SMB connection; it is fundamentally unauthenticated, so the canonical
invocation is a null session (`-u '' -p ''`). An optional low-privilege login may be supplied only to
establish the SMB connection on labs that refuse a null session; it is NOT a secret worth persisting,
so no depot credential is revealed and nothing secret is produced — the result is metadata only
(vulnerable yes/no). action_class is intrusive: the probe hammers Netlogon with thousands of auth
attempts, it is not a passive read.
"""

from __future__ import annotations

import ipaddress
import re

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

from ..policy.scope import ActionClass

# The probe sends thousands of Netlogon auth attempts against the DC — a state-touching action, not a
# passive read. Gated like DCSync/Kerberoast.
ACTION_CLASS = ActionClass.intrusive

MODULE = "zerologon"

_SAFE_ARG = re.compile(r"^[A-Za-z0-9_.,:/@=-]+$")  # structural args only
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_FQDN = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$"
)
_USERNAME = re.compile(r"^[^@\s\\/:*?\"<>|\x00-\x1f]{0,256}(@[A-Za-z0-9_.-]{1,253})?$")

# Verified from the module source (log.highlight / log.fail lines), after NetExec's 4-column
# "SMB <ip> <port> <hostname>" prefix:
_VULNERABLE = re.compile(r"\bVULNERABLE\b")
_PATCHED = re.compile(r"Attack failed\. Target is probably patched\.", re.I)
_NOT_DC = re.compile(r"probably not a DC", re.I)


class ZerologonRequest(BaseModel):
    """A runnable Zerologon vulnerability check: the DC to probe, and an optional null/low-priv SMB
    login to establish the connection. No secret, no destructive action."""

    model_config = ConfigDict(extra="forbid")

    host: str  # the DC's address: the policy target. An IP, so egress can be checked.
    username: str = ""  # empty = null session; otherwise an optional low-priv login for the SMB layer
    domain: str = ""    # optional, only when a login is supplied
    # the optional login's password: revealed at run time, and it rides this model to the runner only
    password: str | None = None
    reset: bool = False  # REFUSED — see _refuse_reset; the destructive exploit is out of scope

    @field_validator("host")
    @classmethod
    def _host(cls, value: str) -> str:
        value = value.strip()
        try:
            ipaddress.ip_address(value)
        except ValueError:
            raise ValueError("host must be an IP address so egress can be checked")
        return value

    @field_validator("username")
    @classmethod
    def _username(cls, value: str) -> str:
        value = value.strip()
        if value and not _USERNAME.match(value):
            raise ValueError("username: sAMAccountName or user@domain, no spaces or control characters")
        return value

    @field_validator("domain")
    @classmethod
    def _domain(cls, value: str) -> str:
        value = value.strip().rstrip(".").lower()
        if value and (not _FQDN.match(value) or "." not in value):
            raise ValueError("domain must be a fully qualified AD domain, e.g. corp.example")
        return value

    @model_validator(mode="after")
    def _refuse_reset(self) -> ZerologonRequest:
        if self.reset:
            raise ValueError(
                "this tool performs the Zerologon CHECK only; the destructive exploit (it resets the "
                "DC machine-account password to empty and breaks the domain) is out of scope and not "
                "available here"
            )
        if self.password is not None and (not self.password or not self.username):
            raise ValueError("a password needs a username (omit both for a null-session check)")
        if _CONTROL.search(self.password or ""):
            raise ValueError("password must not contain control characters")
        return self

    def action_class(self) -> ActionClass:
        return ACTION_CLASS


class ZerologonSpec(BaseModel):
    """The persistable part: the DC, and -- only where a null session is refused -- an optional SMB
    login. Its password is not in here. The spec names a depot item (credential_id) and the engine
    reveals the password at run time, as for every other tool. The spec used to hold the password
    itself, which put it in the plan and so in state.json, in the clear."""

    model_config = ConfigDict(extra="forbid")

    host: str
    username: str = ""
    domain: str = ""
    credential_id: str | None = None  # optional: a depot password for the SMB layer

    _host = field_validator("host")(ZerologonRequest._host.__func__)
    _username = field_validator("username")(ZerologonRequest._username.__func__)
    _domain = field_validator("domain")(ZerologonRequest._domain.__func__)

    def action_class(self) -> ActionClass:
        return ACTION_CLASS

    def to_request(self, **secret) -> ZerologonRequest:
        return ZerologonRequest(host=self.host, username=self.username, domain=self.domain, **secret)


def build_argv(req: ZerologonRequest, *, mask: bool = False) -> list[str]:
    """The exact argument vector for the check: `nxc smb <host> -u <user> -p <pass> [-d <domain>]
    -M zerologon`. The module takes no options and performs no write. mask stars the optional
    connection password. No login at all is the null session, passed as empty arguments that are
    exempt from the structural guard."""
    stars = "********"
    pw = "" if req.password is None else (stars if mask else req.password)
    argv = ["nxc", "smb", req.host, "-u", req.username, "-p", pw]
    if req.domain:
        argv += ["-d", req.domain]
    argv += ["-M", MODULE]

    for arg in argv:
        if arg in ("", stars):  # null-session markers / the masked password: structural, allowed
            continue
        if arg == req.password:  # the real connection password: exempt from the structural guard
            continue
        if not _SAFE_ARG.match(arg):
            raise ValueError(f"refusing unsafe argument: {arg!r}")
    return argv


def render_command(req: ZerologonRequest) -> str:
    """The command line for the operator, with any connection password masked."""
    return " ".join(build_argv(req, mask=True))


def parse_zerologon(stdout: str) -> dict:
    """Read the check result from the module output. Returns {vulnerable, detail}. A 'VULNERABLE' line
    means the zero handshake succeeded; the patched / not-a-DC lines mean it did not. Metadata only —
    the check produces no secret."""
    vulnerable = False
    detail = "no conclusive result"
    for raw in stdout.splitlines():
        line = raw.strip()
        if _VULNERABLE.search(line):
            return {"vulnerable": True, "detail": "DC accepted the all-zero Netlogon handshake"}
        if _PATCHED.search(line):
            vulnerable, detail = False, "attack failed; target is probably patched"
        elif _NOT_DC.search(line):
            vulnerable, detail = False, "target is probably not a DC"
    return {"vulnerable": vulnerable, "detail": detail}
