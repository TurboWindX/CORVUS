"""Typed wrapper around NetExec's `nopac` module (`nxc smb <dc_ip> -M nopac`): a noPac vulnerability
CHECK. `dc_ip` must be an IP address (not a hostname), so policy scope and egress can be checked.

noPac (CVE-2021-42278 + CVE-2021-42287) lets a standard domain user impersonate a domain
administrator by spoofing a machine account's sAMAccountName and abusing S4U2self/PAC handling. The
installed NetExec module is a CHECK ONLY: authenticated as any domain user, it requests a TGT with a
PAC and a TGT without a PAC and compares their sizes -- if the no-PAC TGT is smaller the DC is
vulnerable. It does NOT exploit, request a DC-admin ticket, or save a ccache; weaponisation is an
external next step (Ridter/noPac). So this tool's result is METADATA ONLY (a verdict plus the two
TGT sizes); it recovers no secret.

Verified against the installed module (container turboharness-runner-1):
  * `nxc smb -M nopac --options` -> "No options available" (no -o options to pass).
  * source /opt/nxc/.../nxc/modules/nopac.py emits, via context.log.highlight (so each line carries
    NetExec's `SMB <host> <port> <name>` prefix):
        TGT with PAC size <int>
        TGT without PAC size <int>
        VULNERABLE                     (only when the no-PAC TGT is the smaller one)
        Next step: https://github.com/Ridter/noPac

action_class is intrusive: it is the gate check for a DA-impersonation exploit and makes active
Kerberos requests against the DC, so scope and the autonomy ceiling gate it hard. Like the other tool
modules this is DATA, not free-form: every field is explicit and the runner execs the argument vector
with no shell. A held credential (any domain account) is revealed at run time, masked in every logged
command, and passed verbatim only to exec.
"""

from __future__ import annotations

import ipaddress
import re

from pydantic import BaseModel, ConfigDict, field_validator, model_validator
from .logins import sam

from ..policy.scope import ActionClass

# The gate check for a domain-admin-impersonation exploit; active Kerberos requests, not a read.
ACTION_CLASS = ActionClass.intrusive

_SAFE_ARG = re.compile(r"^[A-Za-z0-9_.,:/@=-]+$")  # structural args only, never the secret
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_FQDN = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$"
)
_USERNAME = re.compile(r"^[^@\s\\/:*?\"<>|\x00-\x1f]{1,256}(@[A-Za-z0-9_.-]{1,253})?$")
_LOOT_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_BLANK_LM = "aad3b435b51404eeaad3b435b51404ee"

# The module's own output lines (searched as substrings so NetExec's 4-column prefix is ignored).
_WITH_PAC = re.compile(r"TGT with PAC size (\d+)")
_WITHOUT_PAC = re.compile(r"TGT without PAC size (\d+)")
_VULNERABLE = re.compile(r"\bVULNERABLE\b")


class NopacRequest(BaseModel):
    """A runnable `nxc smb <dc_ip> -M nopac` check: the DC's IP address (`dc_ip`, never a hostname),
    the authenticating domain login, and one secret."""

    model_config = ConfigDict(extra="forbid")

    domain: str
    username: str
    dc_ip: str  # the DC's address: the policy target. An IP, so egress can be checked.
    # exactly one secret
    password: str | None = None
    nt_hash: str | None = None
    lm_hash: str | None = None
    aes_key: str | None = None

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

    @field_validator("dc_ip")
    @classmethod
    def _dc_ip(cls, value: str) -> str:
        value = value.strip()
        try:
            ipaddress.ip_address(value)
        except ValueError:
            raise ValueError("dc_ip must be an IP address so egress can be checked")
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

    @model_validator(mode="after")
    def _one_secret(self) -> NopacRequest:
        if sum([self.password is not None, self.nt_hash is not None, self.aes_key is not None]) != 1:
            raise ValueError("give exactly one of: password, nt_hash, aes_key")
        if self.lm_hash is not None and self.nt_hash is None:
            raise ValueError("lm_hash only pairs with nt_hash")
        return self

    def action_class(self) -> ActionClass:
        return ACTION_CLASS

    def _hashes(self) -> str:
        return f"{self.lm_hash or _BLANK_LM}:{self.nt_hash}"


class NopacSpec(BaseModel):
    """The persistable part: everything but the secret. The plan stores this and names a depot item
    (credential_id); the engine reveals the secret at run time and calls to_request()."""

    model_config = ConfigDict(extra="forbid")

    domain: str
    username: str
    dc_ip: str
    credential_id: str

    _domain = field_validator("domain")(NopacRequest._domain.__func__)
    _username = field_validator("username")(NopacRequest._username.__func__)
    _dc_ip = field_validator("dc_ip")(NopacRequest._dc_ip.__func__)

    @field_validator("credential_id")
    @classmethod
    def _credential(cls, value: str) -> str:
        value = value.strip()
        if not _LOOT_ID.match(value):
            raise ValueError("credential_id must be a depot loot id")
        return value

    def action_class(self) -> ActionClass:
        return ACTION_CLASS

    def to_request(self, **secret) -> NopacRequest:
        return NopacRequest(
            domain=self.domain, username=self.username, dc_ip=self.dc_ip, **secret,
        )


def build_argv(req: NopacRequest, *, mask: bool = False) -> list[str]:
    """The exact argument vector for the noPac check. mask=True stars the secret. The module takes no
    `-o` options (verified: "No options available"). The runner execs this with no shell."""
    stars = "********"
    argv = ["nxc", "smb", req.dc_ip, "-u", sam(req.username), "-d", req.domain]
    if req.password is not None:
        argv += ["-p", stars if mask else req.password]
    elif req.nt_hash is not None:
        argv += ["-H", stars if mask else req._hashes()]
    else:  # aes_key
        argv += ["--aesKey", stars if mask else req.aes_key]
    argv += ["-M", "nopac"]

    secret_values = {req.password, req.aes_key, req._hashes() if req.nt_hash else None, stars}
    for arg in argv:
        if arg in secret_values:
            continue
        if not _SAFE_ARG.match(arg):
            raise ValueError(f"refusing unsafe argument: {arg!r}")
    return argv


def render_command(req: NopacRequest) -> str:
    """Command line for the operator to run by hand, with the secret masked."""
    return " ".join(build_argv(req, mask=True))


def parse_nopac(text: str) -> dict:
    """Read the module's verdict out of stdout. Returns metadata only -- the module recovers no
    secret. ticket_saved is always False: this module checks, it does not weaponise.

    {vulnerable: bool, ticket_saved: False, tgt_with_pac: int|None, tgt_without_pac: int|None,
     detail: str}
    """
    with_pac: int | None = None
    without_pac: int | None = None
    vulnerable = False
    for line in text.splitlines():
        if (m := _WITH_PAC.search(line)):
            with_pac = int(m.group(1))
        elif (m := _WITHOUT_PAC.search(line)):
            without_pac = int(m.group(1))
        if _VULNERABLE.search(line):
            vulnerable = True

    if vulnerable:
        detail = "DC is vulnerable to noPac (CVE-2021-42278/42287); no-PAC TGT is smaller than with-PAC"
    elif with_pac is not None and without_pac is not None:
        detail = "DC is not vulnerable: the no-PAC TGT is not smaller than the with-PAC TGT"
    else:
        detail = "no verdict: the check did not return both TGT sizes (connection or auth problem)"

    return {
        "vulnerable": vulnerable,
        "ticket_saved": False,
        "tgt_with_pac": with_pac,
        "tgt_without_pac": without_pac,
        "detail": detail,
    }
