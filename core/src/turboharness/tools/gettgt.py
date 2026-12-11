"""Typed wrapper around impacket's `getTGT.py`: over-pass-the-hash, and pass-the-key.

Given an account's NT hash or AES key (or its password), ask the domain controller for a
ticket-granting ticket and save it as a credential cache (The Hacker Recipes,
`ad/movement/kerberos/pass-the/ptk`, and `pth`). It is how a key or a hash becomes a Kerberos login:
the tools that take a ticket (`remote_exec`, `secretsdump`, `read_files`, by ticket_id) then run
without an NTLM logon at all -- which matters where NTLM is refused, and it is the first step of a
noPac chain and of a pass-the-key.

The command is one line:

    getTGT.py [-hashes LMHASH:NTHASH | -aesKey <hex>] -dc-ip <dc> <domain>/<user>[:<password>]

THE RESULT IS THE SECRET. getTGT.py writes `<user>.ccache` into its working directory and prints
where. The runner's job reads that file and sends it to the core as base64 for the depot, exactly as
`ticketer` and `getST` do; the workspace is shredded when the job ends. This module never holds the
ticket: its parser returns only whether one was saved.

INTERFACES VERIFIED against Impacket v0.13.1 (`getTGT.py -h` and the example's source, read
2026-12-10). impacket's example logger writes to STDOUT, INFO lines "[*] ", errors "[-] ":
  success        "[*] Saving ticket in <user>.ccache"     (the file is written to the working directory)
  failures       "[-] <the KDC's or the tool's words>" (logging.critical), or the exception printed
                 with no bullet at all (print(str(e)) at the end of main): a KDC error, a pre-auth
                 failure, a host that cannot be reached
  auth           positional "[domain/]username[:password]"; -hashes LM:NT; -aesKey <hex>;
                 -dc-ip <address> (no name resolution needed)
`-service` and `-principalType` (a service ticket straight from an AS-REQ) are not offered: that is
`getST`'s ground. Not one of these lines has been compared with a real domain controller's.
"""

from __future__ import annotations

import ipaddress
import re

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

from ..policy.scope import ActionClass

# An authentication with something already held: the class of every other login that reads.
ACTION_CLASS = ActionClass.auth_traverse

BINARY = "getTGT.py"

_SAFE_ARG = re.compile(r"^[A-Za-z0-9_.,:/@=-]+$")   # structural args only
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_FQDN = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$"
)
_USERNAME = re.compile(r"^[^@\s\\/:*?\"<>|\x00-\x1f]{1,256}$")
_LOOT_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_BLANK_LM = "aad3b435b51404eeaad3b435b51404ee"
_STARS = "********"


class GetTgtRequest(BaseModel):
    """A runnable getTGT.py call: the account, the DC, and exactly one secret of that account
    (password, NT hash or AES key). The ticket it asks for never rides this model."""

    model_config = ConfigDict(extra="forbid")

    domain: str
    username: str
    dc_ip: str                 # -dc-ip: the policy target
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
            raise ValueError("username: sAMAccountName (a computer's with its $), no spaces or control characters")
        return value

    @field_validator("dc_ip")
    @classmethod
    def _dc_ip(cls, value: str) -> str:
        return str(ipaddress.ip_address(value.strip()))

    @field_validator("password")
    @classmethod
    def _password(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value or _CONTROL.search(value):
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
    def _one_secret(self) -> GetTgtRequest:
        if sum([self.password is not None, self.nt_hash is not None, self.aes_key is not None]) != 1:
            raise ValueError("give exactly one of: password, nt_hash, aes_key")
        if self.lm_hash is not None and self.nt_hash is None:
            raise ValueError("lm_hash only pairs with nt_hash")
        return self

    def action_class(self) -> ActionClass:
        return ACTION_CLASS

    def _hashes(self) -> str:
        return f"{self.lm_hash or _BLANK_LM}:{self.nt_hash}"

    def identity(self, *, mask: bool = False) -> str:
        """impacket's `[domain/]username[:password]` positional. getTGT.py has no password flag, so a
        password login rides here; mask stars it. Hash and AES-key logins leave it bare."""
        base = f"{self.domain}/{self.username}"
        if self.password is not None:
            return f"{base}:{_STARS if mask else self.password}"
        return base


class GetTgtSpec(BaseModel):
    """The persistable part: everything but the secret. Names a depot credential; the engine reveals
    it at run time and calls to_request()."""

    model_config = ConfigDict(extra="forbid")

    domain: str
    username: str
    dc_ip: str
    credential_id: str

    _domain = field_validator("domain")(GetTgtRequest._domain.__func__)
    _username = field_validator("username")(GetTgtRequest._username.__func__)
    _dc_ip = field_validator("dc_ip")(GetTgtRequest._dc_ip.__func__)

    @field_validator("credential_id")
    @classmethod
    def _credential(cls, value: str) -> str:
        value = value.strip()
        if not _LOOT_ID.match(value):
            raise ValueError("credential_id must be a depot loot id")
        return value

    def action_class(self) -> ActionClass:
        return ACTION_CLASS

    def to_request(self, **secret) -> GetTgtRequest:
        return GetTgtRequest(domain=self.domain, username=self.username, dc_ip=self.dc_ip, **secret)


def build_argv(req: GetTgtRequest, *, mask: bool = False) -> list[str]:
    """The exact argument vector for one getTGT.py run (the script is on the runner's PATH). The
    account's secret is starred when mask=True; nothing else in it is a secret."""
    identity = req.identity(mask=mask)
    argv = [identity, "-dc-ip", req.dc_ip]
    if req.nt_hash is not None:
        argv += ["-hashes", _STARS if mask else req._hashes()]
    elif req.aes_key is not None:
        argv += ["-aesKey", _STARS if mask else req.aes_key]
    exempt = {identity, _STARS, req._hashes() if req.nt_hash else None, req.username}
    exempt.discard(None)  # type: ignore[arg-type]
    for arg in argv:
        if arg not in exempt and not _SAFE_ARG.match(arg):
            raise ValueError(f"refusing unsafe argument: {arg!r}")
    return argv


def render_command(req: GetTgtRequest) -> str:
    """The command line for the operator to run by hand, with the account's secret masked."""
    return " ".join([BINARY, *build_argv(req, mask=True)])


# -- parsing -------------------------------------------------------------------------------------
_SAVED = re.compile(r"\[\*\]\s*Saving ticket in (?P<name>\S+\.ccache)")
_BULLETED = re.compile(r"^\s*\[-\]\s*(?P<msg>.+?)\s*$")


def parse_gettgt(stdout: str) -> dict:
    """Whether a credential cache was saved, and its file name. The cache is KEY MATERIAL and is
    never read here: the runner finds the file in its own workspace. On failure, the tool's words."""
    out: dict = {"saved": False, "ccache_name": None, "error": None}
    m = _SAVED.search(stdout)
    if m:
        out.update(saved=True, ccache_name=m.group("name"))
        return out
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    bullet = next((b.group("msg") for b in (_BULLETED.match(line) for line in reversed(lines)) if b), None)
    if bullet:
        out["error"] = bullet[:400]
    else:
        # the exception is printed with no bullet, after the version banner
        tail = [line for line in lines if not line.startswith("Impacket v")]
        out["error"] = (tail[-1][:400] if tail else "getTGT.py printed nothing")
    return out
