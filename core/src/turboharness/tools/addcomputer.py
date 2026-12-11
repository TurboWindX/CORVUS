"""Typed wrapper around impacket's `addcomputer.py`: create, or delete, a machine account.

Why this exists (The Hacker Recipes `ad/movement/kerberos/delegations/rbcd`, and the machine
account quota): by default (ms-DS-MachineAccountQuota = 10) any authenticated user may create up to
ten computer accounts. Such an account is what a resource-based constrained delegation needs on our
side: it is the account the victim computer is told to trust. It has a service principal name by
nature, where a plain user has none. It is also the first step of noPac.

Two operations, one per run:

  add      addcomputer.py [-computer-name NAME$] [-method SAMR|LDAPS]   identity   -> AD WRITE
  delete   addcomputer.py -delete -computer-name NAME$                  identity   -> AD WRITE

Both are directory WRITES that are not reverted in the run: `add` leaves an account in the domain on
purpose (the next plan needs it), and `delete` is how it is taken back out. The plan says so.

THE PASSWORD IS NEVER AN ARGUMENT. addcomputer.py generates a random one when `-computer-pass` is
omitted and prints it on its success line. This module always omits the flag, reads the password off
that line, and returns it as `computer_password` -- a SECRET that goes back to the core, where the
ingest stores it in the depot as the new account's login. Nothing is passed in, so nothing rides this
model: the request carries only the creating login and a name.

INTERFACES VERIFIED against Impacket v0.13.1 (`addcomputer.py -h` and the source of ADDCOMPUTER,
/opt/impacket/bin/addcomputer.py, read 2026-12-10). impacket's example logger writes to STDOUT, INFO
lines prefixed "[*] ", errors "[-] ":
  success, add      "[*] Successfully added machine account <NAME$> with password <pw>."
                    (both methods; SAMR: doSAMRAdd, LDAPS: run_ldaps)
  success, delete   "[*] Successfully deleted <NAME$>."
  name omitted      a random DESKTOP-[A-Z0-9]{8}; "-computer-name" metavar is "COMPUTER-NAME$"
  failures          "[-] User <u> machine quota exceeded!"  |  "[-] User <u> doesn't have right to
                    create a machine account!"  |  "[-] Account <NAME$> already exists! ..."  |
                    "[-] Account <NAME$> not found ..."  | an LDAP/SMB error line, or no bullet
                    at all when the exception was raised before any message was logged
  method            SAMR (over SMB, port 445; the default and what a Windows client does) or LDAPS
                    (port 636; needs a certificate trust the runner rarely has). SAMR by default.
  auth              positional "[domain/]username[:password]"; -hashes LM:NT; -aesKey <hex>;
                    -dc-ip <ip> (no name resolution needed)
Not one of these lines has been compared with a real domain controller's yet.
"""

from __future__ import annotations

import ipaddress
import re
from enum import Enum

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

from ..policy.scope import ActionClass

ACTION_CLASS = ActionClass.intrusive  # a directory write, either way

BINARY = "addcomputer.py"

_SAFE_ARG = re.compile(r"^[A-Za-z0-9_.,:/@=-]+$")  # structural args only; never the secret, never $-names
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_FQDN = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$"
)
_USERNAME = re.compile(r"^[^@\s\\/:*?\"<>|\x00-\x1f]{1,256}(@[A-Za-z0-9_.-]{1,253})?$")
_LOOT_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
# a machine account's name (letters, digits, -, _, up to 20 characters, then $). The tool's own
# generated names, DESKTOP-[A-Z0-9]{8}$, are 18: the 15-character limit is NetBIOS's, not the
# directory's, so the bound here is what the tool itself produces plus a little.
_COMPUTER = re.compile(r"^[A-Z0-9_-]{1,20}\$$")
_BLANK_LM = "aad3b435b51404eeaad3b435b51404ee"
_STARS = "********"


class Operation(str, Enum):
    add = "add"          # create a machine account (left in the domain; its password goes to the depot)
    delete = "delete"    # delete a machine account (how one is taken back out)


class Method(str, Enum):
    samr = "SAMR"
    ldaps = "LDAPS"


class AddComputerRequest(BaseModel):
    """A runnable addcomputer.py call: the creating login (exactly one secret), the DC, and either
    nothing (a name is generated) or the name of the account to delete. The new account's password is
    never here: the tool generates it and it comes back from the runner as a result."""

    model_config = ConfigDict(extra="forbid")

    operation: Operation
    domain: str
    username: str
    dc_ip: str                 # -dc-ip: the policy target
    computer_name: str | None = None  # add: optional (generated when left out); delete: required
    method: Method = Method.samr
    # exactly one secret (the login that creates, or deletes, the account)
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
        return str(ipaddress.ip_address(value.strip()))

    @field_validator("computer_name")
    @classmethod
    def _computer(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip().upper()
        if not value.endswith("$"):
            value += "$"  # a machine account's name ends in $; addcomputer.py does not add it
        if not _COMPUTER.match(value) or _CONTROL.search(value):
            raise ValueError("computer_name: a machine name of at most 20 characters, letters, digits, - and _ (the trailing $ is added)")
        return value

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
    def _coherent(self) -> AddComputerRequest:
        if sum([self.password is not None, self.nt_hash is not None, self.aes_key is not None]) != 1:
            raise ValueError("give exactly one of: password, nt_hash, aes_key")
        if self.lm_hash is not None and self.nt_hash is None:
            raise ValueError("lm_hash only pairs with nt_hash")
        if self.operation is Operation.delete and not self.computer_name:
            raise ValueError("delete needs computer_name: the machine account to delete")
        return self

    def action_class(self) -> ActionClass:
        return ACTION_CLASS

    def _hashes(self) -> str:
        return f"{self.lm_hash or _BLANK_LM}:{self.nt_hash}"

    def identity(self, *, mask: bool = False) -> str:
        """impacket's `[domain/]username[:password]` positional. addcomputer.py has no password flag,
        so a password login rides here; mask stars it. Hash and AES-key logins leave it bare."""
        base = f"{self.domain}/{self.username}"
        if self.password is not None:
            return f"{base}:{_STARS if mask else self.password}"
        return base


class AddComputerSpec(BaseModel):
    """The persistable part: everything but the secret. Names a depot credential; the engine reveals
    it at run time and calls to_request()."""

    model_config = ConfigDict(extra="forbid")

    operation: Operation
    domain: str
    username: str
    dc_ip: str
    credential_id: str
    computer_name: str | None = None
    method: Method = Method.samr

    _domain = field_validator("domain")(AddComputerRequest._domain.__func__)
    _username = field_validator("username")(AddComputerRequest._username.__func__)
    _dc_ip = field_validator("dc_ip")(AddComputerRequest._dc_ip.__func__)
    _computer = field_validator("computer_name")(AddComputerRequest._computer.__func__)

    @field_validator("credential_id")
    @classmethod
    def _credential(cls, value: str) -> str:
        value = value.strip()
        if not _LOOT_ID.match(value):
            raise ValueError("credential_id must be a depot loot id")
        return value

    def action_class(self) -> ActionClass:
        return ACTION_CLASS

    def to_request(self, **secret) -> AddComputerRequest:
        return AddComputerRequest(
            operation=self.operation, domain=self.domain, username=self.username, dc_ip=self.dc_ip,
            computer_name=self.computer_name, method=self.method, **secret,
        )


def build_argv(req: AddComputerRequest, *, mask: bool = False) -> list[str]:
    """The exact argument vector for addcomputer.py (the runner prepends nothing: the script is on
    the PATH). The new account's password is deliberately NOT passed: the tool generates one. The
    creating login's secret is starred when mask=True."""
    identity = req.identity(mask=mask)
    exempt: set[str] = {identity, _STARS, req._hashes() if req.nt_hash else None,  # type: ignore[arg-type]
                        req.username, req.computer_name}
    exempt.discard(None)  # type: ignore[arg-type]
    argv = [identity, "-dc-ip", req.dc_ip]
    if req.operation is Operation.delete:
        argv += ["-delete", "-computer-name", req.computer_name]  # type: ignore[list-item]
    else:
        if req.computer_name:
            argv += ["-computer-name", req.computer_name]
        argv += ["-method", req.method.value]
    if req.nt_hash is not None:
        argv += ["-hashes", _STARS if mask else req._hashes()]
    elif req.aes_key is not None:
        argv += ["-aesKey", _STARS if mask else req.aes_key]
    for arg in argv:
        if arg not in exempt and not _SAFE_ARG.match(arg):
            raise ValueError(f"refusing unsafe argument: {arg!r}")
    return argv


def render_command(req: AddComputerRequest) -> str:
    """The masked command line for the operator to run by hand."""
    return " ".join([BINARY, *build_argv(req, mask=True)])


def manual_delete_command(domain: str, username: str, dc_ip: str, computer_name: str) -> str:
    """The command that takes an account back out, with the login masked: what the plan carries so
    the way back is written down the moment the account exists."""
    return " ".join([BINARY, f"{domain}/{username}:********", "-dc-ip", dc_ip,
                     "-delete", "-computer-name", computer_name])


# -- parsing -------------------------------------------------------------------------------------
_INFO = r"(?:\[\*\]\s*)?"
_ADDED = re.compile(_INFO + r"Successfully added machine account (?P<name>\S+) with password (?P<pw>.+?)\.\s*$")
_DELETED = re.compile(_INFO + r"Successfully deleted (?P<name>\S+)\.")
_ERR = re.compile(r"^\s*\[-\]\s*(?P<msg>.+?)\s*$")
# what the tool says, and what it means for the run
_QUOTA = re.compile(r"machine quota exceeded", re.I)
_NO_RIGHT = re.compile(r"doesn't have right to", re.I)
_EXISTS = re.compile(r"already exists", re.I)
_NOT_FOUND = re.compile(r"not found", re.I)


def parse_add(stdout: str) -> dict:
    """What an add did. On success `computer` is the new account's name and `computer_password` its
    password -- KEY MATERIAL, returned for the depot and never for an artifact or a log. `error`
    carries the tool's own words otherwise."""
    out: dict = {"added": False, "computer": None, "computer_password": None, "error": None}
    m = _ADDED.search(stdout)
    if m:
        password = m.group("pw").strip()
        if password and _CONTROL.search(password) is None:
            out.update(added=True, computer=m.group("name"), computer_password=password)
            return out
    out["error"] = _error(stdout)
    return out


def parse_delete(stdout: str) -> dict:
    """What a delete did: `removed` on the tool's "Successfully deleted" line."""
    out: dict = {"removed": False, "computer": None, "error": None}
    m = _DELETED.search(stdout)
    if m:
        out.update(removed=True, computer=m.group("name"))
        return out
    out["error"] = _error(stdout)
    return out


def _error(stdout: str) -> str:
    bullet = next((e.group("msg") for e in (_ERR.match(line.strip()) for line in stdout.splitlines()) if e), None)
    if bullet:
        if _QUOTA.search(bullet):
            return bullet + " (the domain's machine account quota is used up or zero)"
        if _NO_RIGHT.search(bullet):
            return bullet + " (this account may not create computer accounts here)"
        if _EXISTS.search(bullet):
            return bullet + " (delete it first, or use another name)"
        if _NOT_FOUND.search(bullet):
            return bullet + " (the account is not there: it may be deleted already)"
        return bullet
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    return lines[-1][:300] if lines else "addcomputer.py printed nothing"


def change_record(req: AddComputerRequest, computer: str = "") -> dict:
    """The fields of a change record for the write: what was done, to which account, and the masked
    command that undoes it. Metadata only."""
    name = req.computer_name or computer
    return {
        "kind": "computer_account" if req.operation is Operation.add else "computer_account_deleted",
        "object": name,
        "value": req.username,
        "revert_hint": manual_delete_command(req.domain, req.username, req.dc_ip, name or "NAME$"),
    }
