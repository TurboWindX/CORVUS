"""Typed wrapper around Certipy's `account` command: read an account's naming attributes over LDAP,
create a computer account with a chosen DNS name and SPNs, or change those of an account the login
may write to (its SPNs, its DNS name, its sAMAccountName).

Why this exists: two routes need an edit on an account that no other tool here makes.
  * noPac (CVE-2021-42278 + CVE-2021-42287): a computer account the login owns is stripped of its
    SPNs and renamed to a domain controller's name (without the `$`), a TGT is asked for under that
    name, the account is renamed back at once, and S4U2self with that TGT mints a service ticket for
    an administrator. The rename back is not optional: while it lasts the directory has an object
    that answers to the controller's name.
  * Certifried (CVE-2022-26923): a computer account created with a dNSHostName equal to the DC's,
    so that a certificate asked on the Machine template is issued as the controller.
Everything here was read off the installed certipy-ad 5.1.0 (`certipy account --help` and
/opt/certipy/lib/python3.13/site-packages/certipy/commands/account.py, lib/formatting.py,
lib/ldap.py, read 2026-12-10), not from a recipe and not from memory.

ACTIONS (the allowlist; the caller picks one, never a flag):
  read     certipy account read   -user <name>                    names, SPNs, DNS name, SID  READ
  create   certipy account create -user <pc>$ -pass <pw> [-dns D] [-spns a,b]             WRITE
  update   certipy account update -user <name> [-spns a,b | ''] [-dns D | ''] [-sam NAME] WRITE
An empty value deletes the attribute: `-spns ''` removes every SPN of the account, `-dns ''` its
DNS name. `create` is not offered with `-sam` (the tool asks a question there, and the runner has
no one to answer), and `account delete` is not offered at all (it asks one too): `addcomputer`
creates and deletes machine accounts without a question.

The account command talks LDAPS to the domain controller by default (ldap_scheme ldaps, port 636);
`ldap_scheme=ldap` is the plain 389. `dc_ip` is the policy target.

HYGIENE: on `create` the runner makes the new account's password itself and it is never on a plan:
it goes into the argv (masked as stars in every logged command) and comes back inside the job
result for the depot, as addcomputer's does. certipy prints that password in plain text when it
creates an account; parse_account takes it from that line and nothing else of the line survives.
On `read` the result is the directory's naming metadata (names, a SID, a distinguished name, SPNs);
on `update` the names of the attributes changed and what they held before. The login (password, NT
hash, AES key, or a Kerberos ticket) is revealed from the depot at run time and starred in every
masked command. No target text reaches the evidence log beyond that.

INTERFACES VERIFIED off the installed certipy (source lines named above). Every line it prints
starts with a bullet (`[*]` information, `[-]` error) or is an attribute of a block printed by
lib/formatting.py: the key indented two spaces and padded to 40 characters, then `: `, then the
value; the second and later items of a list stand on lines of their own, indented 42 spaces.
  read    "[*] Reading attributes for 'X$':" then the attributes it found (cn, distinguishedName,
          name, objectSid, sAMAccountName, dNSHostName, servicePrincipalName, userPrincipalName,
          userAccountControl, whenCreated, whenChanged); "[-] Could not find user 'X'"
  create  "[*] Creating new account:" and the attributes, then "[*] Successfully created account
          'X$' with password 'P'" | "[-] User 'x' already exists. If you want to update the user,
          specify the 'update' action" | "[-] User 'u' doesn't have the right to create a machine
          account" | "[-] Machine account quota exceeded for 'u'" | "[-] Received error: (...) ..."
  update  "[*] Updating user 'X$':" and the changes (a deleted attribute is shown as *DELETED*),
          then "[*] Successfully updated 'X$'" | "[-] User 'u' doesn't have permission to update
          these attributes on 'X$'" | "[-] Received error: ..." ; "[!] No changes specified"
  flags   -u username@domain, -p, -hashes [lmhash:]nthash, -aes, -k -no-pass, -dc-ip, -timeout,
          -ldap-scheme, -user, -dns, -spns, -sam, -pass.
A failed action exits 1 and prints its error to stdout. None of this has been compared with a real
domain controller's output.
"""

from __future__ import annotations

import base64
import ipaddress
import re
from enum import Enum

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

from ..policy.scope import ActionClass

_SAFE_ARG = re.compile(r"^[A-Za-z0-9_.,:/@=-]+$")   # structural args only; never the secret
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_FQDN = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$"
)
_USERNAME = re.compile(r"^[^@\s\\/:*?\"<>|\x00-\x1f]{1,256}$")
_LOOT_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
# an account's sAMAccountName: a user's, or a computer's with its trailing $
_ACCOUNT = re.compile(r"^[A-Za-z0-9_.-]{1,64}\$?$")
# a new sAMAccountName: a computer's with the $, or a plain name (noPac's rename to a controller's)
_SAM = re.compile(r"^[A-Za-z0-9_-]{1,20}\$?$")
# one service principal name: service class, a slash, a host name (a port is allowed)
_SPN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,58}/[A-Za-z0-9_.-]{1,253}(:\d{1,5})?$")
_BLANK_LM = "aad3b435b51404eeaad3b435b51404ee"
_STARS = "********"
MAX_SPNS = 100


class Action(str, Enum):
    read = "read"        # an account's naming attributes
    create = "create"    # a computer account (a write that stays until it is deleted)
    update = "update"    # an account's SPNs, DNS name or sAMAccountName (a write that stays)


READS = (Action.read,)
# the attributes of `read` the parser keeps, and the names they get in the result
_ATTRS = {
    "sAMAccountName": "sam", "dNSHostName": "dns", "userPrincipalName": "upn", "objectSid": "sid",
    "distinguishedName": "dn", "cn": "cn", "userAccountControl": "uac", "whenCreated": "created",
    "whenChanged": "changed", "name": "name", "servicePrincipalName": "spns",
}


class AccountRequest(BaseModel):
    """A runnable `certipy account` call: the DC, the login (exactly one secret), the action, the
    account and what to set. A new account's password is never on a plan: the runner makes it."""

    model_config = ConfigDict(extra="forbid")

    action: Action
    dc_ip: str                   # -dc-ip: the domain controller's address, the policy target
    username: str                # the login's name
    domain: str                  # the login's domain
    user: str                    # -user: the account read, created or changed
    dns: str | None = None       # -dns: "" deletes the attribute (update)
    spns: list[str] | None = None  # -spns: [] deletes every SPN (update)
    sam: str | None = None       # -sam: the new sAMAccountName (update)
    ldap_scheme: str = "ldaps"   # ldaps (636) or ldap (389)
    computer_password: str | None = None   # create only, made by the runner; masked everywhere
    # exactly one secret (the login)
    password: str | None = None
    nt_hash: str | None = None
    lm_hash: str | None = None
    aes_key: str | None = None
    use_ccache: bool = False
    ccache_b64: str | None = None  # the ticket the engine revealed (with use_ccache)

    @field_validator("dc_ip")
    @classmethod
    def _dc(cls, value: str) -> str:
        return str(ipaddress.ip_address(value.strip()))

    @field_validator("ccache_b64")
    @classmethod
    def _ccache(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            raw = base64.b64decode(value, validate=True)
        except (ValueError, TypeError):
            raise ValueError("ccache_b64: a Kerberos credential cache, base64")
        if not raw.startswith(b"\x05\x04"):
            raise ValueError("ccache_b64: not a Kerberos credential cache (it does not begin with 05 04)")
        return value

    @field_validator("username")
    @classmethod
    def _username(cls, value: str) -> str:
        value = value.strip()
        if not _USERNAME.match(value):
            raise ValueError("username: the login's name, no spaces or control characters")
        return value

    @field_validator("domain")
    @classmethod
    def _domain(cls, value: str) -> str:
        value = value.strip().rstrip(".").lower()
        if not _FQDN.match(value) or "." not in value:
            raise ValueError("domain must be a fully qualified AD domain, e.g. corp.example")
        return value

    @field_validator("user")
    @classmethod
    def _user(cls, value: str) -> str:
        value = value.strip()
        if not _ACCOUNT.match(value):
            raise ValueError("user: an account's sAMAccountName (a computer's ends with $)")
        return value

    @field_validator("dns")
    @classmethod
    def _dns(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip().rstrip(".").lower()
        if value and not _FQDN.match(value):
            raise ValueError("dns: a fully qualified host name, or an empty string to delete it")
        return value

    @field_validator("spns")
    @classmethod
    def _spns(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        value = [v.strip() for v in value]
        if len(value) > MAX_SPNS or any(v and not _SPN.match(v) for v in value):
            raise ValueError("spns: service principal names such as HOST/pc01.corp.example (at most 100)")
        return value

    @field_validator("sam")
    @classmethod
    def _sam(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not _SAM.match(value):
            raise ValueError("sam: the new sAMAccountName (a computer's ends with $)")
        return value

    @field_validator("ldap_scheme")
    @classmethod
    def _scheme(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in ("ldaps", "ldap"):
            raise ValueError("ldap_scheme: ldaps or ldap")
        return value

    @field_validator("computer_password")
    @classmethod
    def _machine_secret(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value or _CONTROL.search(value) or "'" in value or len(value) > 128:
            raise ValueError("computer_password must be set, without control characters or quotes")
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
    def _coherent(self) -> AccountRequest:
        if sum([self.password is not None, self.nt_hash is not None, self.aes_key is not None,
                self.use_ccache]) != 1:
            raise ValueError("give exactly one of: password, nt_hash, aes_key, use_ccache (Kerberos ccache)")
        if self.lm_hash is not None and self.nt_hash is None:
            raise ValueError("lm_hash only pairs with nt_hash")
        if self.use_ccache != (self.ccache_b64 is not None):
            raise ValueError("use_ccache and ccache_b64 go together: the ticket is the login")
        if self.action is Action.read and (self.dns is not None or self.spns is not None or self.sam is not None):
            raise ValueError("read takes no attribute to set")
        if self.action is Action.create:
            if not self.user.endswith("$"):
                raise ValueError("create needs a computer's name: it ends with $")
            if self.sam is not None:
                raise ValueError("create takes dns and spns, not sam (the tool asks a question there)")
        if self.action is Action.update:
            if self.computer_password:
                raise ValueError("computer_password only applies to create")
            if self.dns is None and self.spns is None and self.sam is None:
                raise ValueError("update needs at least one of: spns, dns, sam")
            if self.sam and self.sam == self.user:
                raise ValueError("sam is the account's name already")
        if self.action is not Action.create and self.computer_password:
            raise ValueError("computer_password only applies to create")
        return self

    def action_class(self) -> ActionClass:
        if self.action in READS:
            return ActionClass.auth_traverse
        return ActionClass.intrusive   # a write on the directory that stays

    def _hashes(self) -> str:
        return f"{self.lm_hash or _BLANK_LM}:{self.nt_hash}"


class AccountSpec(BaseModel):
    """The persistable part: everything but the secrets. Names a depot credential (or a ticket with
    ticket_id); the engine reveals it at run time and calls to_request()."""

    model_config = ConfigDict(extra="forbid")

    action: Action
    dc_ip: str
    username: str
    domain: str
    user: str
    dns: str | None = None
    spns: list[str] | None = None
    sam: str | None = None
    ldap_scheme: str = "ldaps"
    credential_id: str              # a depot item: password, NT hash, AES key or a ticket

    _dc = field_validator("dc_ip")(AccountRequest._dc.__func__)
    _username = field_validator("username")(AccountRequest._username.__func__)
    _domain = field_validator("domain")(AccountRequest._domain.__func__)
    _user = field_validator("user")(AccountRequest._user.__func__)
    _dns = field_validator("dns")(AccountRequest._dns.__func__)
    _spns = field_validator("spns")(AccountRequest._spns.__func__)
    _sam = field_validator("sam")(AccountRequest._sam.__func__)
    _scheme = field_validator("ldap_scheme")(AccountRequest._scheme.__func__)

    @field_validator("credential_id")
    @classmethod
    def _credential(cls, value: str) -> str:
        value = value.strip()
        if not _LOOT_ID.match(value):
            raise ValueError("credential_id must be a depot loot id")
        return value

    def action_class(self) -> ActionClass:
        """The class of the action, judged by the request's own rule (a stand-in secret)."""
        return self.to_request(password="stand-in").action_class()

    def to_request(self, **secret) -> AccountRequest:
        if "ccache_b64" in secret:
            secret = {"use_ccache": True, **secret}  # the engine revealed a ticket
        return AccountRequest(
            action=self.action, dc_ip=self.dc_ip, username=self.username, domain=self.domain,
            user=self.user, dns=self.dns, spns=None if self.spns is None else list(self.spns),
            sam=self.sam, ldap_scheme=self.ldap_scheme, **secret,
        )


def build_argv(req: AccountRequest, *, mask: bool = False) -> list[str]:
    """The exact argument vector for one `certipy account` run. mask=True stars the login's secret
    and the new account's password. The runner execs this list (no shell)."""
    stars = _STARS if mask else ""
    argv = ["certipy", "account", req.action.value,
            "-u", req.username if "@" in req.username else f"{req.username}@{req.domain}",
            "-dc-ip", req.dc_ip, "-timeout", "5", "-user", req.user]
    if req.ldap_scheme != "ldaps":
        argv += ["-ldap-scheme", req.ldap_scheme]
    if req.action is Action.create:
        if mask:
            argv += ["-pass", _STARS]     # a plan's preview: the password does not exist yet
        else:
            if not req.computer_password:
                raise ValueError("create needs computer_password: the runner makes it before the run")
            argv += ["-pass", req.computer_password]
        if req.dns:
            argv += ["-dns", req.dns]
        if req.spns:
            argv += ["-spns", ",".join(req.spns)]
    elif req.action is Action.update:
        if req.spns is not None:
            argv += ["-spns", ",".join(req.spns)]   # '' asks the tool to delete every SPN
        if req.dns is not None:
            argv += ["-dns", req.dns]               # '' deletes the attribute
        if req.sam:
            argv += ["-sam", req.sam]
    if req.password is not None:
        argv += ["-p", _STARS if mask else req.password]
    elif req.nt_hash is not None:
        argv += ["-hashes", _STARS if mask else req._hashes()]
    elif req.aes_key is not None:
        argv += ["-aes", _STARS if mask else req.aes_key]
    else:  # use_ccache
        argv += ["-k", "-no-pass"]
    # Guard structural args. Each secret and each option value has its own validator, and each is
    # passed to exec as a single element.
    exempt = {req.password, req.aes_key, req._hashes() if req.nt_hash else None, req.ccache_b64,
              _STARS, "", req.computer_password, req.username, req.domain, req.user, req.dns, req.sam}
    exempt |= {",".join(req.spns)} if req.spns else set()
    exempt.discard(None)  # type: ignore[arg-type]
    for arg in argv:
        if arg in exempt:
            continue
        if not _SAFE_ARG.match(arg):
            raise ValueError(f"refusing unsafe argument: {arg!r}")
    return argv


def render_command(req: AccountRequest) -> str:
    """Command line for the operator to run by hand, with the secrets masked."""
    return " ".join(build_argv(req, mask=True))


def revert_command(req: AccountRequest, before: dict) -> str:
    """The command that puts an account back as `read` found it (its SPNs, DNS name and name), with
    the login masked: what the plan carries so the way back is written down the moment it changed.
    Empty when there is nothing to put back."""
    if req.action is not Action.update:
        return ""
    # only what the account was known to hold goes back: an attribute the read did not return
    # cannot be restored, and clearing it again is not putting it back
    dns = before.get("dns") or "" if (req.dns is not None and "dns" in before) else None
    spns = list(before["spns"]) if (req.spns is not None and "spns" in before) else None
    sam = (before.get("sam") or "") or None if (req.sam and before.get("sam")) else None
    if dns is None and spns is None and not sam:
        return ""
    back = AccountRequest(
        action=Action.update, dc_ip=req.dc_ip, username=req.username, domain=req.domain,
        user=req.sam or req.user, dns=dns, spns=spns, sam=sam, ldap_scheme=req.ldap_scheme,
        password="********")
    return render_command(back)


# -- parsing -------------------------------------------------------------------------------------
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_BULLET = re.compile(r"^\s*\[(?P<mark>[*+!-])\]\s*(?P<msg>.+?)\s*$")
# an attribute line of certipy's blocks: two spaces, the key, spaces padding it to 40 characters,
# ": ", then the value
_KEY = re.compile(r"^  (?P<key>[A-Za-z][A-Za-z0-9_]*) {2,}: (?P<value>.*)$")
# a list's second and later items: indented past the key column, nothing before the value
_MORE = re.compile(r"^\s{42,}(?P<value>\S.*)$")
_READING = re.compile(r"^Reading attributes for '(?P<who>.+)':$")
_UPDATING = re.compile(r"^Updating user '(?P<who>.+)':$")
_CREATING = re.compile(r"^Creating new account:$")
_CREATED = re.compile(r"^Successfully created account '(?P<who>.+?)' with password '(?P<pw>[^']*)'\s*$")
_UPDATED = re.compile(r"^Successfully updated '(?P<who>.+?)'\s*$")
_DELETED_MARK = "*DELETED*"
_VALUE_CAP = 1024


def _lines(stdout: str) -> list[tuple[str, str, str]]:
    """Every line as (kind, text, rest): ("bullet", mark, message) or ("attr", key, value) or
    ("more", "", value) or ("other", line, ""). ANSI stripped."""
    out = []
    for raw in _ANSI.sub("", stdout).splitlines():
        line = raw.rstrip()
        m = _BULLET.match(line)
        if m:
            out.append(("bullet", m.group("mark"), m.group("msg")))
            continue
        m = _KEY.match(line)
        if m and not line.startswith("   "):
            out.append(("attr", m.group("key"), m.group("value").strip()))
            continue
        m = _MORE.match(line)
        if m:
            out.append(("more", "", m.group("value").strip()))
            continue
        out.append(("other", line.strip(), ""))
    return out


def _clean(value: str) -> str:
    """One value as the directory gave it, bounded and without control characters."""
    value = value.strip().strip("\"'")
    if value.startswith("[") and value.endswith("]"):        # a list of one, as Python prints it
        value = value[1:-1].strip().strip("\"'")
    value = _CONTROL.sub("", value)[:_VALUE_CAP]
    return value


def _error(parsed: list[tuple[str, str, str]]) -> str:
    for kind, mark, text in reversed(parsed):
        if kind == "bullet" and mark == "-":
            return text[:400]
    for kind, mark, text in reversed(parsed):
        if kind == "bullet" and mark == "!" and text:
            return text[:400]
    return ""


def _attributes(parsed: list[tuple[str, str, str]], start) -> dict:
    """The attribute block that follows a line matching `start`: raw keys to values (a list for
    every value)."""
    attrs: dict[str, list[str]] = {}
    inside = False
    for kind, a, b in parsed:
        if kind == "bullet":
            inside = bool(start.match(b)) if start else False
            continue
        if not inside:
            continue
        if kind == "attr":
            attrs.setdefault(a, [])
            if b:
                attrs[a].append(b)
        elif kind == "more" and attrs:
            attrs[next(reversed(attrs))].append(b)
    return attrs


def _read_result(attrs: dict) -> dict:
    out: dict = {"action": "read", "found": False, "sam": "", "dns": "", "upn": "", "sid": "",
                 "dn": "", "cn": "", "name": "", "created": "", "changed": "", "uac": None,
                 "spns": [], "error": None}
    if not attrs:
        return out
    out["found"] = True
    for key, name in _ATTRS.items():
        values = attrs.get(key) or []
        if not values:
            continue
        if name == "spns":
            out["spns"] = [_clean(v) for v in values[:MAX_SPNS] if _clean(v)]
        elif name == "uac":
            try:
                out["uac"] = int(_clean(values[0]), 0)
            except ValueError:
                out["uac"] = None
        else:
            out[name] = _clean(values[0])
    return out


def _before_of(read: dict) -> dict:
    """What `update` needs to know about the account as it was: its three naming attributes."""
    return {"sam": read.get("sam", ""), "dns": read.get("dns", ""), "spns": list(read.get("spns") or [])}


def parse_read(stdout: str) -> dict:
    """What `account read` showed. Metadata only."""
    parsed = _lines(stdout)
    out = _read_result(_attributes(parsed, _READING))
    if not out["found"]:
        out["error"] = _error(parsed) or "certipy printed no attributes"
    return out


def parse_create(stdout: str) -> dict:
    """What `account create` did. On success `computer_password` is the new account's password --
    KEY MATERIAL, returned for the depot and never for an artifact or a log."""
    out: dict = {"action": "create", "created": False, "account": "", "computer_password": None,
                 "dns": "", "spns": [], "error": None}
    parsed = _lines(stdout)
    for kind, mark, text in parsed:
        if kind == "bullet" and mark == "*" and (m := _CREATED.match(text)):
            password = m.group("pw")
            if password and _CONTROL.search(password) is None:
                attrs = _attributes(parsed, _CREATING)
                out.update(created=True, account=_clean(m.group("who")), computer_password=password)
                out["dns"] = _clean((attrs.get("dnsHostName") or [""])[0])
                out["spns"] = [_clean(v) for v in (attrs.get("servicePrincipalName") or [])[:MAX_SPNS]]
                return out
    out["error"] = _error(parsed) or "certipy printed no success line"
    return out


def parse_update(stdout: str) -> dict:
    """What `account update` changed: the attribute names, and for each whether it was deleted or
    replaced. Metadata only."""
    out: dict = {"action": "update", "updated": False, "account": "", "cleared": [], "set": [],
                 "error": None}
    parsed = _lines(stdout)
    attrs = _attributes(parsed, _UPDATING)
    for key, values in attrs.items():
        if _DELETED_MARK in values or not values:
            out["cleared"].append(key)
        else:
            out["set"].append(key)
    for kind, mark, text in parsed:
        if kind == "bullet" and mark == "*" and (m := _UPDATED.match(text)):
            out.update(updated=True, account=_clean(m.group("who")))
            return out
    out["cleared"], out["set"] = [], []
    out["error"] = _error(parsed) or "certipy printed no success line"
    return out


def parse_account(req: AccountRequest, stdout: str) -> dict:
    """What one run did, for the action it was."""
    if req.action is Action.create:
        return parse_create(stdout)
    if req.action is Action.update:
        return parse_update(stdout)
    return parse_read(stdout)
