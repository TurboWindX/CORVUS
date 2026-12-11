"""Typed wrapper around NetExec password spraying, with a structural lockout guard.

Password spraying (MITRE ATT&CK T1110.003) tries ONE candidate password against MANY accounts,
the inverse of brute force, to find password reuse or a weak org-wide default without tripping
per-account lockout. That last part is the danger: spray a password that is one bad attempt away
from an account's lockout threshold and you lock real users out. So this module is built
guard-first.

THE GUARD (hard gate, enforced in the runner, not here): before any spray the runner reads the
domain's account-lockout policy and refuses the whole job — spraying nothing — unless a single
attempt per account is provably within budget. The parsing and the budget rule live here
(parse_pass_pol, safe_to_spray); the runner calls them as a precondition that cannot be skipped.
A policy it cannot read is treated as unsafe: no proof of headroom, no spray.

Like the other tool modules this is DATA, not free-form: the request model is the allowlist,
every flag is a field, the runner execs the argument vector with no shell. The candidate password
is one secret, resolved from the depot at run time and masked in every logged command, exactly as
the Kerberoast login is. Classified `intrusive`: authenticating as other users is an active
credential attack, gated by scope, the autonomy ceiling, and operator approval on top of the guard.
"""

from __future__ import annotations

import ipaddress
import re
from enum import Enum

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

from ..policy.scope import ActionClass

# Authenticating as other users is an active credential attack, not a read.
ACTION_CLASS = ActionClass.intrusive

MAX_USERS = 20000  # a spray userlist is bounded; refuse an unbounded list
MAX_VALID = 20000

# A single spray run sends exactly one attempt per account. The guard permits it only when the
# lockout threshold leaves at least this many attempts of headroom beyond that one — so a pre-
# existing bad-password count on an account still does not tip it into lockout from this run.
# A threshold of 0 means lockout is disabled (unlimited attempts): always safe.
SPRAY_ATTEMPTS_PER_RUN = 1
LOCKOUT_SAFETY_MARGIN = 1  # require threshold >= attempts + margin, i.e. >= 2

_SAFE_ARG = re.compile(r"^[A-Za-z0-9_.,:/@=-]+$")  # structural args only, never the secret
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_FQDN = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$"
)
_LOOT_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SAM = re.compile(r"^[A-Za-z0-9._-]{1,64}\$?$")  # a sAMAccountName; strict, no domain, no spaces
_BLANK_LM = "aad3b435b51404eeaad3b435b51404ee"

# NetExec marks a working login with a green [+] and host\user:secret. The secret is the one we
# sprayed (already known), so only the account name is pulled out; the value is never parsed back.
_HIT = re.compile(r"\[\+\]\s+([^\\\s]+)\\([^\s:]{1,256}):", re.I)

# `nxc ... --pass-pol` prints the account-lockout policy. The threshold line is what the guard
# needs; NetExec renders a disabled threshold as "None".
_LOCKOUT = re.compile(r"Account\s+Lockout\s+Threshold\s*:\s*(\d+|None)", re.I)


class Protocol(str, Enum):
    smb = "smb"
    ldap = "ldap"


class SprayRequest(BaseModel):
    """A runnable spray: the DC, the protocol, the accounts to try, and exactly one secret
    (the candidate password or NT hash) to try against each."""

    model_config = ConfigDict(extra="forbid")

    domain: str
    domain_controller: str  # IP or hostname; the plan's policy target
    protocol: Protocol = Protocol.smb
    users: list[str]  # sAMAccountNames to spray the one candidate against
    # exactly one secret: the candidate sprayed against every account
    password: str | None = None
    nt_hash: str | None = None
    lm_hash: str | None = None

    @field_validator("domain")
    @classmethod
    def _domain(cls, value: str) -> str:
        value = value.strip().rstrip(".").lower()
        if not _FQDN.match(value) or "." not in value:
            raise ValueError("domain must be a fully qualified AD domain, e.g. corp.example")
        return value

    @field_validator("domain_controller")
    @classmethod
    def _dc(cls, value: str) -> str:
        value = value.strip()
        try:
            ipaddress.ip_address(value)
        except ValueError:
            if not _FQDN.match(value.rstrip(".")):
                raise ValueError("domain controller: an IP address or a hostname")
        return value

    @field_validator("users")
    @classmethod
    def _users(cls, value: list[str]) -> list[str]:
        out: list[str] = []
        seen: set[str] = set()
        for raw in value:
            name = raw.strip()
            if not _SAM.match(name):
                raise ValueError(f"not a sAMAccountName: {raw!r} (no domain, spaces or control characters)")
            key = name.lower()
            if key not in seen:
                seen.add(key)
                out.append(name)
        if not out:
            raise ValueError("spray needs at least one account")
        if len(out) > MAX_USERS:
            raise ValueError(f"too many accounts to spray at once (max {MAX_USERS})")
        return out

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

    @model_validator(mode="after")
    def _one_secret(self) -> SprayRequest:
        if sum([self.password is not None, self.nt_hash is not None]) != 1:
            raise ValueError("give exactly one of: password, nt_hash (the candidate to spray)")
        if self.lm_hash is not None and self.nt_hash is None:
            raise ValueError("lm_hash only pairs with nt_hash")
        return self

    def action_class(self) -> ActionClass:
        return ACTION_CLASS

    def _hashes(self) -> str:
        return f"{self.lm_hash or _BLANK_LM}:{self.nt_hash}"


class SpraySpec(BaseModel):
    """The persistable part of a spray: everything but the secret.

    The plan on disk and the evidence log never hold a credential, so the plan stores this and
    names a depot item (credential_id) for the candidate; the engine reveals it at run time and
    calls to_request(). domain_controller is the plan's policy target (scope + egress check it).
    """

    model_config = ConfigDict(extra="forbid")

    domain: str
    domain_controller: str
    protocol: Protocol = Protocol.smb
    users: list[str]
    credential_id: str  # depot item holding the candidate password or NT hash

    _domain = field_validator("domain")(SprayRequest._domain.__func__)
    _dc = field_validator("domain_controller")(SprayRequest._dc.__func__)
    _users = field_validator("users")(SprayRequest._users.__func__)

    @field_validator("credential_id")
    @classmethod
    def _credential(cls, value: str) -> str:
        value = value.strip()
        if not _LOOT_ID.match(value):
            raise ValueError("credential_id must be a depot loot id")
        return value

    def action_class(self) -> ActionClass:
        return ACTION_CLASS

    def to_request(self, **secret) -> SprayRequest:
        return SprayRequest(
            domain=self.domain,
            domain_controller=self.domain_controller,
            protocol=self.protocol,
            users=list(self.users),
            **secret,
        )


def passpol_argv(req: SprayRequest) -> list[str]:
    """The argument vector the guard runs FIRST: read the lockout policy over an anonymous
    session. No secret is involved (a null `-u '' -p ''` bind), so nothing is masked. If this
    returns nothing parseable, the runner refuses to spray."""
    argv = ["nxc", req.protocol.value, req.domain_controller, "-u", "", "-p", "", "-d", req.domain, "--pass-pol"]
    for arg in argv:
        if arg == "":
            continue  # the empty null-session user/password
        if not _SAFE_ARG.match(arg):
            raise ValueError(f"refusing unsafe argument: {arg!r}")
    return argv


def build_argv(req: SprayRequest, *, userfile: str, mask: bool = False) -> list[str]:
    """The exact argument vector for the spray itself. mask=True stars the candidate secret.

    userfile: a file the runner writes with one account per line (the request's validated users).
    One candidate password/hash is tried against each, and --continue-on-success keeps going past
    the first hit so the whole list is covered. The runner execs this list (no shell).
    """
    stars = "********"
    argv = ["nxc", req.protocol.value, req.domain_controller, "-u", userfile, "-d", req.domain]
    if req.password is not None:
        argv += ["-p", stars if mask else req.password]
    else:
        argv += ["-H", stars if mask else req._hashes()]
    argv += ["--continue-on-success"]

    # The userfile is a path the runner itself wrote (not caller input), so it is exempt from the
    # structural-arg check along with the secret; everything else must be plain, safe characters.
    exempt = {req.password, req._hashes() if req.nt_hash else None, stars, userfile}
    for arg in argv:
        if arg in exempt:
            continue
        if not _SAFE_ARG.match(arg):
            raise ValueError(f"refusing unsafe argument: {arg!r}")
    return argv


def render_command(req: SprayRequest) -> str:
    """Command line for the operator, with the candidate masked. Shows a placeholder userfile;
    the runner substitutes the real written path."""
    return " ".join(build_argv(req, userfile="users.txt", mask=True))


def parse_pass_pol(text: str) -> int | None:
    """The lockout threshold from `--pass-pol` output: an int (0 == lockout disabled), or None
    when no threshold line is present (policy unreadable — the guard treats that as unsafe)."""
    match = _LOCKOUT.search(text)
    if not match:
        return None
    token = match.group(1)
    return 0 if token.lower() == "none" else int(token)


def safe_to_spray(threshold: int | None) -> tuple[bool, str]:
    """The guard's budget rule. Returns (ok, reason). A single spray run is one attempt per
    account; it is safe only when lockout is disabled, or the threshold leaves headroom beyond
    that one attempt (>= attempts + margin). An unreadable policy (None) is never safe.

    KNOWN LIMITATION (guard robustness, tracked for a hardening pass): this proves the DOMAIN
    threshold leaves room for one attempt, assuming every target account is at badPwdCount 0. An
    account ALREADY near its limit (threshold-1, from a prior spray, a user's own typos, or
    another tool) can still be locked by this run's one attempt while this rule reports "safe".
    Safe for fresh lab accounts; against a live client the robust form reads each account's
    badPwdCount (LDAP) and sprays only those with badPwdCount + attempts < threshold, skipping the
    near-limit ones. This per-run budget then stays as the floor beneath that per-account check."""
    if threshold is None:
        return False, "could not read the account-lockout policy; refusing to spray without proof of headroom"
    if threshold == 0:
        return True, "lockout disabled (threshold 0): unlimited attempts, spray is safe"
    need = SPRAY_ATTEMPTS_PER_RUN + LOCKOUT_SAFETY_MARGIN
    if threshold >= need:
        return True, f"lockout threshold {threshold} >= {need}: one attempt per account is within budget"
    return False, (
        f"lockout threshold {threshold} is below the safe budget of {need} "
        f"({SPRAY_ATTEMPTS_PER_RUN} attempt + {LOCKOUT_SAFETY_MARGIN} margin); refusing to spray"
    )


def parse_spray(text: str) -> list[str]:
    """Pull the accounts that authenticated out of a spray: the sAMAccountName from each [+] hit.

    Only the account name is returned; the password is the one we sprayed (already known) and is
    never read back out of the output. Strict account filtering keeps a crafted line from
    smuggling anything through."""
    out: list[str] = []
    seen: set[str] = set()
    for line in text.splitlines():
        match = _HIT.search(line)
        if not match:
            continue
        account = match.group(2)
        if account.endswith("$"):  # a machine account, not a user we sprayed
            continue
        if not _SAM.match(account):
            continue
        key = account.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(account)
        if len(out) >= MAX_VALID:
            break
    return out
