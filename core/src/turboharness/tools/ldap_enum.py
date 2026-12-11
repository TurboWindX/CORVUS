"""Authenticated LDAP recon with NetExec (`nxc ldap -M <module>`): the read-only directory
enumeration tier of The Hacker Recipes' ad/recon, builtins and read-LAPS/read-gMSA tactics.

Given one domain credential, this runs a SINGLE NetExec `ldap` module against the DC to read a
specific slice of the directory: object DACLs (daclread), LAPS passwords the account may read
(laps), the passwords and AES keys of group managed service accounts the account may read (gmsa,
a base flag of the protocol, not a -M module), the MachineAccountQuota and who holds
SeMachineAccountPrivilege (maq), AD sites/subnets
(subnets), a user's group memberships (groupmembership), user descriptions that often hide
passwords (get-desc-users / user-desc), the caller's own or another principal's attributes
(whoami), and the Key Credentials on an object (shadow-creds, LIST only -- the add/remove/clear
writes are NOT exposed here). Every one of these is an authenticated READ of the directory; none
writes. So the action class is auth_traverse, the same as `certipy find` or a DC-only SharpHound
collection.

Like certipy.py and netexec.py this is DATA, not free-form: the request model is the allowlist.
The caller picks a module from a fixed enum -- never an arbitrary `-M` name -- and supplies a
handful of validated parameters (a target sAMAccountName, a filter, a daclread right). The runner
execs the argument vector with no shell. The login secret (password, NT hash or AES key) is
resolved from the depot at run time, masked in every logged or rendered command, and passed
verbatim only to exec. `shadow-creds` is pinned to ACTION=list and `daclread` to ACTION=read, so
no module here can write to the directory even if its upstream supports it.

HYGIENE: three modules surface SECRET values -- `laps` recovers cleartext LAPS passwords, `gmsa`
recovers the NT hash and AES keys of managed service accounts, and the
description modules read fields that "may contain password". The parsers RETURN those values under
`secrets` (for the runner -> depot path the engine wires), kept strictly apart from the loggable
`metadata` (counts, account names, SIDs, device IDs, the MAQ value, sites/subnets, group names).
build_argv(mask=True)/render_command() never expose the login secret, and the recovered values
are never placed on the argument vector.

INTERFACES VERIFIED against the installed NetExec (container turboharness-runner-1):
  base flags  (`nxc ldap --help`): positional target = the DC; -u <user>; -d <domain>;
              -p/-H/--aesKey/(-k --use-kcache) for the secret; --kdcHost <fqdn>; -M <module>;
              -o KEY=VALUE [KEY=VALUE ...]. `-H` takes an NTLM hash (NT or LM:NT).
  module set  (`nxc ldap -L`): daclread, laps, maq, subnets, groupmembership, get-desc-users,
              user-desc, whoami, shadow-creds all present. (`enum_trusts` / `group-mem` are marked
              [REMOVED] in this build, so trust enumeration is intentionally NOT offered here.)
  options     (`nxc ldap -M <m> --options`): daclread {TARGET,TARGET_DN,PRINCIPAL,ACTION,ACE_TYPE,
              RIGHTS,RIGHTS_GUID}; laps {COMPUTER}; maq {}; subnets {SHOWSERVERS}; groupmembership
              {USER}; get-desc-users {FILTER,...}; user-desc {DESC_FILTER,USER_FILTER,...}; whoami
              {USER}; shadow-creds {TARGET,ACTION,DEVICE_ID,JSONFILE}.
  gmsa        (`nxc ldap --gmsa`, protocols/ldap.py gmsa(), read 2026-12-10): for each object of
              class msDS-GroupManagedServiceAccount, one line "Account:<sam padded to 20> NTLM:
              <rc4 or '<no read permissions>' padded to 36> PrincipalsAllowedToReadPassword:
              <python list of sAMAccountNames, or one name, or []>", then, when the password was
              read, "Account:<sam> aes128-cts-hmac-sha1-96: <32 hex>" and the aes256 one (64 hex).
              A domain without such accounts prints only "Getting GMSA Passwords".
  output      (module sources under .../nxc/modules/, + logger.py line format): every console line
              is "<col1> <host> <port> <hostname> <message>" (col1 is the module name, or LDAP for
              the protocol banner), so the parsers peel that 4-column prefix off, then match the
              module's own highlight/success lines:
                laps            : "Computer:<sam> User:<user> Password:<pw>"   (pw = SECRET)
                maq             : "MachineAccountQuota: <n>"  + "\t - <dn>" containers
                subnets         : 'Site "<name>" (Subnet:<cidr>)' (and Server/description variants)
                groupmembership : "User: <u> is member of following groups:" then one group per line
                whoami          : "<Label>: <value>" lines (Name, sAMAccountName, User SID, ...)
                daclread (read) : "ACE[<i>] info" then "\t<attribute> : <value>" lines
                get-desc-users  : "User: <sam> description: <desc>"            (desc = SECRET-bearing)
                user-desc       : "User: <sam> - Description: <desc>"          (desc = SECRET-bearing)
                shadow-creds    : "Found <n> KeyCredential(s) on <t>" + "Device ID: <guid> | Creation time: <t>"
Validate the parsers against a live run on the lab DC before the result is trusted.
"""

from __future__ import annotations

import ipaddress
import re
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .ticketlogin import TicketLogin
from .logins import sam

from ..policy.scope import ActionClass

# Every module here is an authenticated directory READ (daclread=read, shadow-creds=list); nothing
# is written. Same class as `certipy find`.
ACTION_CLASS = ActionClass.auth_traverse

MAX_ROWS = 20000  # a guard on how many parsed rows (groups, aces, users, ...) a run may yield

_SAFE_ARG = re.compile(r"^[A-Za-z0-9_.,:/@=-]+$")  # structural args only, never the secret/opt value
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_FQDN = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$"
)
_USERNAME = re.compile(r"^[^@\s\\/:*?\"<>|\x00-\x1f]{1,256}(@[A-Za-z0-9_.-]{1,253})?$")
_LOOT_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
# a sAMAccountName or computer name, optionally a LAPS-style wildcard (WIN-*) and trailing $.
_TARGET = re.compile(r"^[A-Za-z0-9._*-]{1,64}\$?$")
_SID = re.compile(r"^S-1-5-[0-9-]{1,100}$")
_FILTER = re.compile(r"^[A-Za-z0-9._*@-]{1,128}$")  # a grep-like description/name filter, no spaces
_BLANK_LM = "aad3b435b51404eeaad3b435b51404ee"


class LdapModule(str, Enum):
    """The fixed allowlist of read-only NetExec ldap modules this tool will run."""

    daclread = "daclread"                  # read an object's DACL (ACTION pinned to read)
    laps = "laps"                          # recover LAPS passwords the account may read (SECRET)
    maq = "maq"                            # MachineAccountQuota + SeMachineAccountPrivilege holders
    subnets = "subnets"                    # AD sites and subnets
    groupmembership = "groupmembership"    # the groups a user belongs to (needs target)
    get_desc_users = "get-desc-users"      # user descriptions (often hold passwords -> SECRET)
    user_desc = "user-desc"                # user descriptions, filterable (SECRET-bearing)
    whoami = "whoami"                      # attributes of the caller (or another principal)
    shadow_creds = "shadow-creds"          # Key Credentials on an object (ACTION pinned to list)
    gmsa = "gmsa"                          # managed service account passwords + keys (SECRET); a
                                           # base flag (--gmsa), not a -M module


# modules whose single subject is a required sAMAccountName (nxc fails without it).
_NEEDS_TARGET = (LdapModule.groupmembership, LdapModule.shadow_creds, LdapModule.daclread)
# modules that recover secret-bearing values (handled specially by the ingest the engine wires).
_SECRET_MODULES = (LdapModule.laps, LdapModule.get_desc_users, LdapModule.user_desc, LdapModule.gmsa)


class DaclRight(str, Enum):
    """The interesting rights daclread can filter its ACE read on (its RIGHTS option allowlist)."""

    full_control = "FullControl"
    reset_password = "ResetPassword"
    write_members = "WriteMembers"
    dcsync = "DCSync"


class LdapEnumRequest(TicketLogin):
    """A runnable `nxc ldap -M <module>`: the DC, the login, exactly one secret, the chosen module
    and its validated parameters. Any secret value the run recovers (LAPS password, a description)
    is produced by the runner and never rides this model."""

    model_config = ConfigDict(extra="forbid")

    domain: str
    username: str
    dc_ip: str                 # the DC's address (nxc target); the plan's policy target
    module: LdapModule
    # exactly one secret (the bind login)
    password: str | None = None
    nt_hash: str | None = None
    lm_hash: str | None = None  # optional, pairs with nt_hash
    aes_key: str | None = None
    use_ccache: bool = False    # Kerberos ticket from the ccache (-k --use-kcache)
    kdc_host: str | None = None  # --kdcHost: the KDC FQDN, for Kerberos binds
    # module parameters (each maps to one validated `-o KEY=VALUE`; which apply depends on module)
    target: str | None = None      # daclread TARGET / shadow-creds TARGET / groupmembership USER /
                                    # whoami USER / laps COMPUTER (sAMAccountName or wildcard)
    principal: str | None = None   # daclread PRINCIPAL: a trustee SID to filter the DACL on
    rights: DaclRight | None = None  # daclread RIGHTS: an interesting right to filter on
    filter: str | None = None      # get-desc-users FILTER / user-desc DESC_FILTER (grep-like)
    show_servers: bool = True       # subnets SHOWSERVERS
    timeout: int = Field(default=30, ge=1, le=300)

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

    @field_validator("kdc_host")
    @classmethod
    def _kdc_host(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip().rstrip(".")
        if not _FQDN.match(value):
            raise ValueError("kdc_host: the KDC's FQDN, e.g. dc01.corp.example")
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

    @field_validator("target")
    @classmethod
    def _target(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not _TARGET.match(value):
            raise ValueError("target: a sAMAccountName / computer name (wildcard * allowed for laps)")
        return value

    @field_validator("principal")
    @classmethod
    def _principal(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not _SID.match(value):
            raise ValueError("principal: a trustee security identifier, e.g. S-1-5-21-...")
        return value

    @field_validator("filter")
    @classmethod
    def _filter(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not _FILTER.match(value):
            raise ValueError("filter: a grep-like token (letters, digits, . _ * @ -), no spaces")
        return value

    @model_validator(mode="after")
    def _one_secret_and_module_params(self) -> LdapEnumRequest:
        if sum([self.password is not None, self.nt_hash is not None, self.aes_key is not None,
                self.use_ccache]) != 1:
            raise ValueError("give exactly one of: password, nt_hash, aes_key, use_ccache (Kerberos ccache)")
        if self.lm_hash is not None and self.nt_hash is None:
            raise ValueError("lm_hash only pairs with nt_hash")

        if self.module in _NEEDS_TARGET and not self.target:
            raise ValueError(f"{self.module.value} needs a target sAMAccountName")
        # daclread-only knobs are meaningless (and rejected) on other modules
        if self.principal is not None and self.module is not LdapModule.daclread:
            raise ValueError("principal only applies to daclread")
        if self.rights is not None and self.module is not LdapModule.daclread:
            raise ValueError("rights only applies to daclread")
        if self.filter is not None and self.module not in (LdapModule.get_desc_users, LdapModule.user_desc):
            raise ValueError("filter only applies to get-desc-users / user-desc")
        return self

    def action_class(self) -> ActionClass:
        return ACTION_CLASS

    def recovers_secrets(self) -> bool:
        """Whether a run of this module can surface a secret value (LAPS password / description)."""
        return self.module in _SECRET_MODULES

    def _hashes(self) -> str:
        return f"{self.lm_hash or _BLANK_LM}:{self.nt_hash}"

    def _login(self) -> str:
        """The bare sAMAccountName for nxc's -u (domain goes to -d)."""
        return sam(self.username)

    def _module_options(self) -> list[str]:
        """The validated `KEY=VALUE` tokens for `-o`, chosen per module. shadow-creds is pinned to
        ACTION=list and daclread to ACTION=read, so neither can be driven to a write action."""
        m = self.module
        opts: list[str] = []
        if m is LdapModule.daclread:
            opts.append(f"TARGET={self.target}")
            opts.append("ACTION=read")  # pinned: never backup/write
            if self.principal:
                opts.append(f"PRINCIPAL={self.principal}")
            if self.rights:
                opts.append(f"RIGHTS={self.rights.value}")
        elif m is LdapModule.laps:
            if self.target:
                opts.append(f"COMPUTER={self.target}")
        elif m is LdapModule.subnets:
            opts.append(f"SHOWSERVERS={'true' if self.show_servers else 'false'}")
        elif m is LdapModule.groupmembership:
            opts.append(f"USER={self.target}")
        elif m is LdapModule.whoami:
            if self.target:
                opts.append(f"USER={self.target}")
        elif m is LdapModule.get_desc_users:
            if self.filter:
                opts.append(f"FILTER={self.filter}")
        elif m is LdapModule.user_desc:
            if self.filter:
                opts.append(f"DESC_FILTER={self.filter}")
        elif m is LdapModule.shadow_creds:
            opts.append(f"TARGET={self.target}")
            opts.append("ACTION=list")  # pinned: list only, never add/remove/clear/revert
        return opts


class LdapEnumSpec(BaseModel):
    """The persistable part of a run: everything but the secret. Names a depot credential; the
    engine reveals it at run time and calls to_request(). dc_ip is the plan's policy target."""

    model_config = ConfigDict(extra="forbid")

    domain: str
    username: str
    credential_id: str  # the depot loot item holding the password / NT hash / AES key
    dc_ip: str
    module: LdapModule
    kdc_host: str | None = None
    target: str | None = None
    principal: str | None = None
    rights: DaclRight | None = None
    filter: str | None = None
    show_servers: bool = True
    timeout: int = Field(default=30, ge=1, le=300)

    _domain = field_validator("domain")(LdapEnumRequest._domain.__func__)
    _username = field_validator("username")(LdapEnumRequest._username.__func__)
    _dc_ip = field_validator("dc_ip")(LdapEnumRequest._dc_ip.__func__)
    _kdc_host = field_validator("kdc_host")(LdapEnumRequest._kdc_host.__func__)
    _target = field_validator("target")(LdapEnumRequest._target.__func__)
    _principal = field_validator("principal")(LdapEnumRequest._principal.__func__)
    _filter = field_validator("filter")(LdapEnumRequest._filter.__func__)

    @field_validator("credential_id")
    @classmethod
    def _credential(cls, value: str) -> str:
        value = value.strip()
        if not _LOOT_ID.match(value):
            raise ValueError("credential_id must be a depot loot id")
        return value

    def action_class(self) -> ActionClass:
        return ACTION_CLASS

    def to_request(self, **secret) -> LdapEnumRequest:
        """Build the runnable request by adding exactly one secret keyword
        (password=, nt_hash= [+lm_hash=], aes_key=, or use_ccache=True) resolved from the depot."""
        return LdapEnumRequest(
            domain=self.domain, username=self.username, dc_ip=self.dc_ip, module=self.module,
            kdc_host=self.kdc_host, target=self.target, principal=self.principal,
            rights=self.rights, filter=self.filter, show_servers=self.show_servers,
            timeout=self.timeout, **secret,
        )


def build_argv(req: LdapEnumRequest, *, mask: bool = False) -> list[str]:
    """The exact argument vector for one `nxc ldap -M <module>` run. mask=True stars the login
    secret. The runner passes this list to exec (no shell). No recovered secret ever appears here."""
    stars = "********"
    argv = ["nxc", "ldap", req.dc_ip, "-u", req._login(), "-d", req.domain]
    if req.password is not None:
        argv += ["-p", stars if mask else req.password]
    elif req.nt_hash is not None:
        argv += ["-H", stars if mask else req._hashes()]
    elif req.aes_key is not None:
        argv += ["--aesKey", stars if mask else req.aes_key]
    else:  # use_ccache
        argv += ["-k", "--use-kcache"]
    if req.kdc_host:
        argv += ["--kdcHost", req.kdc_host]
    argv += ["--ldap-timeout", str(req.timeout)]
    opts: list[str] = []
    if req.module is LdapModule.gmsa:
        argv += ["--gmsa"]  # a flag of the protocol itself; takes no option
    else:
        argv += ["-M", req.module.value]
        opts = req._module_options()
        if opts:
            argv += ["-o", *opts]

    # Guard structural args. The secret and the computed login/domain/option tokens (validated by
    # the field validators, passed to shell-free exec) are exempt from the stricter structural set.
    exempt = {req.password, req.aes_key, req._hashes() if req.nt_hash else None, stars,
              req._login(), req.domain, req.kdc_host, *opts}
    for arg in argv:
        if arg in exempt:
            continue
        if not _SAFE_ARG.match(arg):
            raise ValueError(f"refusing unsafe argument: {arg!r}")
    return argv


def render_command(req: LdapEnumRequest) -> str:
    """Command line for the operator to run by hand, with the login secret masked."""
    return " ".join(build_argv(req, mask=True))


# --- parsing -------------------------------------------------------------------------------------
# Every nxc console line is "<col1> <host> <port> <hostname> <message>"; peel that prefix, strip any
# ANSI, then match the module's own lines against the remaining message.
_LINE = re.compile(r"^\s*\S+\s+\S+\s+\d+\s+\S+\s+(?P<msg>.+?)\s*$")

_LAPS = re.compile(r"^Computer:(?P<computer>\S+)\s+User:(?P<user>.*?)\s+Password:(?P<password>.*)$")
_MAQ = re.compile(r"^MachineAccountQuota:\s*(?P<maq>\d+)")
_MAQ_CONTAINER = re.compile(r"^-\s+(?P<dn>(?:CN|OU|DC)=.+)$")
_SUBNET = re.compile(r"""Site[:\s]+["'](?P<site>[^"']+)["']"""
                     r"""(?:.*?\(Subnet:(?P<subnet>[^)]+)\))?""")
_GM_HEADER = re.compile(r"^User:\s*(?P<user>\S+)\s+is member of following groups")
_GROUP = re.compile(r"^[A-Za-z0-9 ._-]{1,256}$")
_WHOAMI = re.compile(r"^(?P<key>Name|Description|sAMAccountName|Enabled|Password Never Expires|"
                     r"User Principal Name|Email|Last logon|Password Last Set|Bad Password Count|"
                     r"Service Account Name|Distinguished Name|Member of|User SID):\s*(?P<val>.*)$")
_ACE_HEADER = re.compile(r"^ACE\[(?P<i>\d+)\] info$")
_ACE_ATTR = re.compile(r"^(?P<attr>[A-Za-z0-9 ()/_-]+?)\s*:\s*(?P<val>.*)$")
_DESC_USERS = re.compile(r"^User:\s*(?P<user>\S+)\s+description:\s*(?P<desc>.*)$")
_USER_DESC = re.compile(r"^User:\s*(?P<user>\S+)\s+-\s+Description:\s*(?P<desc>.*)$")
_SC_COUNT = re.compile(r"^Found\s+(?P<n>\d+)\s+KeyCredential\(s\)\s+on\s+(?P<target>\S+)")
_SC_NONE = re.compile(r"^No KeyCredentials found on\s+(?P<target>\S+)")
_GMSA_NT = re.compile(r"^Account:\s*(?P<account>\S+)\s+NTLM:\s*(?P<nt>.*?)\s+"
                      r"PrincipalsAllowedToReadPassword:\s*(?P<principals>.*)$")
_GMSA_AES = re.compile(r"^Account:\s*(?P<account>\S+)\s+(?P<kind>aes128-cts-hmac-sha1-96|"
                       r"aes256-cts-hmac-sha1-96):\s*(?P<key>[0-9a-fA-F]+)$")
_SC_DEVICE = re.compile(r"^Device ID:\s*(?P<id>\S+)\s*\|\s*Creation time:\s*(?P<ct>.*)$")
# the module's success/display markers that are NOT data rows (so group collection skips them).
_MARKER = re.compile(r"^\[[-+*!]\]")


def _messages(stdout: str):
    """Yield the <message> of each nxc console line, ANSI stripped."""
    for raw in stdout.splitlines():
        line = _ANSI.sub("", raw).rstrip()
        m = _LINE.match(line)
        if m:
            yield m.group("msg").strip()


def parse_laps(stdout: str) -> dict:
    """LAPS passwords. The password is a SECRET -> `secrets`; the computer/user is metadata."""
    secrets, computers = [], []
    for msg in _messages(stdout):
        m = _LAPS.match(msg)
        if not m or len(secrets) >= MAX_ROWS:
            continue
        computer = m.group("computer")
        user = m.group("user").strip()
        secrets.append({"kind": "laps", "computer": computer, "user": user,
                        "password": m.group("password")})
        computers.append(computer)
    return {"module": "laps",
            "metadata": {"computers": computers, "count": len(computers)},
            "secrets": secrets}


def parse_maq(stdout: str) -> dict:
    """MachineAccountQuota + the containers computers can be created in. All metadata, no secret."""
    maq, containers = None, []
    for msg in _messages(stdout):
        m = _MAQ.match(msg)
        if m:
            maq = int(m.group("maq"))
            continue
        c = _MAQ_CONTAINER.match(msg)
        if c and len(containers) < MAX_ROWS:
            containers.append(c.group("dn"))
    return {"module": "maq",
            "metadata": {"machine_account_quota": maq, "containers": containers},
            "secrets": []}


def parse_subnets(stdout: str) -> dict:
    """AD sites and their subnets. Metadata, no secret."""
    sites = []
    for msg in _messages(stdout):
        m = _SUBNET.search(msg)
        if m and len(sites) < MAX_ROWS:
            sites.append({"site": m.group("site"), "subnet": m.group("subnet")})
    return {"module": "subnets", "metadata": {"sites": sites, "count": len(sites)}, "secrets": []}


def parse_groupmembership(stdout: str) -> dict:
    """The groups a user belongs to. Metadata, no secret. Group names are the plain-token lines that
    follow the 'is member of following groups' header."""
    user, groups, in_groups = None, [], False
    for msg in _messages(stdout):
        h = _GM_HEADER.match(msg)
        if h:
            user, in_groups = h.group("user"), True
            continue
        if in_groups and not _MARKER.match(msg) and _GROUP.match(msg) and len(groups) < MAX_ROWS:
            groups.append(msg)
    return {"module": "groupmembership",
            "metadata": {"user": user, "groups": groups, "count": len(groups)}, "secrets": []}


def parse_whoami(stdout: str) -> dict:
    """The queried principal's attributes. Metadata, no secret. Repeating labels (Member of,
    Service Account Name) collect into lists."""
    fields: dict = {}
    multi = {"Member of", "Service Account Name"}
    for msg in _messages(stdout):
        m = _WHOAMI.match(msg)
        if not m:
            continue
        key, val = m.group("key"), m.group("val").strip()
        if key in multi:
            fields.setdefault(key, []).append(val)
        else:
            fields[key] = val
    return {"module": "whoami", "metadata": {"fields": fields}, "secrets": []}


def parse_daclread(stdout: str) -> dict:
    """The object's ACEs. Metadata, no secret. Each 'ACE[i] info' opens a block; the indented
    '<attribute> : <value>' lines are its fields."""
    aces: list[dict] = []
    cur: dict | None = None
    for msg in _messages(stdout):
        h = _ACE_HEADER.match(msg)
        if h:
            if cur is not None and len(aces) < MAX_ROWS:
                aces.append(cur)
            cur = {"index": int(h.group("i")), "attributes": {}}
            continue
        if cur is not None:
            a = _ACE_ATTR.match(msg)
            if a:
                cur["attributes"][a.group("attr").strip()] = a.group("val").strip()
    if cur is not None and len(aces) < MAX_ROWS:
        aces.append(cur)
    return {"module": "daclread", "metadata": {"aces": aces, "count": len(aces)}, "secrets": []}


def _parse_descriptions(stdout: str, *, module: str, pattern: re.Pattern) -> dict:
    """Shared body for get-desc-users / user-desc. The description MAY contain a password, so each
    description is a SECRET-bearing item -> `secrets`; only the account names are metadata."""
    secrets, users = [], []
    for msg in _messages(stdout):
        m = pattern.match(msg)
        if not m or len(secrets) >= MAX_ROWS:
            continue
        user, desc = m.group("user"), m.group("desc").strip()
        users.append(user)
        secrets.append({"kind": "description", "account": user, "description": desc})
    return {"module": module, "metadata": {"users": users, "count": len(users)}, "secrets": secrets}


def parse_get_desc_users(stdout: str) -> dict:
    return _parse_descriptions(stdout, module="get-desc-users", pattern=_DESC_USERS)


def parse_user_desc(stdout: str) -> dict:
    return _parse_descriptions(stdout, module="user-desc", pattern=_USER_DESC)


def parse_shadow_creds(stdout: str) -> dict:
    """The Key Credentials listed on the target (ACTION=list). Device IDs + creation times are
    metadata; no PFX is produced by a list, so there is no secret."""
    target, count, creds = None, 0, []
    for msg in _messages(stdout):
        m = _SC_COUNT.match(msg)
        if m:
            target, count = m.group("target"), int(m.group("n"))
            continue
        n = _SC_NONE.match(msg)
        if n:
            target, count = n.group("target"), 0
            continue
        d = _SC_DEVICE.match(msg)
        if d and len(creds) < MAX_ROWS:
            creds.append({"device_id": d.group("id"), "creation_time": d.group("ct").strip()})
    return {"module": "shadow-creds",
            "metadata": {"target": target, "count": count, "key_credentials": creds},
            "secrets": []}


def parse_gmsa(stdout: str) -> dict:
    """Managed service accounts. The NT hash and AES keys are SECRETS -> `secrets` (one item per
    account, each key under its own name, absent when the login could not read the password); the
    account names and who may read them are metadata."""
    accounts: dict[str, dict] = {}
    for msg in _messages(stdout):
        m = _GMSA_NT.match(msg)
        if m:
            account = m.group("account")
            row = accounts.setdefault(account, {"kind": "gmsa", "account": account, "readers": []})
            nt = m.group("nt")
            if _HEX.fullmatch(nt) and len(nt) == 32:
                row["nt"] = nt.lower()
            row["readers"] = _gmsa_readers(m.group("principals"))
            continue
        if len(accounts) >= MAX_ROWS:
            continue
        a = _GMSA_AES.match(msg)
        if a:
            row = accounts.setdefault(a.group("account"), {"kind": "gmsa", "account": a.group("account"),
                                                           "readers": []})
            row["aes256" if a.group("kind").startswith("aes256") else "aes128"] = a.group("key").lower()
    secrets = list(accounts.values())
    names = [{"account": s["account"], "readers": s["readers"], "password_read": "nt" in s} for s in secrets]
    return {"module": "gmsa", "metadata": {"accounts": names, "count": len(names)}, "secrets": secrets}


def _gmsa_readers(text: str) -> list[str]:
    """NetExec prints the principals allowed to read as a python list, or as one bare name."""
    text = text.strip()
    if text.startswith("[") and text.endswith("]"):
        return [name.strip().strip("'\"") for name in text[1:-1].split(",") if name.strip()]
    return [text] if text else []


_PARSERS = {
    LdapModule.gmsa: parse_gmsa,
    LdapModule.laps: parse_laps,
    LdapModule.maq: parse_maq,
    LdapModule.subnets: parse_subnets,
    LdapModule.groupmembership: parse_groupmembership,
    LdapModule.whoami: parse_whoami,
    LdapModule.daclread: parse_daclread,
    LdapModule.get_desc_users: parse_get_desc_users,
    LdapModule.user_desc: parse_user_desc,
    LdapModule.shadow_creds: parse_shadow_creds,
}


def parse_ldap_enum(module: LdapModule, stdout: str) -> dict:
    """Dispatch to the module's parser. Returns {module, metadata (loggable), secrets (-> depot)}."""
    return _PARSERS[module](stdout)
