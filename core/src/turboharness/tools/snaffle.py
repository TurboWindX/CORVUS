"""Mass enumeration of a host's SMB shares with Snaffler's classifiers (MITRE ATT&CK T1135,
Network Share Discovery, in service of T1619, Cloud Storage Object Discovery, and T1552,
Unsecured Credentials).

`spider` lists the files worth a look on ONE host; `read_files` then reads the ones that are text.
That is a targeted pair, and it is slow by design. `snaffle` is the other end: it walks every share
a login can read on one or more hosts and runs Snaffler's own rule set on what it finds -- file
names and paths, and the CONTENT of the files that match -- and triages every hit Black, Red,
Yellow, Green or Gray. It is the tool for "there are forty file servers: where do I start".

It is done with CORVUS's own share classifier (turboharness/shareclass.py, on impacket's python),
one process for all the hosts; it applies Snaffler's default rule set, vendored with its licence:
    shareclass.py --no-progress -w 16 --dl-total 4 --dl-per-machine 2 --maxfile 10485760 \
        --chars-before-match 160 --chars-after-match 160 -e -b <workspace>/dl -o <workspace>/out \
        'smb2+ntlm-password://DOMAIN\\user:********@<first host>' <host> [<host> ...]
It writes one tab-separated file per run under -o (and one for errors, with -e); nothing goes to
the runner's memory but that. A file it reads to look inside is held in the process's memory only:
nothing is ever written into -b, and the whole workspace is shredded when the job ends.

HYGIENE, in two parts, as the depot's file items are the secret side:
  * The hit's METADATA -- host, share, path, triage, rule, size, when it was last written -- is
    the plan's result and goes to the evidence log.
  * The TEXT AROUND A MATCH (the rule found a password in a script: the line and what is beside
    it) is the client's data. It goes to the depot, sealed, as a `file` item, and nowhere else.

The login rides the command line as every tool's does (masked in what is recorded), inside the
connection URL, percent-encoded whole (the classifier decodes it with urllib.parse.unquote). It is
starred out of the tool's own error lines.

INTERFACE: the command line and the lines are the ones pySnaffler had, which this module was first
written against, kept so that nothing here or in the plan changes (shareclass.py's own docstring
is the authority for what it does):
  * `shareclass.py [options] <url> [<target> ...]`; a target is an address or a name. The URL's own
    host is not used for the targets: each is a positional.
  * `smb2+ntlm-password://DOMAIN\\user:password@host`, `smb2+ntlm-nt://DOMAIN\\user:<nt hash>@host`;
    with no domain (`user:password@host`) the login is a local one.
  * `-o DIR`: the results are written to DIR/Snaffler_<time>.tsv; DIR is made if it is not there.
    Without -o they are written into the CURRENT DIRECTORY, which here is the job's workspace.
  * `-e`: errors go to DIR/Snaffler_error_<time>.tsv instead of being dropped. Without it a
    refused login produces no line at all, which would read as "nothing found".
  * `--no-progress` turns the progress bars off (it is argparse "store_false").
  * A result line: <time>\t[File|Dir|Share]\t<Triage>\t<rule>\tR\t<size>\t<size human>\t<last write>\t
    <\\host\\share\\path>\t<text around the match>, ending in CRLF. The fifth column is the
    literal `R`, before the size. An error line (-e): ERROR\t<host>\t<what went wrong>.
  * `--chars-before-match` and `--chars-after-match` are 0 by default: the last column is empty
    unless they are given.
  * `--maxfile` bounds what is read from a file (10 MB by default). A larger one is still
    reported when a rule names it (the file is not read for that); its line says "Skipped due to
    file size constraints" when a content rule would have looked inside it.
  * `--shares A,B`: walk these shares, asked for by name, instead of the host's own list. A share
    that is not there, or that the login cannot list, is one error line and is not walked.
  * When a host will not list its shares, the classifier asks for the well-known names (SYSVOL,
    NETLOGON, ADMIN$, C$ to Z$) and walks the ones it can read; the error file says which were
    read, which exist and were refused, and which gave no answer. Neither Snaffler nor pySnaffler
    did this: on such a host they found nothing.
  * Every share the login can list gives a Green line with the rule name ReadableShare and the
    share's comment as its text. They are counted and, at the plan's default lowest triage
    (yellow), not kept: `min_triage: green` keeps them, and then the comment is the depot item.
  * A .pem, .der, .pfx, .p12, .pk12 or .pkcs12 file gives a Red line (RelayCertByExtension) whose
    text is what the file is, in Snaffler's words: `HasPrivateKey`, `NoPasswordRequired`,
    `PasswordCracked: <the guess>`, `HasPassword,LookNearbyFor.txtFiles`, Subject, Issuer, Expiry
    and the key usages. That text names a password when one of Snaffler's guesses opened the file:
    it is the client's, and it goes where every line's text goes, to the depot, sealed.
  * A file of an SCCM content library is reported under the name of the pointer that led to it:
    its path column is the stored file's path, then `#_as_#`, then the pointer's path without
    `.INI` (so a hash-named file is read with the rules of a `Deploy.ps1`).
  * Kerberos, on the convention of tools/fileread.py and tools/secretsdump.py: a password or an
    NT hash is an NTLM login; an AES key (a depot `key`) or a ticket (a depot `ticket`) is a
    Kerberos login, and then the plan also carries `domain_controller` (the DC's address: the job
    asks the KDC there, and the runner checks that address like a host) and `hostnames` (each
    host's DNS name: the ticket is for cifs/<name>). The classifier gets `--dc` and `--hostnames`,
    and the URL says which: smb2+kerberos+aes128://, aes256://, or ccache:// (the ticket is
    written into the job's workspace and named by KRB5CCNAME, as for every ticket job). NOT YET
    RUN AGAINST A REAL DOMAIN (2026-12-12): built, and tested on stand-ins and at the command
    line; the plan's own way to the range is for the pivot session's run on GOAD.
  * What is refused, and why: a host given by its DNS name (scope and egress are checked on
    addresses: give the address, and the name in `hostnames`); a controller given by name (the
    runner resolves none); a Kerberos login without the account's domain (it is the realm, and
    there is no local account in Kerberos); a key of another length than 32 or 64 hex; and the
    Kerberos-only fields with a password or a hash. An RC4 key is not a kind the depot holds
    apart from an NT hash: an NT hash is sent as NTLM.
  * A Kerberos failure is said for what it is. A clock skew of more than five minutes is the
    KDC's own refusal (error 37): the run's error line says it is the clocks and not the secret,
    because the runner's clock is the host's clock.
VERIFIED in the runner image against a Samba file server. First side by side with pySnaffler, the
tool this plan ran before (it is no longer in the image): six lines, the same from both, the text
around each match included; two lines were CORVUS's alone, both the rule set's doing -- it reads
Snaffler's rule files at commit 50ed783, and the copy the other tool carried inside its code was
an older Snaffler's. Those eight lines are still the first eight of lab/snaffle/golden.tsv (one
with another text since), and lab/snaffle/check.sh runs this tool on the same server and fails on
any line that differs (compare.py). The two lines pySnaffler really wrote on 2026-12-11 are still
the fixtures REAL_LINES in tests/test_snaffle.py, reproduced by this tool field for field
(tests/test_shareclass.py, which also replays the golden file on the same files held in memory).
Since 2026-12-12 the classifier does what Snaffler.exe does over a share, and the golden file is
31 lines: UTF-16, UTF-16 big endian and UTF-32 scripts are read by the mark at their front and
their passwords found; a file a PostMatch rule names is dropped; the certificate files are
reported with what they are; an SCCM content library is walked by its pointers; every share has
its Green line; a 0-byte file is a hit by its name. Also seen there (none of it has run on a
Windows file server):
  * the enumeration of a host's shares (NetShareEnum over the srvsvc pipe) is a coin flip on the
    lab's Samba: on nearly every start its RPC worker cannot bind the pipe's socket and the host
    answers STATUS_OBJECT_NAME_NOT_FOUND, and in a burst of twelve requests from twelve
    containers one worker in the burst has bound it (twice in fourteen bursts), serving for some
    seven minutes. impacket's smbserver.py has no such pipe at all, and the servercontainers/samba
    images answered NetExec the same way. lab/snaffle/samba.sh says what is known of it. When the
    host does not list, the classifier asks for the well-known names by default (above), and on
    this server SYSVOL and ADMIN$ answer: five of the golden file's lines, with an error line
    saying which names were read. Without that fallback such a run wrote ONLY an error file,
    exited 0, and printed "Total files downloaded: 0".
  * when Samba did answer the enumeration, every name came back with a NUL at its end
    ('scripts\\0'), and a share asked for by such a name is "not found": the classifier cuts a
    name at its terminator, and a stand-in host in tests/test_shareclass.py sends them that way.
  * the default rule set is narrow: of a script assigning `$pass = "..."`, an unattend.xml with
    a password value, a vnc.ini with `password = ...`, only a web.config connection string was
    reported (Yellow, KeepDbConnStringPw) and a .kdbx by its extension (Black). A credential the
    rules do not name is not found by this tool: spider and read_files still have their place.
  * with --chars-before/after-match the text around the match is the matched line, its line end
    written as `\n`.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import quote

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .fileread import STARS, _check_aes, _check_dc_ip, _check_domain, _check_hash, _check_host, _check_password, _check_username
from .ticketlogin import TicketLogin
from .tickets import check_fqdn
from .logins import sam
from ..policy.scope import ActionClass

ACTION_CLASS = ActionClass.auth_traverse  # an authenticated read: nothing is changed, nothing is kept

TOOL = "shareclass.py"   # CORVUS's own share classifier: turboharness/shareclass.py, the name the depot records
VENV_PY = "/opt/impacket/bin/python"       # stdlib and impacket, nothing else
VENV_BIN = "/app/src/turboharness"         # where the runner image keeps the package's source

MAX_HOSTS = 16
MAX_HITS = 300          # the most hits one plan returns (and stores); the rest is counted
MAX_FILE_BYTES = 10 * 1024 * 1024
CONTEXT_CHARS = 160     # on each side of a match: enough to judge a line, not a file
WORKERS = 16            # the tool's own default is 100 parallel connections
DOWNLOADS_TOTAL, DOWNLOADS_PER_HOST = 4, 2

# Snaffler's triage, most urgent first. A hit is kept when its triage is at or above `min_triage`.
TRIAGE = ("black", "red", "yellow", "green", "gray")
# File types a look at the text cannot judge: they have to be pulled and opened by hand.
MANUAL_PULL_EXTS = ("kdbx", "pfx", "p12", "vmdk", "vhd", "vhdx", "dmp", "dit", "bak", "pvk", "key", "dsc")

_SAFE_ARG = re.compile(r"^[A-Za-z0-9_.,:/@=-]+$")  # structural args only, never the secret
_LOOT_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_UNC = re.compile(r"^\\\\(?P<host>[^\\]+)\\(?P<share>[^\\]+)(?:\\(?P<path>.*))?$")
_LINE = re.compile(r"^\d{4}-\d\d-\d\dT")


def _check_hosts(value: list[str]) -> list[str]:
    return [_check_host(None, host) for host in value]


MAX_SHARES = 32
_SHARE_NAME = re.compile(r"^[^\\/,]{1,80}$")   # a share name: anything but a separator of the command line's


def _check_shares(value: list[str] | None) -> list[str] | None:
    """Share names to walk instead of the host's own list. The command line joins them with
    commas, so a comma cannot be in one; a backslash, a slash or a control character cannot either.
    Lower-cased for the host and the share rules, as Windows treats them; written as given."""
    if value is None:
        return None
    if not value:
        raise ValueError("shares: name at least one share, or leave it out for every share")
    out: list[str] = []
    for share in value:
        share = share.strip()
        if not _SHARE_NAME.match(share) or _CONTROL.search(share) or share.startswith("-"):
            raise ValueError("shares: a share name has no backslash, slash, comma or control character (up to 80 characters)")
        if share.lower() in {name.lower() for name in out}:
            raise ValueError("each share once")
        out.append(share)
    return out


# -- the request -------------------------------------------------------------------------------------------


def _check_hostnames(value: dict[str, str] | None) -> dict[str, str] | None:
    """address -> the host's DNS name, as a Kerberos ticket names it (cifs/<name>)."""
    if value is None:
        return None
    if not value:
        raise ValueError("hostnames: name at least one host, or leave it out")
    out: dict[str, str] = {}
    for address, name in value.items():
        out[str(_check_host(None, address))] = check_fqdn(name)
    return out


class SnaffleSpec(BaseModel):
    """The persistable part: everything but the login. The plan stores this and names one depot
    item -- a login (credential_id: a password, an NT hash or an AES key) or a Kerberos ticket
    (ticket_id) -- and the engine reveals it at run time and calls to_request().

    Two logins. A password or an NT hash is NTLM. An AES key or a ticket is Kerberos, and that one
    needs the domain controller's address and every host's DNS name: the ticket is asked of the
    KDC by address (the runner resolves no name) and issued for cifs/<the host's name>."""

    model_config = ConfigDict(extra="forbid")

    hosts: list[str] = Field(min_length=1, max_length=MAX_HOSTS)
    username: str
    credential_id: str | None = None   # a depot login: a password, an NT hash or an AES key
    ticket_id: str | None = None       # a depot Kerberos ticket, with domain_controller and hostnames
    domain: str | None = None      # omitted for a local account (an NTLM login only)
    min_triage: str = "yellow"     # black | red | yellow | green: the lowest triage kept
    shares: list[str] | None = Field(default=None, max_length=MAX_SHARES)   # left out: every share the host lists
    domain_controller: str | None = None      # the DC's address: a Kerberos login asks the KDC
    hostnames: dict[str, str] | None = None   # address -> the host's DNS name, for a Kerberos login

    _hosts = field_validator("hosts")(_check_hosts)
    _shares = field_validator("shares")(_check_shares)
    _realm = field_validator("domain")(classmethod(_check_domain))
    _user = field_validator("username")(classmethod(_check_username))
    _dc = field_validator("domain_controller")(classmethod(_check_dc_ip))
    _names = field_validator("hostnames")(_check_hostnames)

    @field_validator("credential_id", "ticket_id")
    @classmethod
    def _loot_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not _LOOT_ID.match(value):
            raise ValueError("credential_id and ticket_id are depot loot ids")
        return value

    @field_validator("min_triage")
    @classmethod
    def _triage(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in TRIAGE[:4]:
            raise ValueError("min_triage: black, red, yellow or green")
        return value

    @model_validator(mode="after")
    def _coherent(self) -> SnaffleSpec:
        if (self.credential_id is None) == (self.ticket_id is None):
            raise ValueError("name exactly one login: credential_id (a password, NT hash or AES key) or ticket_id (a Kerberos ticket)")
        if len({host.lower() for host in self.hosts}) != len(self.hosts):
            raise ValueError("each host once")
        if self.hostnames is not None and set(self.hostnames) - set(self.hosts):
            raise ValueError("hostnames names a host that is not among the hosts")
        if self.domain_controller is not None and self.domain is None:
            raise ValueError("a Kerberos login names the account's domain: give domain")
        if self.ticket_id is not None and (self.domain_controller is None or not _all_named(self)):
            raise ValueError("a Kerberos ticket needs domain_controller (the domain controller's address) and "
                             "hostnames (each host's DNS name, which the ticket names it by)")
        return self

    def action_class(self) -> ActionClass:
        return ACTION_CLASS

    def to_request(self, **secret) -> SnaffleRequest:
        if self.ticket_id is not None:
            secret = {"use_ccache": True, **secret}  # the engine revealed ccache_b64
        return SnaffleRequest(
            hosts=self.hosts, username=self.username, domain=self.domain, min_triage=self.min_triage,
            shares=self.shares, domain_controller=self.domain_controller, hostnames=self.hostnames, **secret,
        )


def _all_named(spec) -> bool:
    return bool(spec.hostnames) and all(host in spec.hostnames for host in spec.hosts)


class SnaffleRequest(TicketLogin, BaseModel):
    """A runnable run: the hosts, the login, the lowest triage kept, the shares to walk if not all
    of them. Nothing a share holds rides this model. The login is one of four: a password, an NT
    hash (both NTLM), an AES key, or a ticket (both Kerberos)."""

    model_config = ConfigDict(extra="forbid")

    hosts: list[str] = Field(min_length=1, max_length=MAX_HOSTS)
    username: str
    domain: str | None = None
    min_triage: str = "yellow"
    shares: list[str] | None = Field(default=None, max_length=MAX_SHARES)
    domain_controller: str | None = None
    hostnames: dict[str, str] | None = None
    max_hits: int = Field(default=MAX_HITS, ge=1, le=1000)
    # exactly one login (ccache_b64 comes with TicketLogin)
    password: str | None = None
    nt_hash: str | None = None
    aes_key: str | None = None
    use_ccache: bool = False

    _hosts = field_validator("hosts")(_check_hosts)
    _shares = field_validator("shares")(_check_shares)
    _realm = field_validator("domain")(classmethod(_check_domain))
    _user = field_validator("username")(classmethod(_check_username))
    _dc = field_validator("domain_controller")(classmethod(_check_dc_ip))
    _names = field_validator("hostnames")(_check_hostnames)
    _pw = field_validator("password")(classmethod(_check_password))
    _nt = field_validator("nt_hash")(classmethod(_check_hash))
    _aes = field_validator("aes_key")(classmethod(_check_aes))
    _triage = field_validator("min_triage")(SnaffleSpec._triage.__func__)

    @model_validator(mode="after")
    def _coherent(self) -> SnaffleRequest:
        kinds = [self.password is not None, self.nt_hash is not None, self.aes_key is not None, self.use_ccache]
        if sum(kinds) != 1:
            raise ValueError("give exactly one of: password, nt_hash, aes_key or a ticket (use_ccache with ccache_b64)")
        if len({host.lower() for host in self.hosts}) != len(self.hosts):
            raise ValueError("each host once")
        if self.hostnames is not None and set(self.hostnames) - set(self.hosts):
            raise ValueError("hostnames names a host that is not among the hosts")
        if not self.kerberos():
            if self.domain_controller is not None or self.hostnames is not None:
                raise ValueError("domain_controller and hostnames go with a Kerberos login (an AES key or a ticket)")
            return self
        if self.domain is None:
            raise ValueError("a Kerberos login names the account's domain: give domain (there is no local account in Kerberos)")
        if self.domain_controller is None:
            raise ValueError("a Kerberos login needs domain_controller: the domain controller's address (the runner resolves no name)")
        if not _all_named(self):
            missing = [host for host in self.hosts if not self.hostnames or host not in self.hostnames]
            raise ValueError("a Kerberos login needs hostnames: each host's DNS name, which its service ticket names "
                             "(missing: %s)" % ", ".join(missing[:3]))
        return self

    def action_class(self) -> ActionClass:
        return ACTION_CLASS

    def kerberos(self) -> bool:
        return self.use_ccache or self.aes_key is not None

    def url(self, mask: bool = False) -> str:
        """The connection string. The domain and the user are one field (`DOMAIN\\user`); the
        secret is percent-encoded whole, so every character a password may hold survives the
        classifier's unquote. A ticket rides no URL: the scheme says where it is (KRB5CCNAME)."""
        account = f"{self.domain}\\{sam(self.username)}" if self.domain else self.username
        if self.password is not None:
            secret = STARS if mask else quote(self.password, safe="")
            scheme = "smb2+kerberos+password" if self.kerberos() else "smb2+ntlm-password"
        elif self.nt_hash is not None:
            secret = STARS if mask else self.nt_hash
            scheme = "smb2+kerberos+nt" if self.kerberos() else "smb2+ntlm-nt"
        elif self.aes_key is not None:
            secret = STARS if mask else self.aes_key
            scheme = "smb2+kerberos+aes128" if len(self.aes_key) == 32 else "smb2+kerberos+aes256"
        else:
            return f"smb2+kerberos+ccache://{account}@{self.hosts[0]}"
        return f"{scheme}://{account}:{secret}@{self.hosts[0]}"

    def named(self) -> str:
        """The classifier's --hostnames: address=DNS name for every host, in the hosts' order."""
        return ",".join(f"{host}={self.hostnames[host]}" for host in self.hosts)

    def login_secrets(self) -> set[str]:
        """The secret values the job itself logs in with, lower-cased."""
        return {value.lower() for value in (self.password, self.nt_hash, self.aes_key, self.ccache_b64) if value}


# -- the command line ---------------------------------------------------------------------------------------


def build_argv(req: SnaffleRequest, *, out_dir: str, base: str, mask: bool = False) -> list[str]:
    """The share classifier's command line for the hosts. Results and errors go under `out_dir`, inside the
    job's workspace; a file it reads to look inside is held in its memory and never written. With
    `shares`, only those are walked, asked for by name; without it the host's own list is."""
    named = ",".join(req.shares) if req.shares else None
    argv = [
        VENV_PY, f"{VENV_BIN}/{TOOL}",
        "--no-progress", "-e",
        "-w", str(WORKERS), "--dl-total", str(DOWNLOADS_TOTAL), "--dl-per-machine", str(DOWNLOADS_PER_HOST),
        "--maxfile", str(MAX_FILE_BYTES),
        "--chars-before-match", str(CONTEXT_CHARS), "--chars-after-match", str(CONTEXT_CHARS),
        *(["--shares", named] if named else []),
        # a Kerberos login: the KDC by address, and each host by the name its ticket is for
        *(["--dc", req.domain_controller, "--hostnames", req.named()] if req.kerberos() else []),
        "-b", base, "-o", out_dir,
        req.url(mask),
        *req.hosts,
    ]
    # The connection string carries the secret, and the runner-written path is the workspace's
    # (on Windows it would carry a colon and backslashes): both are exempt from the structural
    # check; the share names are checked where the request is made (a share may be named with
    # spaces, a dollar or brackets). Every other argument must be plain.
    exempt = {req.url(mask=True), req.url(mask=False), out_dir, base, named}
    for arg in argv:
        if arg in exempt:
            continue
        if not _SAFE_ARG.match(arg):
            raise ValueError(f"refusing unsafe argument: {arg!r}")
    return argv


def render_command(req: SnaffleRequest) -> str:
    """The command the plan shows."""
    return " ".join(build_argv(req, out_dir="<workspace>/out", base="<workspace>/dl", mask=True))


# -- reading what the classifier wrote -------------------------------------------------------------------------------------------------------------------------------


def parse_line(line: str) -> dict | None:
    """One result line as the tool writes it, or None for a line that is not one.

    Returns {kind, triage, rule, size, last_write, host, share, path, unc, context, manual_pull}.
    """
    line = line.rstrip("\r\n")
    if not _LINE.match(line):
        return None
    parts = line.split("\t")
    if len(parts) < 9 or parts[1] not in ("[File]", "[Dir]", "[Share]") or parts[4] != "R":
        return None
    triage = parts[2].strip().capitalize()
    unc = parts[8]
    found = _UNC.match(unc)
    if triage not in ("Black", "Red", "Yellow", "Green", "Gray") or found is None:
        return None
    context = "\t".join(parts[9:])
    path = found.group("path") or ""
    extension = path.rsplit(".", 1)[-1].lower() if "." in path.rsplit("\\", 1)[-1] else ""
    return {
        "kind": parts[1][1:-1].lower(),  # file | dir | share
        "triage": triage,
        "rule": _clean(parts[3]),
        "size": parts[5] if parts[5].isdigit() else "0",
        "last_write": _clean(parts[7], 40),
        "host": found.group("host"),
        "share": found.group("share"),
        "path": path,
        "unc": unc[:500],
        "context": _bounded(context),
        "manual_pull": parts[1] == "[File]" and extension in MANUAL_PULL_EXTS,
    }


def _clean(value: str, limit: int = 200) -> str:
    """Text the tool copied off the target's share (a rule name, a date), made safe to show."""
    return _CONTROL.sub(" ", value or "")[:limit].strip()


def _bounded(context: str) -> str:
    context = _CONTROL.sub(" ", context.replace("\\r", " ").replace("\\n", " ").replace("\\t", " "))
    return context[:4 * CONTEXT_CHARS + 400].strip()


def wanted(hit: dict, min_triage: str) -> bool:
    return TRIAGE.index(hit["triage"].lower()) <= TRIAGE.index(min_triage)


def read_results(out_dir: Path) -> tuple[list[str], list[str]]:
    """(the result lines, the error lines) under the directory the tool was given. Both files are
    named with the run's start time, so they are found by what they are called after `Snaffler`."""
    lines: list[str] = []
    errors: list[str] = []
    if not out_dir.is_dir():
        return lines, errors
    for path in sorted(out_dir.iterdir()):
        if not path.is_file() or not path.name.endswith(".tsv"):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if "_error_" in path.name:
            errors += text.splitlines()
        else:
            lines += text.splitlines()
    return lines, errors


def collect(lines: list[str], *, hosts: set[str], min_triage: str, max_hits: int) -> dict:
    """The tool's lines, split two ways.

    Returns {hits, records, counts, total}. `hits` is metadata, for the plan and the log: one row
    per hit kept, at most max_hits. `records` is what goes to the depot: the same hits, with the
    text around the match as the item's sealed value. `counts` counts every hit the tool wrote, by
    triage, kept or not, so a cut-off run says so.
    """
    hits: list[dict] = []
    records: list[dict] = []
    counts = {triage: 0 for triage in ("Black", "Red", "Yellow", "Green", "Gray")}
    eligible = 0  # hits at or above the triage asked for, on the hosts asked for, kept or cut off
    for line in lines:
        hit = parse_line(line)
        if hit is None:
            continue
        counts[hit["triage"]] += 1
        if not wanted(hit, min_triage) or hit["host"].lower() not in hosts:
            continue
        eligible += 1
        if len(hits) >= max_hits:
            continue
        tags = [f"triage:{hit['triage'].lower()}", "snaffle"]
        meta = {key: hit[key] for key in ("triage", "rule", "size", "last_write")}
        meta["file"] = hit["unc"]
        if hit["manual_pull"]:
            tags.append("manual_pull")
        hits.append({key: hit[key] for key in ("host", "share", "path", "triage", "rule", "size", "last_write", "manual_pull")})
        records.append({
            "kind": "file" if hit["kind"] == "file" else "share",
            "value": hit["context"], "account": "", "realm": "", "hash_type": "", "label": hit["unc"],
            "found_on": [hit["host"]], "works_on": [], "tags": tags, "meta": meta, "valid": False, "line": 0,
        })
    return {"hits": hits, "records": records, "counts": counts,
            "total": sum(counts.values()), "eligible": eligible, "truncated": eligible > len(hits)}
