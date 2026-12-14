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

OVER NFS there is no login: `protocol: nfs` walks the host's exports with CORVUS's own NFSv3 client
(turboharness/nfsv3.py), and the command line carries only what AUTH_SYS asserts: `nfs://host/?privport=1&
uid=0&gid=0&gids=0` (`nfs_uid`, `nfs_gid`, `nfs_gids`, `nfs_privport`). It keeps the SMB plan's own
class, auth_traverse: no login is issued, but the same files are exposed, so the scope must allow
it outright and autonomy approves it no more readily than the SMB plan. It has run against
nfs-ganesha only (lab/snaffle/ganesha.sh): never against a Windows or a Linux kernel NFS server.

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
  * `--dfs NS1,NS2`: DFS namespace paths (\\\\domain\\namespace\\link). Each is resolved through the
    first target with an MS-DFSC referral; the target UNC shares are walked only when the target
    server is already one of the targets, so a referral can never widen the run beyond the plan.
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
  * KEEPING THE FILES A RULE HITS (`keep_files`, `keep_max_files`; Snaffler's -m). The classifier
    streams every file a rule hit (`-m`, `--keep-count N`) into the job's HOLD on the runner's
    disk, a chunk at a time; the job's result says what it kept as METADATA only (`files`: id,
    name, size, digest, where it came from, `status: kept`) and never a byte; the core takes each
    file from the runner (GET /jobs/{job}/files/{file_id}), seals it into the depot, and releases
    the hold (runner.py, "a job's files"). A hit carries `file_id` beside `file_kept`.
    NO MAXIMUM PER FILE, ANYWHERE: not in the tool, not in the result, not in the endpoint.
    Snaffler.exe's -l caps a kept file at 10 MB; here a kept file is any size the disk can take.
    What bounds a plan's keeping: the count (20 files a plan, 50 at most), the runner's disk (the
    file's size is stated before a byte is taken, and 2 GiB are kept in reserve: a file the disk
    cannot take is a row that says so with the numbers), and the engagement's quota, which the
    core enforces before it fetches a file (a file over it is not fetched, and its row says why).
    A hit whose file was not kept says so on the hit (`file_kept` false, `file_why`: no room on
    the disk, over the count, could not be read, the disk filled), never in the hit line's own
    text, which is the client's text around the match and stays as it was.
    Until 2026-12-12 a kept file rode home inside the job's result as base64, and so was at most
    48 KiB; that road is gone.
  * ACCOUNT NAMES (`user_names`, or `user_names_from_directory`; Snaffler's -u). Account names to
    look for in files' text; with the second, the ones Snaffler's own tests pick from the directory
    the engagement has collected (Directory.interesting_users: adminCount, a password that never
    expires, no pre-authentication, delegation, or a service-like name). They are written into a
    file in the job's workspace (too many for a command line), and found names are Red hits under
    the rule KeepDomainUserNames.
  * A DRY RUN (`dry_run`; --dry-run). No file is opened, so no byte of any file leaves the host:
    the shares are listed and walked, and every file is judged by its name, extension and path
    alone. The hit lines are the ones a full run writes without reading: no content rule and no
    certificate line. Three things differ from a full run by necessity -- a file the login could
    not open is reported like any other; a content library is walked like any directory, by its
    stored names; and nothing is kept and no account name is looked for (`keep_files` and
    `user_names` are refused with `dry_run`). The result says `dry_run: true`. Neither Snaffler.exe
    nor pySnaffler's dry run is this: that one still downloaded what it would have checked.
  * A LISTING (`file_list`; --filelist). The classifier writes a row for every share, folder and
    file the walk saw, hit or not (kind, path, size, last write). The job reads it back into the
    result as `listed`: `listing`, the first 1000 rows (LISTING_ROWS: names, sizes and times,
    which the hit lines carry too, so they are the plan's and not the depot's), `shares`, a count
    of files, folders and bytes over EVERY row of each share (so a share too large to list whole
    is still measured), `rows`, and `cut` when the classifier stopped at its own bound (a million
    rows). The plan keeps `listing` and `listing_shares`; the evidence log gets the counts.
  * THE TIMEOUT (`timeout_s`; --timeout). The seconds any one wait on a connection may last, for
    every request over SMB and over NFS: 30 by default, 5 to 600. It is a wait for an answer,
    not a limit on the run (the job has its own). It is passed as it stands, so the command shows it.
  * THE OPERATOR'S OWN RULES (`rule_files`, `rule_mode`; --add-rules, or --rules). Rule files in
    Snaffler's rule-file form, [{name, text}], laid over Snaffler's default set ("add", the
    default: a rule with a default's name takes its place) or replacing it ("replace", Snaffler's
    -p). WHOSE RULES THESE ARE: the operator's own, given on the API with the operator's token;
    the assistant's tool has no such parameter, and a plan asked for by the assistant is refused
    them. CORVUS does not vouch for them and they are not Snaffler's. Their text is on the plan,
    for the operator to approve what they see, and the job writes them into its workspace, where
    the classifier reads them (the workspace dies with the job). WHAT A RULE MAY SAY: what this
    classifier implements and nothing more -- checked when the plan is made, by the classifier's
    own reader, before anything is asked of any host. EnumerationScope: ShareEnumeration,
    DirectoryEnumeration, FileEnumeration, ContentsEnumeration, PostMatch. MatchAction: Discard,
    Snaffle, Relay, CheckForKeys (Snaffler's SendToNextScope and EnterArchive are not read here).
    MatchLocation, by scope: a share's ShareName; a folder's FilePath; a file's FileName,
    FileExtension or FilePath; a content rule's FileContentAsString; a PostMatch rule's FileName or
    FilePath (FileContentAsBytes, FileLength and FileMD5 are not read here, and no key the engine
    does not know is passed over in silence). WordListType: Exact, EndsWith, StartsWith, Regex,
    Contains. Triage: Black, Red, Yellow, Green, Gray. A content rule must be reached: some Relay
    rule among the files must name it, and a relay's targets must exist. Each rule is named once
    among the files. A rule that would be accepted and never act is refused instead, the file and
    the key named. WHAT IS NOT CHECKED: a pattern that compiles and backtracks badly on a real
    file. That is the operator's too: it stalls the run until the job's own timeout ends it, and
    Python's regular expressions cannot be interrupted, so there is no cheap test for it here.
    The result and the evidence say whose rules ran (mode, files, their rules' names, digests).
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
  * `protocol: nfs`: no login is named (`username`, `credential_id`, `ticket_id`, `domain` and
    the Kerberos fields are all refused with it), the command line is
    `nfs://<first host>/?privport=1&uid=0&gid=0[&gids=..]`, and the job checks the hosts exactly as
    the SMB plan's does (auth_traverse, read: allowed outright, or not run). `shares` are then the
    exports' paths (`/srv/Users`). A line's path is
    `host:/export` + `\file`: the plan reads the export as the share and the rest as the path.
  * What the client refuses, before anything is asked of a host: a login in an NFS URL; `--dc`
    and `--hostnames` with one; more than sixteen gids; a uid, gid or gid that is not a number
    from 0 to 4294967295.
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

import hashlib
import mimetypes
import re
from pathlib import Path
from urllib.parse import quote

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .fileread import STARS, _check_aes, _check_dc_ip, _check_domain, _check_hash, _check_host, _check_password, _check_username
from .ticketlogin import TicketLogin
from .tickets import check_fqdn
from .logins import sam
from ..policy.scope import ActionClass

ACTION_CLASS = ActionClass.auth_traverse  # an authenticated read: nothing is changed on the host (a kept
                                              # file is read off it, as read_files reads, and sealed in the depot; a
                                              # dry run reads nothing at all, and keeps the class: it lists the same shares)
# NFS keeps the SMB plan's class. AUTH_SYS asserts a uid and authenticates nothing, which reads
# like enumeration; but an anonymous read of an export exposes the same files as a logged-in read
# over SMB, and the lower class would let autonomy approve it where it does not approve the SMB
# plan. Same data, same gate.
NFS_ACTION_CLASS = ActionClass.auth_traverse
PROTOCOLS = ("smb", "nfs")
MAX_GIDS = 16
NFS_DEFAULTS = {"nfs_uid": 0, "nfs_gid": 0, "nfs_gids": [], "nfs_privport": True}

TOOL = "shareclass.py"   # CORVUS's own share classifier: turboharness/shareclass.py, the name the depot records
VENV_PY = "/opt/impacket/bin/python"       # stdlib and impacket, nothing else
VENV_BIN = "/app/src/turboharness"         # where the runner image keeps the package's source

MAX_HOSTS = 16
MAX_HITS = 300          # the most hits one plan returns (and stores); the rest is counted
MAX_FILE_BYTES = 10 * 1024 * 1024
CONTEXT_CHARS = 160     # on each side of a match: enough to judge a line, not a file
WORKERS = 16            # the tool's own default is 100 parallel connections
DOWNLOADS_TOTAL, DOWNLOADS_PER_HOST = 4, 2
# Keeping the files a rule hit (Snaffler's -m). A kept file goes into the job's hold on the
# runner's disk and the core seals it into the depot from there: no size limit per file, only
# the count, the runner's disk and the engagement's quota (the docstring, "KEEPING THE FILES").
KEEP_FILES = 20              # the most files one plan keeps; 50 at most (fileread's MAX_FILES)
KEEP_FILES_MAX = 50
# Account names to look for in files' text (Snaffler's -u)
USER_MIN_LEN = 6             # Snaffler's DomainUserMinLen
MAX_USER_NAMES = 5000
USER_NAME = re.compile(r"^[^\x00-\x1f\x7f]{1,256}$")
# the first column of the kept-files file: what became of a file a rule hit
FILE_STATUSES = ("KEPT", "NO_ROOM", "TOO_BIG", "LIMIT", "UNREADABLE", "NOT_WRITTEN", "CHANGED", "NOT_FOUND")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
# A dry run and a listing (neither is Snaffler.exe's: the tool this plan ran before had them). A dry
# run opens no file, so no byte of any file leaves the host: a listing of the shares with every
# file judged by its name. A listing is a row for every share, folder and file the walk saw.
TIMEOUT_S = 30               # seconds a wait on one connection may last; the classifier's own default
TIMEOUT_MIN, TIMEOUT_MAX = 5, 600
LISTING_ROWS = 1000          # the most listing rows a plan's result carries; every row is still counted
LISTING_KINDS = ("Share", "Dir", "File", "Cut")
# The operator's own rule files (CUSTOM RULES): their text rides the plan, the job writes them into
# its workspace and the classifier reads them there (--add-rules, or --rules when they replace
# Snaffler's set). Checked whole, against what the classifier implements, when the plan is made.
RULE_FILES_MAX = 40
RULE_FILE_BYTES = 64 * 1024
RULE_MODES = ("add", "replace")
_RULE_FILE_NAME = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,70}\.toml$")

# Snaffler's triage, most urgent first. A hit is kept when its triage is at or above `min_triage`.
TRIAGE = ("black", "red", "yellow", "green", "gray")
# File types a look at the text cannot judge: they have to be pulled and opened by hand.
MANUAL_PULL_EXTS = ("kdbx", "pfx", "p12", "vmdk", "vhd", "vhdx", "dmp", "dit", "bak", "pvk", "key", "dsc")

_SAFE_ARG = re.compile(r"^[A-Za-z0-9_.,:/@=-]+$")  # structural args only, never the secret
_LOOT_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_UNC = re.compile(r"^\\\\(?P<host>[^\\]+)\\(?P<share>[^\\]+)(?:\\(?P<path>.*))?$")
# over NFS a line's path is the export's own path, and the file's under it as the other lines have it
_NFS_PATH = re.compile(r"^(?P<host>[^:\\/]+):(?P<share>/[^\\]*)(?:\\(?P<path>.*))?$")
_LINE = re.compile(r"^\d{4}-\d\d-\d\dT")


def _check_hosts(value: list[str]) -> list[str]:
    return [_check_host(None, host) for host in value]


MAX_SHARES = 32
MAX_DFS_PATHS = 16
_SHARE_NAME = re.compile(r"^(?:[^\\/,]{1,80}|/[^\\,]{1,250})$")   # a share's name, or an NFS export's path


def _check_shares(value: list[str] | None) -> list[str] | None:
    """Share names to walk instead of the host's own list. The command line joins them with
    commas, so a comma cannot be in one; a backslash or a control character cannot either. Over
    NFS an export is a path (/srv/Users), so a slash can be: the request refuses it for SMB.
    Lower-cased for the host and the share rules, as Windows treats them; written as given."""
    if value is None:
        return None
    if not value:
        raise ValueError("shares: name at least one share, or leave it out for every share")
    out: list[str] = []
    for share in value:
        share = share.strip()
        if len(share) > 253 or not _SHARE_NAME.match(share) or _CONTROL.search(share) or share.startswith("-"):
            raise ValueError("shares: a share name has no backslash, comma or control character (up to 80 characters)")
        if share.lower() in {name.lower() for name in out}:
            raise ValueError("each share once")
        out.append(share)
    return out


def _check_user(cls, value: str | None) -> str | None:
    return None if value is None else _check_username(cls, value)


def _check_dfs_paths(value: list[str] | None) -> list[str] | None:
    """DFS namespace paths, each a full UNC (\\\\domain\\namespace\\link), given once. The command
    line joins them with commas, so a comma cannot be in one; neither can a control character.
    Left out or empty is None."""
    if value is None:
        return None
    if not value:
        raise ValueError("dfs_paths: name at least one namespace path, or leave it out")
    out: list[str] = []
    for path in value:
        path = str(path).strip().rstrip("\\")
        if (not path or len(path) > 512 or "," in path or _CONTROL.search(path)
                or not _UNC.match(path)):
            raise ValueError("dfs_paths: each is \\\\domain\\namespace\\link (up to 512 characters, no comma)")
        if path.lower() in {name.lower() for name in out}:
            raise ValueError("each DFS path once")
        out.append(path)
    return out


def _check_protocol(value: str) -> str:
    value = value.strip().lower()
    if value not in PROTOCOLS:
        raise ValueError("protocol: smb or nfs")
    return value


def _check_number(value: int) -> int:
    if not 0 <= value < 2 ** 32:
        raise ValueError("uid, gid and gids are numbers from 0 to 4294967295")
    return value


def _check_gids(value) -> list[int]:
    """Left out, None or a list: always a list on the model. AUTH_SYS carries sixteen gids at
    most (RFC 5531's limit is what the server will read): a seventeenth is refused, not dropped."""
    gids = [_check_number(int(gid)) for gid in (value or [])]
    if len(gids) > MAX_GIDS:
        raise ValueError("nfs_gids: at most 16 (all that AUTH_SYS carries)")
    return gids


def _check_user_names(value: list[str] | None) -> list[str] | None:
    """Account names to look for in files' text: given once each, in any letter case; nothing a
    line cannot carry. Left out or empty is None."""
    if not value:
        return None
    out: list[str] = []
    for name in value:
        name = str(name).strip()
        if not name or name.lower() in {n.lower() for n in out}:
            continue
        if not USER_NAME.match(name):
            raise ValueError("user_names: an account name has no control character and at most 256 characters")
        out.append(name)
    return out or None


def _check_dry(spec) -> None:
    """Called from each model's _coherent, for either protocol: a dry run opens no file, so it has
    nothing to keep and no text to look for an account name in."""
    if spec.dry_run and spec.keep_files:
        raise ValueError("dry_run opens no file, so it keeps none: leave keep_files out")
    if spec.dry_run and spec.user_names:
        raise ValueError("dry_run opens no file, so no text is read: leave user_names out")


class RuleFile(BaseModel):
    """One rule file of the operator's own, as Snaffler's rule files are written (a
    [[ClassifierRules]] array). `name` is a file's name and nothing more: no directory, no path
    separator, ending .toml; the job writes it under its workspace's rules directory."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=6, max_length=78)
    text: str = Field(min_length=1, max_length=RULE_FILE_BYTES)

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        if not _RULE_FILE_NAME.match(value):
            raise ValueError("a rule file's name is letters, digits, dot, dash or underscore, ending .toml, with no path in it")
        return value

    @field_validator("text")
    @classmethod
    def _text(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("a rule file is text")
        return value


def _check_rule_files(value: list[RuleFile] | None) -> list[RuleFile] | None:
    """The rule files' shape: each name once, whatever the letter case (two files cannot share a
    directory under one name)."""
    if value is None:
        return None
    if not value:
        raise ValueError("rule_files: name at least one rule file, or leave it out for Snaffler's set alone")
    seen = [file.name.lower() for file in value]
    if len(set(seen)) != len(seen):
        raise ValueError("rule_files: each file once")
    return value


def _check_rule_mode(value: str) -> str:
    value = value.strip().lower()
    if value not in RULE_MODES:
        raise ValueError("rule_mode: add (the rules are laid over Snaffler's set) or replace (they are the whole set)")
    return value


def check_rules(spec) -> None:
    """Called from each model's _coherent: the operator's rule files read by the classifier's own
    reader, whole, against what the classifier implements, as they will be laid over Snaffler's
    default set or replace it. Nothing is asked of any host first. The reader is imported here and
    not at the top: it is stdlib-only and stands alone, as the classifier runs it in the image."""
    if not spec.rule_files:
        if spec.rule_mode != "add":
            raise ValueError("rule_mode goes with rule_files")
        return
    from ..shareclass import RuleSet, read_rule_files

    files = [(file.name, file.text) for file in spec.rule_files]
    try:
        read_rule_files(files) if spec.rule_mode == "replace" else RuleSet.load().with_rules(files, False)
    except ValueError as exc:
        raise ValueError("rule_files, " + str(exc)) from exc


def rule_summary(spec, digests: bool = True) -> dict:
    """What the result and the evidence say of the operator's rules: the mode, the files, and the
    names of the rules among them, so a reader of the hits knows which rule names are not Snaffler's.
    With `digests`, the SHA-256 of each file's text, for the evidence log."""
    if not spec.rule_files:
        return {}
    from ..shareclass import read_rule_files

    given = read_rule_files([(file.name, file.text) for file in spec.rule_files])
    said = {"mode": spec.rule_mode, "files": len(spec.rule_files), "names": [rule.name for rule in given]}
    if digests:
        said["sha256"] = {file.name: hashlib.sha256(file.text.encode("utf-8")).hexdigest() for file in spec.rule_files}
    return said


def _check_nfs(spec) -> None:
    """Called from each model's _coherent: what goes with NFS, and what must be left at its default
    for SMB. NFS has no login here: AUTH_SYS asserts a uid and gids and proves nothing."""
    fields = {"nfs_uid": spec.nfs_uid, "nfs_gid": spec.nfs_gid, "nfs_gids": list(spec.nfs_gids or []),
              "nfs_privport": spec.nfs_privport}
    if spec.protocol == "nfs":
        if spec.shares and any(not share.startswith("/") for share in spec.shares):
            raise ValueError("shares over NFS are the exports' paths (/srv/Users), as the host gives them")
        return
    if fields != NFS_DEFAULTS:
        raise ValueError("nfs_uid, nfs_gid, nfs_gids and nfs_privport go with protocol nfs")
    if spec.shares and any("/" in share for share in spec.shares):
        raise ValueError("shares over SMB are names (Users, ADMIN$); a path is an NFS export's, and needs protocol nfs")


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
    username: str | None = None   # SMB: the account; NFS: none (AUTH_SYS asserts a uid)
    credential_id: str | None = None   # a depot login: a password, an NT hash or an AES key
    ticket_id: str | None = None       # a depot Kerberos ticket, with domain_controller and hostnames
    domain: str | None = None      # omitted for a local account (an NTLM login only)
    min_triage: str = "yellow"     # black | red | yellow | green: the lowest triage kept
    shares: list[str] | None = Field(default=None, max_length=MAX_SHARES)   # left out: every share the host lists
    dfs_paths: list[str] | None = Field(default=None, max_length=MAX_DFS_PATHS)  # namespace paths, resolved to shares
    domain_controller: str | None = None      # the DC's address: a Kerberos login asks the KDC
    hostnames: dict[str, str] | None = None   # address -> the host's DNS name, for a Kerberos login
    protocol: str = "smb"        # nfs: the exports are walked with CORVUS's own NFSv3 client, and no login
    nfs_uid: int = 0             # what AUTH_SYS asserts over NFS (the usual case for an open export)
    nfs_gid: int = 0
    nfs_gids: list[int] | None = None      # left out: none; kept on the model as a list
    nfs_privport: bool = True    # a source port under 1024, as many servers require
    keep_files: bool = False     # keep every file a rule hit (up to keep_max_files of them, any size)
    keep_max_files: int = Field(default=KEEP_FILES, ge=1, le=KEEP_FILES_MAX)
    user_names: list[str] | None = Field(default=None, max_length=MAX_USER_NAMES)   # to look for in files' text
    dry_run: bool = False        # open no file: the shares are walked and every file judged by its name alone
    file_list: bool = False      # a row for every share, folder and file the walk saw, hit or not
    timeout_s: int = Field(default=TIMEOUT_S, ge=TIMEOUT_MIN, le=TIMEOUT_MAX)   # a wait on one connection, in seconds
    rule_files: list[RuleFile] | None = Field(default=None, max_length=RULE_FILES_MAX)   # the operator's own rules
    rule_mode: str = "add"       # add: laid over Snaffler's set, a rule with a default's name taking its place; replace: these alone

    _hosts = field_validator("hosts")(_check_hosts)
    _shares = field_validator("shares")(_check_shares)
    _dfs = field_validator("dfs_paths")(_check_dfs_paths)
    _realm = field_validator("domain")(classmethod(_check_domain))
    _user = field_validator("username")(classmethod(_check_user))
    _dc = field_validator("domain_controller")(classmethod(_check_dc_ip))
    _names = field_validator("hostnames")(_check_hostnames)
    _protocol = field_validator("protocol")(_check_protocol)
    _numbers = field_validator("nfs_uid", "nfs_gid")(_check_number)
    _gids = field_validator("nfs_gids")(_check_gids)
    _users = field_validator("user_names")(_check_user_names)
    _rules = field_validator("rule_files")(_check_rule_files)
    _rule_mode = field_validator("rule_mode")(_check_rule_mode)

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
        _check_dry(self)
        check_rules(self)
        _check_nfs(self)
        if self.protocol == "nfs":
            if self.credential_id is not None or self.ticket_id is not None or self.domain is not None:
                raise ValueError("NFS takes no login here: leave credential_id, ticket_id and domain out (AUTH_SYS asserts a uid)")
            if self.domain_controller is not None or self.hostnames is not None:
                raise ValueError("domain_controller and hostnames go with a Kerberos login over SMB")
            if self.dfs_paths:
                raise ValueError("dfs_paths resolve SMB shares and go with protocol smb, not nfs")
            return self
        if self.username is None:
            raise ValueError("username: the account the login is for, over SMB (protocol nfs takes none)")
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
        return NFS_ACTION_CLASS if self.protocol == "nfs" else ACTION_CLASS

    def to_request(self, **secret) -> SnaffleRequest:
        if self.ticket_id is not None:
            secret = {"use_ccache": True, **secret}  # the engine revealed ccache_b64
        return SnaffleRequest(
            hosts=self.hosts, username=self.username, domain=self.domain, min_triage=self.min_triage,
            shares=self.shares, domain_controller=self.domain_controller, hostnames=self.hostnames,
            protocol=self.protocol, nfs_uid=self.nfs_uid, nfs_gid=self.nfs_gid, nfs_gids=self.nfs_gids or [],
            nfs_privport=self.nfs_privport, keep_files=self.keep_files, keep_max_files=self.keep_max_files,
            user_names=self.user_names, dry_run=self.dry_run, file_list=self.file_list, timeout_s=self.timeout_s,
            rule_files=self.rule_files, rule_mode=self.rule_mode, dfs_paths=self.dfs_paths,
            **secret,
        )


def _all_named(spec) -> bool:
    return bool(spec.hostnames) and all(host in spec.hostnames for host in spec.hosts)


class SnaffleRequest(TicketLogin, BaseModel):
    """A runnable run: the hosts, the login, the lowest triage kept, the shares to walk if not all
    of them. Nothing a share holds rides this model. The login is one of four: a password, an NT
    hash (both NTLM), an AES key, or a ticket (both Kerberos)."""

    model_config = ConfigDict(extra="forbid")

    hosts: list[str] = Field(min_length=1, max_length=MAX_HOSTS)
    username: str | None = None   # SMB: the account; NFS: none (AUTH_SYS asserts a uid)
    domain: str | None = None
    min_triage: str = "yellow"
    shares: list[str] | None = Field(default=None, max_length=MAX_SHARES)
    dfs_paths: list[str] | None = Field(default=None, max_length=MAX_DFS_PATHS)
    domain_controller: str | None = None
    hostnames: dict[str, str] | None = None
    protocol: str = "smb"
    nfs_uid: int = 0
    nfs_gid: int = 0
    nfs_gids: list[int] | None = None      # left out: none; kept on the model as a list
    nfs_privport: bool = True
    keep_files: bool = False     # keep every file a rule hit (up to keep_max_files of them, any size)
    keep_max_files: int = Field(default=KEEP_FILES, ge=1, le=KEEP_FILES_MAX)
    user_names: list[str] | None = Field(default=None, max_length=MAX_USER_NAMES)   # to look for in files' text
    dry_run: bool = False        # open no file: the shares are walked and every file judged by its name alone
    file_list: bool = False      # a row for every share, folder and file the walk saw, hit or not
    timeout_s: int = Field(default=TIMEOUT_S, ge=TIMEOUT_MIN, le=TIMEOUT_MAX)   # a wait on one connection, in seconds
    rule_files: list[RuleFile] | None = Field(default=None, max_length=RULE_FILES_MAX)   # the operator's own rules
    rule_mode: str = "add"       # add: laid over Snaffler's set, a rule with a default's name taking its place; replace: these alone
    max_hits: int = Field(default=MAX_HITS, ge=1, le=1000)
    # exactly one login over SMB, none over NFS (ccache_b64 comes with TicketLogin)
    password: str | None = None
    nt_hash: str | None = None
    aes_key: str | None = None
    use_ccache: bool = False

    _hosts = field_validator("hosts")(_check_hosts)
    _shares = field_validator("shares")(_check_shares)
    _dfs = field_validator("dfs_paths")(_check_dfs_paths)
    _realm = field_validator("domain")(classmethod(_check_domain))
    _user = field_validator("username")(classmethod(_check_user))
    _dc = field_validator("domain_controller")(classmethod(_check_dc_ip))
    _names = field_validator("hostnames")(_check_hostnames)
    _pw = field_validator("password")(classmethod(_check_password))
    _nt = field_validator("nt_hash")(classmethod(_check_hash))
    _aes = field_validator("aes_key")(classmethod(_check_aes))
    _triage = field_validator("min_triage")(SnaffleSpec._triage.__func__)
    _protocol = field_validator("protocol")(_check_protocol)
    _numbers = field_validator("nfs_uid", "nfs_gid")(_check_number)
    _gids = field_validator("nfs_gids")(_check_gids)
    _users = field_validator("user_names")(_check_user_names)
    _rules = field_validator("rule_files")(_check_rule_files)
    _rule_mode = field_validator("rule_mode")(_check_rule_mode)

    @model_validator(mode="after")
    def _coherent(self) -> SnaffleRequest:
        _check_dry(self)
        check_rules(self)
        _check_nfs(self)
        kinds = [self.password is not None, self.nt_hash is not None, self.aes_key is not None, self.use_ccache]
        if self.protocol == "nfs":
            if sum(kinds) or self.domain is not None or self.ccache_b64 is not None:
                raise ValueError("NFS takes no login here: password, nt_hash, aes_key, ccache_b64 and domain are all left out")
            if self.domain_controller is not None or self.hostnames is not None:
                raise ValueError("domain_controller and hostnames go with a Kerberos login over SMB")
            if self.dfs_paths:
                raise ValueError("dfs_paths resolve SMB shares and go with protocol smb, not nfs")
            if len({host.lower() for host in self.hosts}) != len(self.hosts):
                raise ValueError("each host once")
            return self
        if self.username is None:
            raise ValueError("username: the account the login is for, over SMB (protocol nfs takes none)")
        if sum(kinds) != 1:
            raise ValueError("give exactly one of: password, nt_hash, aes_key or a ticket (use_ccache with ccache_b64)")
        if len({host.lower() for host in self.hosts}) != len(self.hosts):
            raise ValueError("each host once")
        if self.hostnames is not None and set(self.hostnames) - set(self.hosts):
            raise ValueError("hostnames names a host that is not among the hosts")
        if not self.kerberos():
            if self.domain_controller is not None:
                raise ValueError("domain_controller and hostnames go with a Kerberos login (an AES key or a ticket)")
            if self.hostnames is not None and not self.dfs_paths:
                # a DFS run maps referral target names onto the hosts: then the names are needed
                # even with an NTLM login
                raise ValueError("hostnames go with a Kerberos login (an AES key or a ticket), or with dfs_paths")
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
        return NFS_ACTION_CLASS if self.protocol == "nfs" else ACTION_CLASS

    def kerberos(self) -> bool:
        return self.use_ccache or self.aes_key is not None

    def url(self, mask: bool = False) -> str:
        """The connection string. The domain and the user are one field (`DOMAIN\\user`); the
        secret is percent-encoded whole, so every character a password may hold survives the
        classifier's unquote. A ticket rides no URL: the scheme says where it is (KRB5CCNAME)."""
        if self.protocol == "nfs":
            # no login rides it: the settings do (pySnaffler's form for its -n). There is nothing
            # to mask, and a URL with no password in it is what the operator should see.
            asked = f"privport={int(self.nfs_privport)}&uid={self.nfs_uid}&gid={self.nfs_gid}"
            if self.nfs_gids:
                asked += "&gids=" + ",".join(str(gid) for gid in self.nfs_gids)
            return f"nfs://{self.hosts[0]}/?{asked}"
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
        """The classifier's --hostnames: address=DNS name for every named host, in the hosts' order."""
        return ",".join(f"{host}={self.hostnames[host]}" for host in self.hosts if self.hostnames and host in self.hostnames)

    def login_secrets(self) -> set[str]:
        """The secret values the job itself logs in with, lower-cased."""
        return {value.lower() for value in (self.password, self.nt_hash, self.aes_key, self.ccache_b64) if value}


# -- the command line ---------------------------------------------------------------------------------------


def build_argv(req: SnaffleRequest, *, out_dir: str, base: str, mask: bool = False,
              users_file: str | None = None, rules_dir: str | None = None, hold: str | None = None) -> list[str]:
    """The share classifier's command line for the hosts. Results and errors go under `out_dir`, inside the
    job's workspace; a file it reads to look inside is held in its memory and never written. With
    `shares`, only those are walked, asked for by name; without it the host's own list is. With
    `keep_files`, the files a rule hit are streamed under `hold` (the job's hold, which outlives
    the workspace until the core has taken them), at most keep_max_files of them and of any size;
    with `user_names`, they are read from
    `users_file`, which the job wrote into its workspace (they are too many for a command line).
    `dry_run` passes --dry-run (no file is opened), `file_list` --filelist, and `timeout_s` is the
    wait on one connection (--timeout), passed as it stands so the command shows it. The operator's
    rule files are read from `rules_dir` (--add-rules; --rules when they replace Snaffler's set)."""
    if req.user_names and not users_file:
        raise ValueError("user_names need users_file: the job writes them into its workspace")
    if req.rule_files and not rules_dir:
        raise ValueError("rule_files need rules_dir: the job writes them into its workspace")
    if req.keep_files and not hold:
        raise ValueError("keep_files need hold: the job's hold is where the classifier keeps the files")
    named = ",".join(req.shares) if req.shares else None
    dfs = ",".join(req.dfs_paths) if req.dfs_paths else None
    argv = [
        VENV_PY, f"{VENV_BIN}/{TOOL}",
        "--no-progress", "-e",
        "-w", str(WORKERS), "--dl-total", str(DOWNLOADS_TOTAL), "--dl-per-machine", str(DOWNLOADS_PER_HOST),
        "--maxfile", str(MAX_FILE_BYTES),
        "--chars-before-match", str(CONTEXT_CHARS), "--chars-after-match", str(CONTEXT_CHARS),
        "--timeout", str(req.timeout_s),
        *(["--shares", named] if named else []),
        *(["--dfs", dfs] if dfs else []),
        *(["--dry-run"] if req.dry_run else []),
        *(["--filelist"] if req.file_list else []),
        *(["--rules" if req.rule_mode == "replace" else "--add-rules", rules_dir] if req.rule_files else []),
        # a Kerberos login: the KDC by address, and each host by the name its ticket is for;
        # an NTLM + DFS run also passes --hostnames so referral targets map back to plan hosts
        *(["--dc", req.domain_controller] if req.kerberos() else []),
        *(["--hostnames", req.named()] if req.hostnames else []),
        *(["-m", hold, "--keep-count", str(req.keep_max_files)] if req.keep_files else []),
        *(["--users", users_file, "--user-min-len", str(USER_MIN_LEN)] if req.user_names else []),
        "-b", base, "-o", out_dir,
        req.url(mask),
        *req.hosts,
    ]
    # The connection string carries the secret, and the runner-written path is the workspace's
    # (on Windows it would carry a colon and backslashes): both are exempt from the structural
    # check; the share names are checked where the request is made (a share may be named with
    # spaces, a dollar or brackets). Every other argument must be plain.
    exempt = {req.url(mask=True), req.url(mask=False), out_dir, base, named, dfs, users_file, rules_dir, hold}
    for arg in argv:
        if arg in exempt:
            continue
        if not _SAFE_ARG.match(arg):
            raise ValueError(f"refusing unsafe argument: {arg!r}")
    return argv


def render_command(req: SnaffleRequest) -> str:
    """The command the plan shows."""
    return " ".join(build_argv(req, out_dir="<workspace>/out", base="<workspace>/dl", mask=True,
                                users_file="<workspace>/users.txt", rules_dir="<workspace>/rules", hold="<hold>"))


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
    found = _UNC.match(unc) or _NFS_PATH.match(unc)      # \\\\host\\share\\path, or host:/export\\path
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
    named with the run's start time, so they are found by what they are called after `Snaffler`.
    The classifier's other two files, the kept files' rows and the listing, are read where they
    are used (read_file_rows, read_listing) and are not lines."""
    lines: list[str] = []
    errors: list[str] = []
    if not out_dir.is_dir():
        return lines, errors
    for path in sorted(out_dir.iterdir()):
        if not path.is_file() or not path.name.endswith(".tsv") or "_files_" in path.name or "_filelist_" in path.name:
            continue
        target = errors if "_error_" in path.name else lines
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                target.append(raw.rstrip("\r\n"))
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
        hits.append({key: hit[key] for key in ("host", "share", "path", "unc", "triage", "rule", "size", "last_write", "manual_pull")})
        records.append({
            "kind": "file" if hit["kind"] == "file" else "share",
            "value": hit["context"], "account": "", "realm": "", "hash_type": "", "label": hit["unc"],
            "found_on": [hit["host"]], "works_on": [], "tags": tags, "meta": meta, "valid": False, "line": 0,
        })
    return {"hits": hits, "records": records, "counts": counts,
            "total": sum(counts.values()), "eligible": eligible, "truncated": eligible > len(hits)}


# -- keeping the files a rule hit: the classifier's third file, and what the job returns ----------------------


def write_users(path: Path, names: list[str]) -> None:
    """The account names for the classifier, one a line, inside the job's workspace."""
    path.write_text("\n".join(name for name in names if name.strip()) + "\n", encoding="utf-8", newline="\n")


def write_rules(directory: Path, files: list[RuleFile]) -> None:
    """The operator's rule files, by their own names, under a directory of the job's workspace.
    A name is a file's name and nothing else (RuleFile refuses a path), so each lands directly
    under the directory."""
    directory.mkdir(parents=True, exist_ok=False)
    for file in files:
        (directory / file.name).write_text(file.text, encoding="utf-8", newline="\n")


def read_file_rows(out_dir: Path) -> list[dict]:
    """The kept-files file (Snaffler_files_<time>.tsv): one row per file a rule hit, saying what
    became of it. Each as {status, host, share, path, unc, size, limit, rules, kept, sha256, why}.
    A row that is not shaped as the classifier writes one is left out."""
    rows: list[dict] = []
    if not out_dir.is_dir():
        return rows
    for path in sorted(out_dir.glob("Snaffler_files_*.tsv")):
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = raw.split("\t")
            if len(parts) < 8 or parts[0] not in ("KEPT", "NO ROOM", "TOO BIG", "LIMIT", "UNREADABLE", "NOT WRITTEN"):
                continue
            unc = parts[1]
            found = _UNC.match(unc) or _NFS_PATH.match(unc)
            if found is None:
                continue
            rows.append({
                "status": parts[0].replace(" ", "_"), "unc": unc[:500], "size": parts[2] if parts[2].isdigit() else "0",
                "limit": parts[3] if parts[3].isdigit() else "0", "rules": _clean(parts[4], 400),
                "kept": parts[5][:500], "sha256": parts[6] if _HEX64.match(parts[6]) else "",
                "why": _clean(parts[7], 200),
                "host": found.group("host"), "share": found.group("share"), "path": found.group("path") or "",
            })
    return rows


def held_files(hold: Path, rows: list[dict], count: int = KEEP_FILES_MAX) -> list[dict]:
    """The files the classifier kept, as METADATA for the job's result: no byte of a file is in
    what comes back (a result is polled whole; the core takes each file from the runner's
    endpoint). Bounded again here, where it matters: a row's file is one of them only if it is
    where the row says (under `hold`, with no `..` and no root) and is a file on the disk; its
    size is the disk's own (the row's is the host's listing, kept beside as `listed`: a file
    that changed in between says both), and its digest is the one the classifier computed as it
    wrote the file. `kept` is the file's path under the hold, for the runner alone: the job
    strikes it off before the result goes anywhere. At most `count` files; a row past it is
    LIMIT."""
    held: list[dict] = []
    root = hold.resolve()
    for row in rows:
        if row["status"] != "KEPT":
            continue
        if len(held) >= count:
            row["status"], row["why"] = "LIMIT", "over the count the plan set"
            continue
        target = hold / row["kept"]
        try:
            inside = target.resolve().is_relative_to(root) and ".." not in target.parts and target.is_file()
        except OSError:
            inside = False
        if not inside:
            row["status"], row["why"] = "NOT_FOUND", "not where the classifier said it put it"
            continue
        size = target.stat().st_size
        name = row["path"].rsplit("\\", 1)[-1]
        held.append({"id": "f%d" % (len(held) + 1), "status": "kept", "host": row["host"], "share": row["share"],
                     "path": row["path"], "unc": row["unc"], "name": name, "size": size,
                     "listed": int(row["size"]) if row["size"].isdigit() else size,
                     "sha256": row["sha256"], "rules": row["rules"], "mime": mimetypes.guess_type(name)[0] or "",
                     "kept": row["kept"]})
        row["held"] = held[-1]["id"]
    return held


def tie_files(hits: list[dict], rows: list[dict]) -> dict:
    """Say on each hit what became of its file (file_kept, file_why, and file_id when it was
    kept: what the core fetches it by), from the kept-files rows, and count the rows by what
    became of them. A hit whose file has no row (the plan did not ask to keep files) is left as
    it is."""
    by_unc: dict[str, dict] = {}
    for row in rows:
        by_unc.setdefault(row["unc"], row)
    counts = {status.lower(): 0 for status in FILE_STATUSES}
    for row in rows:
        counts[row["status"].lower()] = counts.get(row["status"].lower(), 0) + 1
    for hit in hits:
        row = by_unc.get(hit["unc"])
        if row is None:
            continue
        hit["file_kept"] = row["status"] == "KEPT"
        hit["file_why"] = "" if hit["file_kept"] else (row["why"] or row["status"].lower())
        if hit["file_kept"]:
            hit["file_id"] = row.get("held", "")
    return {"file_counts": counts, "file_rows": len(rows)}


# -- the listing: the classifier's fourth file, and what the job returns ---------------------------------------------


def parse_listing_row(row: str) -> dict | None:
    """One row of the listing (Snaffler_filelist_<time>.tsv) as the classifier writes it, or None
    for a row that is not one: {kind, host, share, path, unc, size, last_write, comment}. A Cut row
    says the listing stopped at its bound; it has the count in place of a size and no path."""
    parts = row.rstrip("\r\n").split("\t")
    if not parts or parts[0] not in LISTING_KINDS:
        return None
    if parts[0] == "Cut":
        if len(parts) < 2 or not parts[1].isdigit():
            return None
        return {"kind": "cut", "unc": "", "size": parts[1],
                "last_write": "", "comment": "", "host": "", "share": "", "path": ""}
    unc = parts[1]
    found = _UNC.match(unc) or _NFS_PATH.match(unc)
    if found is None:
        return None
    return {
        "kind": parts[0].lower(),   # share | dir | file
        "host": found.group("host"),
        "share": found.group("share"),
        "path": found.group("path") or "",
        "unc": unc[:500],
        "size": parts[2] if len(parts) > 2 and parts[2].isdigit() else "0",
        "last_write": _clean(parts[3], 40) if len(parts) > 3 else "",
        "comment": _clean(parts[4], 200) if len(parts) > 4 else "",
    }


def read_listing(out_dir: Path, hosts: set[str], max_rows: int = LISTING_ROWS) -> dict:
    """What the classifier listed, with `--filelist`: {listing, shares, rows, cut}.

    `listing` is the first max_rows rows, each {kind, host, share, path, unc, size, last_write}, for
    the plan: names, sizes and times, which the hit lines carry too. `shares` counts every row over
    every share walked -- files, folders and their bytes -- so a share too large to be listed whole
    is still measured: {<host and share>: {host, share, files, folders, bytes}}. `rows` is the
    count of every row, `cut` true when the classifier stopped at its own bound. Only the hosts
    asked for are read, as with the hit lines (`hosts`, lower-cased). A row that is not shaped as
    the classifier writes one is left out.
    """
    listing: list[dict] = []
    shares: dict[str, dict] = {}
    rows, cut = 0, False
    if not out_dir.is_dir():
        return {"listing": listing, "shares": shares, "rows": 0, "cut": False}
    for path in sorted(out_dir.glob("Snaffler_filelist_*.tsv")):
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                row = parse_listing_row(raw.rstrip("\r\n"))
                if row is None:
                    continue
                if row["kind"] == "cut":
                    cut = True
                    continue
                if row["host"].lower() not in hosts:
                    continue
                rows += 1
                key = row["host"] + (chr(92) if _UNC.match(row["unc"]) else ":") + row["share"]
                share = shares.setdefault(key, {"host": row["host"], "share": row["share"], "files": 0, "folders": 0, "bytes": 0})
                if row["kind"] == "file":
                    share["files"] += 1
                    share["bytes"] += int(row["size"])
                elif row["kind"] == "dir":
                    share["folders"] += 1
                if len(listing) < max_rows:
                    listing.append({name: row[name] for name in ("kind", "host", "share", "path", "unc", "size", "last_write")})
    return {"listing": listing, "shares": shares, "rows": rows, "cut": cut}
