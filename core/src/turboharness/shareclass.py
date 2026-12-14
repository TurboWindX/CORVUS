"""CORVUS's own share classifier: it lists a host's shares, walks them, applies Snaffler's default
rule set to every share, directory and file, and writes one line per match.

WHY IT EXISTS. The share triage used to run pySnaffler. That project carries no licence file, so
nothing in it permits copying it into an image. This engine replaces it behind the same command
line, writing the same lines, and it is CORVUS's own: it was written from Snaffler's rule files
(rules/snaffler: GPL-3.0 data, with its licence and a NOTICE) and from documented behaviour, and it
takes no code from pySnaffler or from any other port. The only dependency outside the standard
library is impacket (Apache-2.0), already in the runner image.

THE RULES (SnaffCon/Snaffler, commit 50ed783; every file is read as data):
  * keys: EnumerationScope, RuleName, MatchAction, Description, MatchLocation, WordListType,
    MatchLength, WordList, Triage, and RelayTargets on a relay rule;
  * every WordList entry is a REGULAR EXPRESSION, case-insensitive; the list type only changes the
    anchors: Regex and Contains as written, Exact is ^entry$, EndsWith is entry$, StartsWith is
    ^entry (the entries are written that way: '\\.ps1', '\\print\\$');
  * several entries in one rule mean OR; one file may match several rules, and every match is a
    line of its own -- colours are never combined;
  * a ShareEnumeration or DirectoryEnumeration rule with MatchAction Discard stops the walk there;
    a FileEnumeration rule with Discard drops the file;
  * a FileEnumeration rule with MatchAction Relay names, in RelayTargets, the ContentsEnumeration
    rules to run on the file's text once its name or extension matched; the relay rule itself is
    never a line;
  * the two PostMatch rules (DiscardPostMatchByName, DiscardPostMatchByPath) run after a file rule
    has matched a file and before anything is written: a file they name is dropped;
  * the one CheckForKeys rule (RelayCertByExtension) reports every file of the extensions it names,
    with what the file is (below, "CERTIFICATES").
  All 88 rules are applied. Snaffler walks its rules one after another and stops at the first
  Discard; here a Discard rule that matches drops the file whatever its place, which comes to the
  same lines.

WHAT IS WRITTEN (what the plan reads: tools/snaffle.py):
  <utc time>\\t[File|Dir|Share]\\t<Triage>\\t<RuleName>\\tR\\t<size>\\t<size human>\\t<last write>\\t
  <\\\\host\\share\\path>\\t<text around the match>
  each line ending in CRLF, in <out>/Snaffler_<time>.tsv. With -e, failures are written as
  ERROR\\t<host>\\t<what> in <out>/Snaffler_error_<time>.tsv. The exit status is 0 whenever the
  tool ran, as it was for the tool it replaces: what went wrong is in the error file, where the
  plan looks for it.
  Every share this login can list gets a line of its own, Green, with the rule name ReadableShare
  and the share's comment as its text: Snaffler writes one for each share (its ShareResult), and
  the tools this one stands beside wrote none. A share rule that matches adds its line beside it.

SIZES AND TEXT, as Snaffler has it (FileClassifier and FileResult, commit 50ed783):
  * a file that a rule names -- by name, extension or path -- is reported WITHOUT being read,
    whatever its size. It is opened, though: Snaffler reports a file only if it can open it, and
    one it cannot is no hit (here: one error line, with -e). A file of 0 bytes is a hit too;
  * a file larger than --maxfile is not read. Its named rules still give their lines, and when a
    content rule would have looked inside it those lines say "Skipped due to file size
    constraints"; a relay rule on its own gives no line at all;
  * a file small enough is read into memory -- never written to disk -- as File.ReadAllText reads
    it: by the mark at its front, UTF-8, UTF-16 or UTF-32 in either byte order, and UTF-8 without
    one (a byte that is not UTF-8 is read as U+FFFD). The text shown is N characters before and
    after each match, written on one line: a tab and a line feed as \t and \n, a backslash as
    \\, and a carriage return as \\r (two backslashes: it is written out first, and every
    backslash in the text is then doubled). That is how the tool this one replaces wrote them, as
    seen on a real share (lab/snaffle/check.sh and golden.tsv), and the plan reads them that way.

CERTIFICATES. A .pem, .der, .pfx, .pk12, .p12 or .pkcs12 file is parsed and reported Red under
  RelayCertByExtension whatever it turns out to be, in Snaffler's words, comma-joined: a file
  that wants a password is opened with each of Snaffler's guesses and then its own name
  (PasswordBlank, PasswordCracked: <the guess>), or left closed (HasPassword,
  LookNearbyFor.txtFiles); a key inside it is HasPrivateKey, and NoPasswordRequired when none was
  asked for; then, with a certificate beside the key, Subject:, IsCACert, the key usages, the
  enhanced key usages, the subject alternative names, Expiry: and Issuer:. A file of one of those
  extensions that is no certificate at all is reported as one that wants a password: Snaffler's
  reading of the same error. The parsing is impacket's python's cryptography library (BSD-3).

THE COMMAND LINE, as tools/snaffle.py passes it:
  --no-progress              accepted: this tool prints no progress
  -e                         write failures to the error file too
  -w N                       hosts walked at once (default 100)
  --dl-total N               files read at once, over every host (default 20)
  --dl-per-machine N         accepted; one connection walks a host, so a host never reads two
                             files at once whatever it says (default 5)
  --maxfile N                the most bytes read from a file (default 10 MiB)
  --chars-before-match N     characters shown before each match (default 0)
  --chars-after-match N      characters shown after each match (default 0)
  -b DIR                     accepted and created; nothing is ever downloaded into it
  -o DIR                     where the two files are written (default: the current directory)
  --shares A,B,...           walk these share names instead of asking the host for its list
  --no-known-shares          when the host will not list its shares, do not ask for the
                             well-known names (it is done by default)
  --rules DIR                Snaffler rule files (.toml) that REPLACE the default rule set
                             (what Snaffler's -p does); the plan passes the operator's own here
                             when the plan says rule_mode replace
  --add-rules DIR            rule files laid OVER the default set: one with a default rule's
                             name takes its place, any other is added in front; the plan passes
                             the operator's own here (rule_files)
  <url> <host>...            the login, then the hosts; the URL's own host is not a target
  -m DIR                     keep every file a rule hit, streamed under DIR, with no size limit
  -l BYTES                   the largest file kept when one is given (Snaffler's -l is 10 MB;
                             here none by default: the plan gives none, the disk is what bounds it)
  --keep-count N             the most files kept in one run (20); beyond it each row says LIMIT
  --users FILE               account names to look for in files' text, one a line (Snaffler's -u)
  --user-min-len N           a name shorter than this is not looked for (Snaffler's 6)
  --dc IP                    the domain controller's address, for a Kerberos login
  --hostnames A=N,B=N        each host's DNS name, for a Kerberos login
  --timeout N                seconds a wait on one connection may last (default 30)
  --dry-run                  open no file: only the rules that need a name, an extension or a path
  --filelist                 write every share, folder and file the walk sees (THE LISTING)
The login is NTLM (smb2+ntlm-password://DOMAIN\\user:password@host or
smb2+ntlm-nt://DOMAIN\\user:<NT hash>@host, the secret percent-encoded; without a domain the
account is a local one) or Kerberos (KERBEROS, below), or none: NFS (below). A directory that is a
reparse point is not entered and a walk stops at forty levels, so a link loop cannot run it
forever. A failure on one host, share, directory or file is one error line; the rest goes on.

NFS. nfs://host/?privport=1&uid=0&gid=0&gids=0 walks the host's NFS exports instead, with CORVUS's
own NFSv3 client (nfsv3.py, beside this file: written from RFC 5531, 1833 and 1813, and nothing
else). NFS has no login here: AUTH_SYS asserts the uid, the gid and up to sixteen more gids the
URL names, and proves nothing; the source port is under 1024 by default, as many servers require.
The exports are the shares (--shares takes their paths), the share rules see each export's last
component (/srv/Users is Users to them), and a line's path is written the NFS way:
host:/export\file (the file's path under the export, with the separators the other lines use).
WHAT IT DOES NOT DO: version 4, RPCSEC_GSS, UDP, and anything a walk does not need (WRITE,
SETATTR, CREATE, REMOVE: the client cannot send them). Over NFS a file is opened for reading by
reading one byte of it (not by ACCESS: the lab's server answered ACCESS with the LOOKUP bit alone
for files it then let be read).

KERBEROS. As the Windows user it runs under, Snaffler needs no choice to make; here the login
is chosen by what the plan holds, and this is the convention of the tools around this one
(tools/fileread.py, tools/secretsdump.py): a password or an NT hash is an NTLM login; an AES
key or a ticket is a Kerberos login. In the URL:
  smb2+kerberos+password://DOMAIN\\user:password@host      (the classifier takes it; the plan
                                                           sends a password as NTLM)
  smb2+kerberos+nt://DOMAIN\\user:<NT hash>@host           (the hash keys an RC4 service ticket)
  smb2+kerberos+aes128://DOMAIN\\user:<32 hex>@host
  smb2+kerberos+aes256://DOMAIN\\user:<64 hex>@host
  smb2+kerberos+ccache://DOMAIN\\user@host                 (the ticket: the file KRB5CCNAME names)
A Kerberos login names the account's domain (it is the realm), is asked of the domain controller
by its address (--dc: this runner resolves no name), and of each host by the DNS name its service
ticket is issued for (--hostnames address=name: the ticket is for cifs/<name>, and an address is
no name to a KDC). The session itself is opened by the host's address. What is missing is said
at the command line and the run ends there, before anything is asked of any host.
NOT YET RUN AGAINST A REAL DOMAIN (2026-12-12): built from impacket's kerberosLogin (read in the
runner image, 0.13.1) and what the other Kerberos tools here do, tested on stand-ins with its
signatures and on the command line; the only server it has reached is the lab's, which is no
domain controller (lab/snaffle/check.sh: the failure of that run, in the words below). An
operator who holds a domain account or a ticket by any legitimate means gives the plan the
depot item (a password, an NT hash, an AES key or a ticket), the domain controller's address
and each host's DNS name.
A Kerberos login that fails is said in plain words (KERBEROS_ERRORS): a clock skew of more than
five minutes is the KDC's refusal 37, and it is named as the clocks and not as a wrong secret,
with the runner's clock to bring into step; an unknown account, an unknown service name (the
host's DNS name wrong, or the host not joined), a refused secret, an expired ticket, and a
controller that does not answer on port 88 each have their line.

WHICH SHARES. Without --shares the host is asked what it shares (NetShareEnum) and every disk
share it names is offered to the share rules, hidden ones included. A share named with --shares is
asked for by name first: one that is not there, or that this login cannot list, is one error line
and is not walked. When the host refuses to list its shares at all, the well-known names are asked
for instead, one request each: SYSVOL and NETLOGON (a domain controller), ADMIN$ and the
administrative share of every drive from C to Z. The ones this login can read are walked; the
ones that are there and refused are named in the error file, which is worth reading: an ADMIN$
that exists says the host is up and its SMB answers, whoever the login is. --no-known-shares
turns that off.

KEEPING FILES (Snaffler's -m and -l). A file that a rule hit is copied out under the directory
given, when it can be read and is no larger than -l; a file with several hit lines is copied once.
With -m a third file is written beside the other two, Snaffler_files_<time>.tsv, one row per file
a rule hit, tab-separated: KEPT, NO ROOM, TOO BIG, UNREADABLE, NOT WRITTEN or LIMIT, the path as
the hit line has it, the size, the limit (0 when none is given), the rules that hit it (joined
with ;), where it was put under the directory (or nothing), its SHA-256 (or nothing), and why it
was not kept (or nothing). The hit line itself is never changed: its text column is the client's,
and it is what the plan seals, so the reason a file was not kept is read from the row, not from
the line.

A kept file is STREAMED from the host into the directory, a chunk at a time (ImpacketHost.stream,
nfsv3.Host.stream), hashed as it goes and written beside its place, then moved there when it is
whole: nothing larger than a chunk is ever in memory, and a file has no size limit. Until
2026-12-12 a kept file was read whole into memory and capped at 48 KiB, because it rode home
inside the job's result; now the plan's job writes it into a hold on the runner's disk and the
core takes it from there (runner.py, "a job's files"). What bounds a keep is the DISK: before a
byte is taken the file's size is stated and the disk is asked, and a file the disk cannot take
with DISK_RESERVE (2 GiB) left free is a NO ROOM row with the numbers; a disk that fills or a
read that breaks mid-file leaves nothing behind (NOT WRITTEN, UNREADABLE: why, and after how
many bytes). The count is the plan's to set: 20 files a run.

ACCOUNT NAMES (Snaffler's -u). Snaffler collects the accounts worth a look from the directory
(those with adminCount, a password that does not expire, no Kerberos pre-authentication, or
trusted for delegation, and any whose name contains sql, svc, service, backup, ccm, scom, opsmgr,
adm, adc, MSOL, adsync, thycotic, secretserver, cyberark or configmgr) and adds each, of at least
six characters, as a regular expression to a rule named KeepConfigRegexRed. This engine reads no
directory: the plan passes the names in a file (--users), picked by the same tests from the
directory the engagement has collected. Snaffler's pattern is a case-insensitive "contains" (its
two groups can both be empty), and is used as it is. KeepConfigRegexRed is not in Snaffler's
default rule set at commit 50ed783, so with those rules Snaffler's own -u adds nothing; here the
names go into that rule if a rule set has it and into a rule of this engine's own otherwise,
KeepDomainUserNames (Red), which runs on every file whose text is read.

A DRY RUN (--dry-run). Nothing is opened and nothing is read: the shares are listed, walked, and
every file is judged by its name, its extension and its path alone. The rules that need a file's
bytes -- a content rule, the certificate rule -- give no line. Three things follow, and each is the
listing's own truth and not Snaffler's: a file this login could not open is reported like any other
(Snaffler opens a file before it reports it); a content library is walked like any directory, its
stored files judged by their stored names and its pointers never read; and account names cannot be
looked for, nor a file kept, so --dry-run with --users or with -m is refused at the command line,
before anything is asked of any host. The run's last line counts what a full run would have done:
"Dry run: no file was opened. Files listed: N. Hit by name or extension: M. Would have been read
for a rule: K."

THE LISTING (--filelist). A fourth file, Snaffler_filelist_<time>.tsv, one row for everything the
walk saw, hit or not: every share it walked (with its comment), every folder it listed -- the ones
its rules told it not to enter and the ones it could not list too -- and every file in them, with
its size and its last-write time. The row is kind, path, size, last write, comment, tab-separated,
lines ending in CRLF; the path is written as the hit lines' paths are, with only a tab or a line
break in a name written \t, \r or \n. A content library is listed by its pointers (DataLib), since
its stored files are reached through them. At most a million rows are written in one run, over
every host; past that one row, Cut, says so. Snaffler.exe has no such file: it is the one thing
the tool this one replaces wrote that is kept for its own sake -- a plan can ask what is on the
shares without a byte of any file leaving the host (--dry-run --filelist).

THE TIMEOUT (--timeout). The seconds any one wait on a connection may last, for every request
over SMB and over NFS: 30 by default. It is a wait for an answer, not a limit on the run.

AN SCCM CONTENT LIBRARY. A share, or a directory, called SCCMContentLib or SCCMContentLib$ is
walked as Snaffler walks it (TreeWalker.WalkSccmTree): not its own files but DataLib, a tree of
small .INI pointers. A pointer that begins with "[File]" and gives Hash=<hex> names the stored
file FileLib\\<first four of the hash>\\<hash>; that file is read and classified under the
pointer's name without .INI (the package's real name), and its line gives the stored file's path
and then #_as_# and the pointer's. Nothing else under the library is walked. A pointer to a file
the server has pruned is passed over in silence, as Snaffler passes it. As in Snaffler's code, a
pointer whose name ends in lower-case .ini is skipped.

WHERE IT HAS RUN. Against Samba lab servers (lab/snaffle/samba.sh) and one user-space NFS server
(nfs-ganesha 4.3, lab/snaffle/ganesha.sh) only, never against a Windows file server, a Windows or
a Linux kernel NFS server, or a real domain. The NFS client was wrong five ways until that server
answered it (nfsv3.py says which), and each is held down by a test now; the lab's tree gives the
golden file over both protocols (lab/snaffle/check.sh). Over SMB, what the real server showed,
2026-12-12, each wrong until then and each held down by a test now: a share name came back with
its terminator and was asked for that way ("not found");
the error class SMBConnection raises has no method of the name the status was read through (a
share that was not there read as "there, and cannot be listed"); a file was opened with the
share's name where impacket wants the share's tree id (three lines were lost); and a mark left in
front of a UTF-16 file's text rode into the line. In three of the four the walk's own stand-in
had answered to the wrong call: the stand-ins now have impacket's signatures, and the lab is what
decides.

STILL NOT WHAT SNAFFLER.EXE DOES: it caps a kept file at 10 MB (-l), where this keeps any size the
disk can take (KEEPING FILES); it collects the account names itself (-u), where the plan passes
them (ACCOUNT NAMES); it reads a config file (-z) and writes JSON (-t). A dry run and a listing
are not Snaffler.exe's at all (the tool this one replaces had them, under the same names, with -l
for the listing: here -l is Snaffler's own). It DOES now follow DFS (--dfs: MS-DFSC referrals,
targets limited to the plan's hosts) and the plan can take its hosts from the collected directory
(acting_snaffle.py: hosts_from_directory); WHAT SNAFFLER.EXE STILL DOES THAT THIS DOES NOT: it
finds its targets in the directory itself and collects the account names itself, as above.

AN OPERATOR'S OWN RULES (read_rule_files, _check_rule). Rules an operator hands a plan are read by
the same reader as a directory of Snaffler's, strictly: whole, each key one this engine reads, each
value one it matches (RULE_SCOPES, RULE_ACTIONS, RULE_LOCATIONS, RULE_LIST_TYPES, RULE_TRIAGES --
what is implemented here, which is less than Snaffler's enumeration on purpose: a rule using
SendToNextScope, EnterArchive, FileContentAsBytes, FileLength or FileMD5 would be accepted, never
act, and look like a rule at work). A content rule must be named by a relay among the files, a
relay's targets must exist, each rule is named once, each pattern must compile. Snaffler's own
default rule files pass this whole but for one: KeepS3UriPrefixInCode is a content rule that no
relay names, so it never runs, here or in Snaffler. Not checked: a pattern that backtracks badly
on a real file (it stalls the run until the job's timeout; Python's regular expressions cannot be
interrupted). The plan checks when the plan is made (tools/snaffle.py); the run reads the files
again from the directory the job wrote them to.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import contextlib
import datetime
import errno
import gc
import hashlib
import ipaddress
import os
import pathlib
import queue
import re
import shutil
import struct
import sys
import tempfile
import threading
import tomllib
from urllib.parse import unquote

RULES_DIR = pathlib.Path(__file__).resolve().parent / "rules" / "snaffler" / "DefaultRules"
SCHEMA = re.compile(r"^smb2\+ntlm-(password|nt)$")
# the Kerberos logins, named as the tools around this one name them: the password, the NT hash
# (an RC4 service ticket), an AES-128 or AES-256 key, or a ticket in the cache KRB5CCNAME names
KERBEROS_SCHEMA = re.compile(r"^smb2\+kerberos\+(password|nt|aes128|aes256|ccache)$")
KEY_LENGTH = {"aes128": 32, "aes256": 64}
FQDN = re.compile(r"^(?!\d+\.\d+\.\d+\.\d+$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?"
                  r"(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)+$")
CLOCK_SKEW = ("the domain controller's clock and this runner's differ by more than five minutes: that is "
              "not a wrong secret, it is the clocks; bring this runner's clock into step and run it again")
MAX_DEPTH = 40
TIMEOUT = 30                    # seconds a wait on one connection may last: impacket's and the NFS client's own
MIB = 1024 * 1024
SIZE_SKIPPED = "Skipped due to file size constraints"
REPARSE_POINT = 0x400
DIRECTORY = 0x10
DISKTREE = 0
UNITS = ("", "Ki", "Mi", "Gi", "Ti", "Pi", "Ei", "Zi")
FILETIME_EPOCH = datetime.datetime(1601, 1, 1)
# what a host answers when asked for a share it does not have (STATUS_BAD_NETWORK_NAME and
# STATUS_OBJECT_NAME_NOT_FOUND); anything else means the share is there
NO_SUCH_SHARE = {0xC00000CC, 0xC0000034}
# asked for by name when a host will not list its shares: SYSVOL and NETLOGON (a domain
# controller), ADMIN$ and the administrative share of every drive from C to Z
WELL_KNOWN = ("SYSVOL", "NETLOGON", "ADMIN$") + tuple(chr(c) + "$" for c in range(ord("C"), ord("Z") + 1))
# an SCCM content library, by the two names it has (a share's, or a directory inside one)
SCCM = ("SCCMContentLib", "SCCMContentLib$")
# DFS referral (MS-DFSC): the IOCTL over SMB2 IPC$, and the referral versions this reads. A DFS
# namespace path is resolved into the target UNC shares it names; every target must already be one
# of the run's hosts (the plan's policy targets), or it is not touched.
FSCTL_DFS_GET_REFERRALS = 0x00060194
DFS_MAX_LEVEL = 4
DFS_MAX_PATHS = 16
DFS_MAX_RESOLVED = 64          # shares resolved per host: a bound on what a server may return
DFS_ENTRY_TARGET = "target"
DFS_ENTRY_NAME_LIST = "name_list"


# -- the rules, as data -----------------------------------------------------------------------


def anchors(kind: str):
    """How a list type turns an entry into a regular expression."""
    if kind == "Exact":
        return lambda entry: "^" + entry + "$"
    if kind == "EndsWith":
        return lambda entry: entry + "$"
    if kind == "StartsWith":
        return lambda entry: "^" + entry
    return lambda entry: entry                  # Regex, Contains: as written


class Rule:
    def __init__(self, row: dict) -> None:
        self.name: str = row.get("RuleName") or ""
        self.scope: str = row.get("EnumerationScope") or ""
        self.action: str = row.get("MatchAction") or ""
        self.relay_targets: list[str] = [str(name) for name in row.get("RelayTargets") or []]
        self.description: str = row.get("Description") or ""
        self.location: str = row.get("MatchLocation") or ""
        self.triage: str = row.get("Triage") or "Gray"
        wrap = anchors(row.get("WordListType") or "Contains")
        self.patterns = [re.compile(wrap(str(word)), re.IGNORECASE) for word in row.get("WordList") or []]

    def matches(self, text: str) -> bool:
        return any(pattern.search(text) for pattern in self.patterns)

    def context(self, text: str, before: int, after: int) -> str:
        """Every match of the rule in the text, each with `before` characters in front of it and
        `after` behind it, joined with CRLF. Empty when nothing matched."""
        found: list[str] = []
        total = 0
        for pattern in self.patterns:
            for match in pattern.finditer(text):
                piece = match.group(0)
                if before > 0:
                    piece = text[max(match.start() - before, 0):match.start()] + piece
                if after > 0:
                    piece += text[match.end():match.end() + after]
                found.append(piece)
                total += len(piece)
                if len(found) >= 100 or total >= 65536:
                    return "\r\n".join(found)
        return "\r\n".join(found)


# Snaffler's -u (domain users): the names it collects are added, each as one regular expression,
# to the rule its options name by default, KeepConfigRegexRed -- which is not in Snaffler's default
# rule set at commit 50ed783 any more (PrepDomainUserRules looks it up, finds nothing, and logs
# "Something went wrong adding domain users to rules"), so with the default rules -u finds nothing
# there. Here the names go into that rule if a rule set has it, and into a rule of this engine's
# own otherwise: one of the content rules, run on every file whose text is read.
USER_RULE = "KeepDomainUserNames"
USER_MIN_LEN = 6                 # Snaffler's DomainUserMinLen
USER_TARGET = "KeepConfigRegexRed"


def user_names(given, min_len: int = USER_MIN_LEN) -> list[str]:
    """The account names worth looking for, as Snaffler keeps them: at least `min_len`
    characters, each once, nothing a line cannot carry."""
    clean = set()
    for name in given:
        name = str(name).strip()
        if len(name) >= min_len and not re.search(r"[\x00-\x1f\x7f]", name):
            clean.add(name)
    return sorted(clean)


def user_patterns(names: list[str], per_pattern: int = 400) -> list[str]:
    """Snaffler's pattern for a name, which is a case-insensitive "contains" (its two groups can
    both be empty): one expression for each group of names, which comes to the same lines."""
    names = [re.escape(name) for name in names]
    return ["(| |'|\")(?:%s)(| |'|\")" % "|".join(names[at:at + per_pattern])
            for at in range(0, len(names), per_pattern)]


class RuleSet:
    def __init__(self, rules: list[Rule]) -> None:
        self.all = {rule.name: rule for rule in rules}
        self.added: list[Rule] = []     # the user-name rule, when one was asked for: see with_users()
        self.shares = [r for r in rules if r.scope == "ShareEnumeration"]
        self.dirs = [r for r in rules if r.scope == "DirectoryEnumeration"]
        self.files = [r for r in rules if r.scope == "FileEnumeration"]
        # run after a file rule has matched and before anything is reported; only Discard exists
        self.post = [r for r in rules if r.scope == "PostMatch"]

    @classmethod
    def read(cls, directory: pathlib.Path) -> list[Rule]:
        """Every rule in every .toml under a directory, in path order, as Snaffler reads one."""
        if not directory.is_dir():
            raise FileNotFoundError(f"no rule directory at {directory}")
        rules = []
        for path in sorted(directory.rglob("*.toml")):
            rules += cls.from_text(path.name, path.read_text(encoding="utf-8", errors="replace"), strict=False)
        return rules

    @classmethod
    def from_text(cls, name: str, text: str, strict: bool = True) -> list[Rule]:
        """The rules in one rule file's text, as Snaffler's rule files hold them: a
        [[ClassifierRules]] array. With `strict` -- for rules an operator hands a plan
        (read_rule_files) -- every rule is in Snaffler's vocabulary and whole, and what is not is
        refused naming the file, the rule and the key; without it, the file is read as data, as
        Snaffler's own rule files are (a key this engine does not know is passed over)."""
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            if not strict:
                raise
            raise ValueError("%s: not TOML a rule file is read from (%s)" % (name, exc)) from exc
        rows = data.get("ClassifierRules")
        if not isinstance(rows, list) or not rows:
            if not strict:
                return []
            raise ValueError("%s: a rule file holds a [[ClassifierRules]] array with at least one rule" % name)
        rules = []
        for number, row in enumerate(rows, 1):
            if not isinstance(row, dict):
                raise ValueError("%s: rule %d is not a table" % (name, number))
            if strict:
                _check_rule(name, number, row)
            rules.append(Rule(row))
        return rules

    @classmethod
    def load(cls, directory: pathlib.Path = RULES_DIR, *, instead: pathlib.Path | None = None,
             extra: pathlib.Path | None = None) -> "RuleSet":
        """Snaffler's default rule set; `instead` is a directory of rules that replaces it (what
        Snaffler's -p does); `extra` is a directory of rules laid over it, where a rule with the
        same name as a default one takes its place and any other is added, in front."""
        rules = cls.read(instead) if instead is not None else cls.read(directory)
        if extra is not None:
            added = cls.read(extra)
            rules = added + [rule for rule in rules if rule.name not in {r.name for r in added}]
        return cls(rules)

    def with_users(self, given, min_len: int = USER_MIN_LEN) -> "RuleSet":
        """Add the account names to look for in files' text, as Snaffler's -u does: into the rule
        it names if this rule set has it, and into a rule of this engine's own otherwise."""
        names = user_names(given, min_len)
        if not names:
            return self
        patterns = user_patterns(names)
        if USER_TARGET in self.all:
            self.all[USER_TARGET].patterns += [re.compile(p, re.IGNORECASE) for p in patterns]
        else:
            rule = Rule({"RuleName": USER_RULE, "EnumerationScope": "ContentsEnumeration", "MatchAction": "Snaffle",
                         "MatchLocation": "FileContentAsString", "WordListType": "Regex", "Triage": "Red",
                         "WordList": patterns,
                         "Description": "an account name the plan asked for, in a file's text (Snaffler's -u)"})
            self.added.append(rule)
            self.all[rule.name] = rule
        return self

    def with_rules(self, files: list, instead: bool) -> "RuleSet":
        """An operator's rule files, (name, text), checked whole and laid over this rule set -- or
        replacing it, as Snaffler's -p does (`instead`). A rule with one of this set's names takes
        its place and any other is added, in front; among the files themselves each rule is named
        once. Nothing is asked of any host before this returns."""
        given = read_rule_files(files, known=set() if instead else set(self.all))
        if instead:
            return RuleSet(given)
        return RuleSet(given + [rule for rule in self.all.values() if rule.name not in {r.name for r in given}])

    @staticmethod
    def _decide(rules: list[Rule], text: str) -> tuple[bool, list[Rule]]:
        """(go on?, the rules to report). A Discard rule that matches ends it for the others."""
        hits = [rule for rule in rules if rule.matches(text)]
        if any(rule.action == "Discard" for rule in hits):
            return False, []
        return True, [rule for rule in hits if rule.action == "Snaffle"]

    def decide_share(self, name: str) -> tuple[bool, list[Rule]]:
        return self._decide(self.shares, "\\\\" + name)

    def decide_dir(self, path: str) -> tuple[bool, list[Rule]]:
        return self._decide(self.dirs, path if path.startswith("\\") else "\\" + path)

    @staticmethod
    def _extension(name: str) -> str:
        """Snaffler's: a .bak is looked through (notes.txt.bak is .txt), and a bare x.bak is .bak.
        The test is on '.bak' as it is spelled: x.BAK is a .BAK file to Snaffler."""
        if name.endswith(".bak"):
            inner = name[:-4]
            return "." + inner.rsplit(".", 1)[-1] if "." in inner else ".bak"
        return "." + name.rsplit(".", 1)[-1] if "." in name else ""

    def decide_file(self, name: str, path: str) -> list[Rule] | None:
        """The file rules that matched, in the rule set's order; None when a Discard rule matched
        or no rule did: such a file is not read."""
        extension = self._extension(name)

        def hit(rule: Rule) -> bool:
            if rule.location == "FileName":
                return rule.matches(name)
            if rule.location == "FileExtension":
                return bool(extension) and rule.matches(extension)
            if rule.location == "FilePath":
                return rule.matches(path)
            return False                     # length and MD5: no rule in the default set has them

        hits = [rule for rule in self.files if hit(rule)]
        if any(rule.action == "Discard" for rule in hits):
            return None
        return [rule for rule in hits if rule.action != "Discard"] or None

    def to_run(self, matched: list[Rule]) -> list[Rule]:
        """What runs on a file: the matched rules with each relay replaced by its targets."""
        out: dict[str, Rule] = {}
        for rule in matched:
            for item in ([self.all[n] for n in rule.relay_targets if n in self.all]
                         if rule.action == "Relay" else [rule]):
                out.setdefault(item.name, item)
        return list(out.values())

    def post_match(self, name: str, path: str) -> bool:
        """Whether one of Snaffler's PostMatch rules names the file: such a file is dropped after
        the rules matched it and before a line is written."""
        for rule in self.post:
            if rule.location == "FileName" and rule.matches(name):
                return True
            if rule.location == "FilePath" and rule.matches(path):
                return True
        return False


# What this classifier implements of a rule's vocabulary, for rules an operator hands a plan. It is
# NOT Snaffler's whole enumeration, and that is the point: Snaffler's MatchAction also has
# SendToNextScope and EnterArchive, and its MatchLocation FileContentAsBytes, FileLength and
# FileMD5 (with a MatchMD5 key), none of which this engine reads. A rule that used one would be
# accepted, never act, and look to the operator like a rule at work; so it is refused at plan time,
# the key named. Snaffler's own default rule set uses none of them (a test holds that).
RULE_KEYS = ("EnumerationScope", "RuleName", "MatchAction", "RelayTargets", "Description", "MatchLocation",
             "WordListType", "MatchLength", "WordList", "Triage")
RULE_SCOPES = ("ShareEnumeration", "DirectoryEnumeration", "FileEnumeration", "ContentsEnumeration", "PostMatch")
RULE_ACTIONS = ("Discard", "Snaffle", "Relay", "CheckForKeys")
RULE_TRIAGES = ("Black", "Red", "Yellow", "Green", "Gray")
RULE_LIST_TYPES = ("Exact", "EndsWith", "StartsWith", "Regex", "Contains")
# where a rule may look, by scope: what the engine matches for that scope and nothing else
RULE_LOCATIONS = {
    "ShareEnumeration": ("ShareName",),
    "DirectoryEnumeration": ("FilePath",),
    "FileEnumeration": ("FileName", "FileExtension", "FilePath"),
    "ContentsEnumeration": ("FileContentAsString",),
    "PostMatch": ("FileName", "FilePath"),
}
RULE_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")


def _check_rule(name: str, number: int, row: dict) -> None:
    """One operator's rule, whole and in the engine's vocabulary, or a ValueError naming the file,
    the rule and the key. What needs the other rules (a relay's targets, a content rule being
    reached) is checked in read_rule_files."""
    where = "%s, rule %d" % (name, number)
    for key in row:
        if key not in RULE_KEYS:
            raise ValueError("%s: %s is not a key this classifier reads (it reads %s)" % (where, key, ", ".join(RULE_KEYS)))

    def said(value) -> str:
        return repr(value) if isinstance(value, (str, int, float, bool)) or value is None else "not a %s" % type(value).__name__

    scope, action = row.get("EnumerationScope"), row.get("MatchAction")
    if scope not in RULE_SCOPES:
        raise ValueError("%s: EnumerationScope must be one of %s (it is %s)" % (where, ", ".join(RULE_SCOPES), said(scope)))
    if action not in RULE_ACTIONS:
        raise ValueError("%s: MatchAction must be one of %s, which is what this classifier implements (it is %s)"
                         % (where, ", ".join(RULE_ACTIONS), said(action)))
    triage = row.get("Triage")
    if triage is not None and triage not in RULE_TRIAGES:
        raise ValueError("%s: Triage must be one of %s (it is %s)" % (where, ", ".join(RULE_TRIAGES), said(triage)))
    rule_name = row.get("RuleName")
    if not isinstance(rule_name, str) or not RULE_NAME.match(rule_name):
        raise ValueError("%s: RuleName is a name of letters, digits, dot, dash or underscore, 80 at most (it is %s)"
                         % (where, said(rule_name)))
    allowed_locations = RULE_LOCATIONS[scope]
    location = row.get("MatchLocation")
    if location is not None and location not in allowed_locations:
        raise ValueError("%s: MatchLocation must be one this classifier matches for %s: %s (it is %s)"
                         % (where, scope, ", ".join(allowed_locations), said(location)))
    if location is None and action != "Relay":
        raise ValueError("%s: MatchLocation is missing (for %s it is one of %s)" % (where, scope, ", ".join(allowed_locations)))
    if action == "CheckForKeys" and scope != "FileEnumeration":
        raise ValueError("%s: CheckForKeys is for a FileEnumeration rule: the file is parsed as a certificate" % where)
    if scope == "ContentsEnumeration" and action != "Snaffle":
        raise ValueError("%s: a ContentsEnumeration rule reports (MatchAction Snaffle); it is reached through a Relay rule" % where)
    if action == "Relay":
        targets = row.get("RelayTargets")
        if not isinstance(targets, list) or not targets or not all(isinstance(t, str) and t for t in targets):
            raise ValueError("%s: a Relay rule names in RelayTargets the rules it hands the file to" % where)
    elif row.get("RelayTargets"):
        raise ValueError("%s: RelayTargets go with a Relay rule" % where)
    words = row.get("WordList")
    if not isinstance(words, list) or not words or not all(isinstance(w, str) and w for w in words):
        raise ValueError("%s: WordList is a list of patterns, at least one" % where)
    kind = row.get("WordListType")
    if kind is not None and kind not in RULE_LIST_TYPES:
        raise ValueError("%s: WordListType must be one of %s (it is %s)" % (where, ", ".join(RULE_LIST_TYPES), said(kind)))
    try:
        Rule(row)
    except re.error as exc:
        raise ValueError("%s: a pattern in WordList does not compile: %s" % (where, exc)) from exc


def read_rule_files(files: list, known: set = frozenset()) -> list[Rule]:
    """An operator's rule files, as (name, text): their rules in the files' order, each checked
    whole and against what THIS classifier implements (_check_rule), each named once among them,
    each relay naming rules that exist, each content rule reached by a relay. `known` is every
    rule name the set has otherwise (the default set's, when these are laid over it). Raises
    ValueError naming the file and the rule. What this cannot see: a pattern that compiles and
    backtracks badly on a real file. That stalls the run until the job's own timeout ends it;
    Python's regular expressions cannot be interrupted, so there is no cheap test for it here."""
    rules: list[Rule] = []
    for name, text in files:
        for number, rule in enumerate(RuleSet.from_text(name, text, strict=True), 1):
            rule.where = "%s, rule %d" % (name, number)
            rules.append(rule)
    names = set(known) | {rule.name for rule in rules}
    counts = collections.Counter(rule.name for rule in rules)
    twice = sorted(name for name, count in counts.items() if count > 1)
    if twice:
        raise ValueError("%s: a rule is named twice among the files (%s); name each once -- a rule with a default's "
                         "name takes its place" % (next(r.where for r in rules if r.name == twice[0]), ", ".join(twice[:5])))
    reached = {target for rule in rules if rule.action == "Relay" for target in rule.relay_targets}
    for rule in rules:
        missing = sorted(set(rule.relay_targets) - names)
        if missing:
            raise ValueError("%s: RelayTargets names a rule that is nowhere: %s" % (rule.where, ", ".join(missing[:5])))
        if rule.scope == "ContentsEnumeration" and rule.name not in reached:
            raise ValueError("%s: a ContentsEnumeration rule runs only through a Relay rule that names it, and none does"
                             % rule.where)
    return rules


# -- the text --------------------------------------------------------------------------------


MARKS = ((b"\xff\xfe\x00\x00", "utf-32-le"), (b"\x00\x00\xfe\xff", "utf-32-be"),
         (b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be"), (b"\xef\xbb\xbf", "utf-8"))


def decode(data: bytes) -> str:
    """A file's text as Snaffler reads it (File.ReadAllText): by the mark at its front -- UTF-8,
    UTF-16 or UTF-32, either byte order -- and UTF-8 without one, a byte that is not UTF-8 read
    as U+FFFD. A file in some other 8-bit encoding keeps its ASCII, and only its other
    characters are lost."""
    for mark, codec in MARKS:
        if data.startswith(mark):
            # the mark says which encoding; it is not the first character (seen on the lab's
            # utf16.ps1: left in place, it rode into the text of every line about the file)
            return data[len(mark):].decode(codec, "replace")
    return data.decode("utf-8", "replace")


# -- the lines --------------------------------------------------------------------------------


def human(num: int) -> str:
    """A size as the plan reads it: 63 -> '63.0B', binary units."""
    size = float(num)
    for unit in UNITS:
        if abs(size) < 1024.0:
            return "%3.1f%sB" % (size, unit)
        size /= 1024.0
    return "%3.1fYiB" % size


def filetime(raw: int) -> str:
    """SMB's last-write time (100 ns since 1601) as a plain UTC timestamp, microseconds kept."""
    return (FILETIME_EPOCH + datetime.timedelta(microseconds=raw // 10)).isoformat()


def escape(text: str) -> str:
    """One line's worth. A carriage return goes first and is doubled with every other backslash:
    the order the lines were written in before this tool, kept so that they read the same."""
    return (text.replace("\r", "\\r").replace("\\", "\\\\").replace("\t", "\\t")
            .replace("\n", "\\n"))


def line(now: str, kind: str, rule: Rule, unc: str, size: int = 0, last_write: str = "",
         context: str = "") -> str:
    """One result line, without its CRLF. A share and a directory carry no size and no time."""
    measured = (str(size), human(size), last_write) if kind == "File" else ("0", "", "")
    return "%s\t[%s]\t%s\t%s\tR\t%s\t%s\t%s\t%s\t%s" % (
        now, kind, rule.triage, rule.name, *measured, _plain(unc), escape(context))


def _plain(text: str) -> str:
    """A path or a comment for one row: only a tab and a line break are written another way, and
    no backslash is (the path reads as the hit lines' paths do)."""
    return text.replace("\t", "\\t").replace("\r", "\\r").replace("\n", "\\n")


def error_line(host: str, what: str) -> str:
    said = re.sub(r"[\x00-\x1f\x7f]", " ", str(what))[:400].strip()
    return "ERROR\t%s\t%s" % (host, said)


def clean(text: str) -> str:
    """Text as a server sent it, up to its terminator: a NUL after a share's name is padding, and
    asking for 'share\\0' by name is asking for a share that is not there."""
    return text.split("\x00", 1)[0]


def status_of(exc: Exception) -> int | None:
    """The NT status an SMB error carries, as a number; None when it carries none. impacket raises
    one of two classes for it and they do not agree on the name: SMBConnection's has
    getErrorCode() (a number), the SMB 2/3 layer's has get_error_code() (the status field as
    bytes). The first version of this looked for the second name only, so on the lab server every
    well-known share that was not there read as 'there, and cannot be listed' (2026-12-12)."""
    for name in ("getErrorCode", "get_error_code"):
        getter = getattr(exc, name, None)
        if not callable(getter):
            continue
        code = getter()
        if isinstance(code, dict):
            code = code.get("Status")
        if isinstance(code, (bytes, bytearray)):
            code = int.from_bytes(code[:4], "little") if len(code) == 4 else None
        return code if isinstance(code, int) else None
    return None


def reason(exc: Exception) -> str:
    said = str(exc).strip().splitlines()
    return (said[0] if said else type(exc).__name__)[:300]


def utcnow() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None).isoformat()


# -- certificates: Snaffler's one CheckForKeys rule ---------------------------------------------------
#
# RelayCertByExtension names six extensions; a file of one of them is parsed as a certificate and
# reported whatever it turns out to be, in Snaffler's words for what it found (FileClassifier.x509Match
# at commit 50ed783): PasswordBlank, PasswordCracked: <the guess>, HasPassword, LookNearbyFor.txtFiles,
# HasPrivateKey, NoPasswordRequired, IsCACert, the key usages, the enhanced key usages, Subject:, Issuer:,
# Expiry:. The guesses are Snaffler's own list (Options.CertPasswords at that commit; GPL-3.0
# data like its rule files, rules/snaffler/NOTICE.md) and then the file's name without its
# extension.

CERT_PASSWORDS = ("", "password", "mimikatz", "1234", "abcd", "secret", "MyPassword", "myPassword",
                  "MyClearTextPassword", "ThePasswordToKeyonPFXFile", "P@ssw0rd", "testpassword",
                  "@OurPassword1", "@de08nt2128", "changeme", "changeit", "SolarWinds.R0cks")
PKCS12 = (".pfx", ".p12", ".pk12", ".pkcs12")
# X509KeyUsageExtension.KeyUsages as .NET prints it: the flags in the order of their values
KEY_USAGES = (("EncipherOnly", "encipher_only"), ("CrlSign", "crl_sign"), ("KeyCertSign", "key_cert_sign"),
              ("KeyAgreement", "key_agreement"), ("DataEncipherment", "data_encipherment"),
              ("KeyEncipherment", "key_encipherment"), ("NonRepudiation", "content_commitment"),
              ("DigitalSignature", "digital_signature"), ("DecipherOnly", "decipher_only"))
# the enhanced key usages .NET has a friendly name for
EKU_NAMES = {
    "1.3.6.1.5.5.7.3.1": "Server Authentication", "1.3.6.1.5.5.7.3.2": "Client Authentication",
    "1.3.6.1.5.5.7.3.3": "Code Signing", "1.3.6.1.5.5.7.3.4": "Secure Email",
    "1.3.6.1.5.5.7.3.5": "IP Security End System", "1.3.6.1.5.5.7.3.6": "IP Security Tunnel Termination",
    "1.3.6.1.5.5.7.3.7": "IP Security User", "1.3.6.1.5.5.7.3.8": "Time Stamping",
    "1.3.6.1.5.5.7.3.9": "OCSP Signing", "1.3.6.1.4.1.311.10.3.1": "Microsoft Trust List Signing",
    "1.3.6.1.4.1.311.10.3.2": "Microsoft Time Stamping", "1.3.6.1.4.1.311.10.3.3": "Microsoft Server Gated Crypto",
    "1.3.6.1.4.1.311.10.3.4": "Encrypting File System", "1.3.6.1.4.1.311.10.3.12": "Document Signing",
    "1.3.6.1.4.1.311.10.3.13": "Microsoft Signature Verification",
    "1.3.6.1.5.5.8.2.2": "iKE Intermediate", "2.16.840.1.113730.4.1": "Netscape Server Gated Crypto",
}
PEM_BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----", re.DOTALL)


def cert_reasons(data: bytes, name: str, passwords: tuple = CERT_PASSWORDS) -> list[str]:
    """What a certificate file is, in Snaffler's words; empty when it is nothing in particular
    (and Snaffler reports such a file too, with nothing beside it)."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.serialization import pkcs12
    except ImportError:
        return ["NotInspected"]
    reasons: list[str] = []
    cert, key, bare = None, None, False
    try:
        if name.lower().endswith(PKCS12):
            try:
                key, cert, _ = pkcs12.load_key_and_certificates(data, None)
                bare = True
            except ValueError:              # it wants a password
                for guess in (*passwords, name.rsplit(".", 1)[0]):
                    try:
                        key, cert, _ = pkcs12.load_key_and_certificates(data, guess.encode())
                    except ValueError:
                        continue
                    reasons.append("PasswordBlank" if guess == "" else "PasswordCracked: " + guess)
                    break
                if not reasons:
                    reasons += ["HasPassword", "LookNearbyFor.txtFiles"]
        else:
            for block in PEM_BLOCK.finditer(data):
                kind = block.group(1).decode()
                if kind == "CERTIFICATE" and cert is None:
                    cert = x509.load_pem_x509_certificate(block.group(0))
                elif kind.endswith("PRIVATE KEY") and key is None:
                    try:
                        key = serialization.load_pem_private_key(block.group(0), password=None)
                        bare = True
                    except (ValueError, TypeError):    # encrypted: this login has no password for it
                        pass
            if cert is None and key is None and PEM_BLOCK.search(data) is None:
                cert = x509.load_der_x509_certificate(data)
    except Exception:  # noqa: BLE001 -- not a certificate, or not one this library reads: nothing to say
        pass
    if key is not None:
        reasons.append("HasPrivateKey")
        if bare:
            reasons.append("NoPasswordRequired")
        if cert is not None:
            reasons += _cert_facts(cert)
    return reasons


def _cert_facts(cert) -> list[str]:
    from cryptography import x509

    facts = ["Subject:" + _distinguished(cert.subject)]
    for extension in cert.extensions:
        value = extension.value
        if isinstance(value, x509.BasicConstraints):
            if value.ca:
                facts.append("IsCACert")
        elif isinstance(value, x509.KeyUsage):
            facts.append(", ".join(shown for shown, flag in KEY_USAGES if _usage(value, flag)) or "None")
        elif isinstance(value, x509.ExtendedKeyUsage):
            facts.append("|".join(EKU_NAMES.get(oid.dotted_string, oid.dotted_string) for oid in value))
        elif isinstance(value, x509.SubjectAlternativeName):
            facts.append(", ".join(_san(part) for part in value))
    facts.append("Expiry:" + cert.not_valid_after_utc.strftime("%Y-%m-%d %H:%M:%S"))
    facts.append("Issuer:" + _distinguished(cert.issuer))
    return facts


def _usage(value, flag: str) -> bool:
    try:
        return bool(getattr(value, flag))
    except ValueError:          # encipher-only and decipher-only exist only with key agreement
        return False


def _distinguished(name) -> str:
    """A subject or an issuer as .NET writes it: CN=x, O=y, most specific first."""
    try:
        return ", ".join(re.split(r"(?<!\\),", name.rfc4514_string()))
    except (ValueError, AttributeError):   # an attribute with no short name
        return str(name)


def _san(part) -> str:
    """One subject alternative name as .NET prints it ('DNS Name=host.example.com')."""
    kind = {"DNSName": "DNS Name", "RFC822Name": "Email Address",
            "UniformResourceIdentifier": "URL"}.get(type(part).__name__, type(part).__name__)
    value = getattr(part, "value", "")
    return kind + "=" + (_distinguished(value) if hasattr(value, "rfc4514_string") else str(value))


# the line every share this login can list gets, Green, with its comment: Snaffler writes one for
# each (its ShareResult), and none of the tools this one stands beside did
READABLE = Rule({"RuleName": "ReadableShare", "Triage": "Green"})


# -- what a host looks like: three calls, so the walk runs without a server in the tests -------

class Entry:
    __slots__ = ("name", "is_dir", "size", "mtime", "attributes")

    def __init__(self, name: str, is_dir: bool, size: int = 0, mtime: int = 0, attributes: int = 0) -> None:
        self.name, self.is_dir, self.size, self.mtime = name, bool(is_dir), size, mtime
        self.attributes = attributes if attributes else (DIRECTORY if is_dir else 0)


class _TooLarge(Exception):
    pass


class _NotWritten(Exception):
    """The disk refused a chunk of a file being kept (keep_file): told apart from the host's read
    breaking, which is an OSError too."""
    pass


def _drop(path: pathlib.Path | None) -> None:
    """Remove a file if it is there, whatever else is going on (a kept file's partial)."""
    if path is not None:
        with contextlib.suppress(OSError):
            path.unlink()


def make_host(host: str, login: dict, name: str = "", timeout: int = TIMEOUT):
    """The session a host is walked through: impacket's SMB, or CORVUS's own NFSv3 client
    (nfsv3.py, beside this file; found by path because this module also runs as a script)."""
    if login.get("nfs"):
        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
        from turboharness.nfsv3 import Host
        return Host(host, login["nfs"], Entry, timeout=timeout)
    return ImpacketHost(host, login, name, timeout)


def not_there(exc: Exception) -> bool:
    """Whether a host answered that a thing is not there: SMB's two statuses for it, or NFS's
    NFS3ERR_NOENT (seen as an error line from the lab's NFS server on a pointer to a pruned file)."""
    if status_of(exc) in NO_SUCH_SHARE:
        return True
    return getattr(exc, "where", None) == "NFS" and str(getattr(exc, "said", "")).startswith("status 2 (")


def root_of(session, host: str, share: str) -> str:
    """How a share is written on a line: \\\\host\\share over SMB, host:/export over NFS."""
    return session.root(share) if hasattr(session, "root") else "\\\\" + host + chr(92) + share


# -- DFS referrals (MS-DFSC) ------------------------------------------------------------------------
#
# A DFS namespace path (\\domain\namespace\link) is not a share on the host it names: the host
# answers a referral request with the UNC shares that hold the data. The request is one SMB2 IOCTL
# (FSCTL_DFS_GET_REFERRALS) on IPC$; the response is the referral header and its entries, with the
# strings at offsets from each entry's start. Only entries that name a target are walked; a domain
# or DC referral (a name list) is reported, not followed (it names other servers, not shares).
# Nothing here connects anywhere: resolve_dfs() only maps referrals onto hosts the plan already
# allowed.

_DFS_PATH = re.compile(r"^\\\\[^\\/\x00-\x1f\x7f]+\\[^\\/\x00-\x1f\x7f]+(?:\\[^\\\x00-\x1f\x7f]*)?$")


def dfs_path(value: str) -> str:
    """A DFS namespace path as the referral request wants it: one leading backslash, then
    domain\\namespace\\link. The input is the UNC form (\\\\domain\\namespace\\link)."""
    value = str(value).strip().rstrip("\\")
    if not value or len(value) > 512 or "," in value or not _DFS_PATH.match(value):
        raise ValueError("a DFS path is \\\\domain\\namespace\\link (up to 512 characters, no comma)")
    return "\\" + value.lstrip("\\")


def dfs_request(path: str, level: int = DFS_MAX_LEVEL) -> bytes:
    """REQ_GET_DFS_REFERRAL (MS-DFSC 2.2.2): the highest version understood, then the path as a
    null-terminated UTF-16LE string."""
    if level not in (1, 2, 3, 4):
        raise ValueError("a DFS referral level is 1 to 4")
    return struct.pack("<H", level) + dfs_path(path).encode("utf-16-le") + b"\x00\x00"


def _utf16_at(buffer: bytes, offset: int, limit: int | None = None) -> tuple[str | None, int]:
    """The null-terminated UTF-16LE string at `offset`, and the offset just past its terminator.
    None when the offset is zero or past the entry (an absent string, not an empty one)."""
    end = len(buffer) if limit is None else min(limit, len(buffer))
    if offset <= 0 or offset + 2 > end:
        return None, offset
    stop = offset
    while stop + 1 < end and buffer[stop:stop + 2] != b"\x00\x00":
        stop += 2
    try:
        text = buffer[offset:stop].decode("utf-16-le", errors="replace")
    except UnicodeDecodeError:  # pragma: no cover -- errors="replace" makes this unreachable
        text = ""
    return text, min(stop + 2, end)


def parse_dfs_response(data: bytes) -> dict:
    """RESP_GET_DFS_REFERRAL (MS-DFSC 2.2.4) -> {path_consumed, number_of_referrals, flags,
    entries}. Each entry is either a target ({kind: "target", network_address, dfs_path,
    alt_path, server_type, flags, ttl, version}) or a domain/DC name list ({kind: "name_list",
    special_name, expanded_names}). A malformed response is a ValueError, never a partial walk."""
    data = bytes(data or b"")
    if len(data) < 8:
        raise ValueError("a DFS referral response is shorter than its 8-byte header")
    path_consumed, count, flags = struct.unpack_from("<HHI", data, 0)
    entries: list[dict] = []
    at = 8
    for number in range(count):
        if at + 4 > len(data):
            raise ValueError("DFS referral entry %d runs past the response" % (number + 1))
        version, size = struct.unpack_from("<HH", data, at)
        if size < 4 or at + size > len(data):
            raise ValueError("DFS referral entry %d (version %d, size %d) runs past the response"
                             % (number + 1, version, size))
        entry = data[at:at + size]
        if version == 1:
            if size < 8:
                raise ValueError("DFS referral entry %d is shorter than a version 1 entry" % (number + 1))
            server_type, entry_flags = struct.unpack_from("<HH", entry, 4)
            share, _ = _utf16_at(entry, 8)
            entries.append({"kind": DFS_ENTRY_TARGET, "version": 1, "size": size,
                            "server_type": server_type, "flags": entry_flags, "ttl": 0,
                            "dfs_path": None, "alt_path": None, "network_address": share})
        elif version == 2:
            if size < 22:
                raise ValueError("DFS referral entry %d is shorter than a version 2 entry" % (number + 1))
            server_type, entry_flags = struct.unpack_from("<HH", entry, 4)
            ttl = struct.unpack_from("<I", entry, 12)[0]
            path_off, alt_off, net_off = struct.unpack_from("<HHH", entry, 16)
            entries.append({"kind": DFS_ENTRY_TARGET, "version": 2, "size": size,
                            "server_type": server_type, "flags": entry_flags, "ttl": ttl,
                            "dfs_path": _utf16_at(entry, path_off, size)[0],
                            "alt_path": _utf16_at(entry, alt_off, size)[0],
                            "network_address": _utf16_at(entry, net_off, size)[0]})
        elif version in (3, 4):
            if size < 18:
                raise ValueError("DFS referral entry %d is shorter than a version 3 entry" % (number + 1))
            server_type, entry_flags = struct.unpack_from("<HH", entry, 4)
            ttl = struct.unpack_from("<I", entry, 8)[0]
            first, second, third = struct.unpack_from("<HHH", entry, 12)
            if entry_flags & 0x0002:   # NameListReferral: a domain or DC referral, not a share
                special, _ = _utf16_at(entry, first, size)
                expanded, cursor = [], third
                for _ in range(second):
                    name, cursor = _utf16_at(entry, cursor, size)
                    if not name:
                        break
                    expanded.append(name)
                entries.append({"kind": DFS_ENTRY_NAME_LIST, "version": version, "size": size,
                                "server_type": server_type, "flags": entry_flags, "ttl": ttl,
                                "special_name": special, "expanded_names": expanded})
            else:
                entries.append({"kind": DFS_ENTRY_TARGET, "version": version, "size": size,
                                "server_type": server_type, "flags": entry_flags, "ttl": ttl,
                                "dfs_path": _utf16_at(entry, first, size)[0],
                                "alt_path": _utf16_at(entry, second, size)[0],
                                "network_address": _utf16_at(entry, third, size)[0]})
        else:
            raise ValueError("DFS referral entry %d is version %d, which this reads not (1 to 4)"
                             % (number + 1, version))
        at += size
    return {"path_consumed": path_consumed, "number_of_referrals": count, "flags": flags, "entries": entries}


def _target_share(network_address: str | None) -> tuple[str, str] | None:
    """A referral's NetworkAddress (\\\\server\\share, sometimes with one leading backslash or a
    deeper path) -> (server, share). None when it names no share this asks for: the server or the
    share empty, a control character in either, or a share beyond SMB's 80 characters."""
    if not network_address:
        return None
    parts = [part for part in str(network_address).strip().lstrip("\\").split("\\") if part != ""]
    if len(parts) < 2:
        return None
    server, share = parts[0].strip(), parts[1].strip()
    if not server or not share or len(share) > 80:
        return None
    if re.search(r"[\x00-\x1f\x7f]", server + share):
        return None
    return server, share


def _target_address(network_host: str, allowed: dict[str, str],
                    by_name: dict[str, str], short: dict[str, list[str]]) -> str | None:
    """The allowed address a referral target names, or None. It matches an address the plan
    allowed directly, a configured DNS name, or a short name that one configured host bears."""
    host = network_host.strip().rstrip(".").lower()
    if host in allowed:
        return allowed[host]
    address = by_name.get(host)
    if address and address.lower() in allowed:
        return allowed[address.lower()]
    hits = short.get(host.split(".")[0], [])
    if len(set(hits)) == 1 and hits[0].lower() in allowed:
        return allowed[hits[0].lower()]
    return None


def resolve_dfs(session, paths: list[str], hosts: list[str],
                names: dict[str, str] | None = None) -> tuple[dict[str, list[str]], list[str]]:
    """Ask `session` (a DFS root target, normally the domain controller) for every path's
    referral, and map each target UNC share onto the run's hosts. Returns ({address: [share, ...]},
    [error line, ...]).

    The scope fence is here: a referral to a server that is not one of `hosts` (the plan's policy
    targets, whatever their DNS names) is refused and never connected to. A domain/DC referral (a
    name list, not a share) is reported and not followed: the caller names a namespace server."""
    allowed = {str(host).strip().lower(): str(host) for host in hosts}
    by_name = {str(name).strip().lower().rstrip("."): str(address)
               for address, name in (names or {}).items()}
    short: dict[str, list[str]] = collections.defaultdict(list)
    for name, address in by_name.items():
        short[name.split(".")[0]].append(address)
    server = getattr(session, "host", None) or (hosts[0] if hosts else "dfs")
    extra: dict[str, list[str]] = {}
    said: list[str] = []
    capped = False
    for path in paths:
        try:
            response = session.dfs_referrals(path)
        except Exception as exc:  # noqa: BLE001 -- one path's failure is a line, not the run's end
            said.append(error_line(server, "DFS %s: %s" % (path, reason(exc))))
            continue
        for entry in response.get("entries") or []:
            if entry.get("kind") == DFS_ENTRY_NAME_LIST:
                named = entry.get("expanded_names") or []
                said.append(error_line(server, "DFS %s: a domain/DC referral%s, not a share: ask a namespace "
                                       "server for the link" % (path, (" to " + ", ".join(named[:4])) if named else "")))
                continue
            target = _target_share(entry.get("network_address"))
            if target is None:
                said.append(error_line(server, "DFS %s: a referral target with no share (%r)"
                                       % (path, entry.get("network_address"))))
                continue
            network_host, share = target
            address = _target_address(network_host, allowed, by_name, short)
            if address is None:
                said.append(error_line(server, "DFS %s: target %s is not one of the plan's hosts (scope): "
                                       "not walked" % (path, network_host)))
                continue
            shares = extra.setdefault(address, [])
            if len(shares) >= DFS_MAX_RESOLVED:
                if not capped:
                    said.append(error_line(server, "DFS: a host resolved more than %d shares; the rest are "
                                           "not walked" % DFS_MAX_RESOLVED))
                    capped = True
                continue
            if share.lower() not in {name.lower() for name in shares}:
                shares.append(share)
    return {address: shares for address, shares in extra.items() if shares}, said


class ImpacketHost:
    """One SMB session to one host: list shares, list a directory, read a file. impacket is
    imported here and only here."""
    protocol = "smb"           # what decides whether the well-known names mean anything on this host

    def __init__(self, host: str, login: dict, name: str = "", timeout: int = TIMEOUT) -> None:
        """`host` is the address; `name` the host's DNS name, which a Kerberos login needs and NTLM
        does not (the address again when none was given). `timeout` is the seconds a wait on this
        connection may last (impacket's own, for every request)."""
        self.host, self.login = host, login
        self.user, self.secret, self.domain = login["user"], login["secret"], login["domain"]
        self.by_hash, self.kerberos = login["by_hash"], login["kerberos"]
        self.name = (name or host) if login["kerberos"] else host
        self.timeout = max(timeout, 1)
        self.conn = None

    def connect(self) -> None:
        from impacket.smbconnection import SMBConnection

        # the session is opened by the host's address; the name is what a Kerberos service ticket
        # names (cifs/<name>), and impacket builds that from the first argument
        conn = SMBConnection(self.name, self.host, sess_port=445, timeout=self.timeout)
        if self.kerberos:
            kerberos_login(conn, self.login, self.user, self.domain)
        elif self.by_hash:
            conn.login(self.user, "", self.domain, "", self.secret)
        else:
            conn.login(self.user, self.secret, self.domain)
        self.conn = conn

    def close(self) -> None:
        try:
            if self.conn is not None:
                self.conn.close()
        except Exception:  # noqa: BLE001 -- closing a broken session is best effort
            pass
        self.conn = None

    def dfs_referrals(self, path: str) -> dict:
        """The referral for a DFS namespace path (MS-DFSC): one IOCTL on IPC$, parsed. SMB1 has no
        such IOCTL; the run says so rather than reporting an empty namespace."""
        server = self.conn.getSMBServer()
        if not hasattr(server, "ioctl"):
            raise ValueError("DFS referrals need an SMB2 or SMB3 connection, and this host speaks SMB1")
        tree = self.conn.connectTree("IPC$")
        try:
            # FSCTL_DFS_GET_REFERRALS: no input file, the REQ_GET_DFS_REFERRAL as the input blob
            raw = server.ioctl(tree, None, FSCTL_DFS_GET_REFERRALS, 0, dfs_request(path),
                               maxOutputResponse=65535)
        finally:
            with contextlib.suppress(Exception):
                self.conn.disconnectTree(tree)
        return parse_dfs_response(raw)

    def list_shares(self) -> list[tuple[str, str]]:
        """The host's own list (NetShareEnum over srvsvc): the disk shares, hidden ones included,
        each as (name, comment). Which of them are walked is the share rules' decision, not this
        one's."""
        found = []
        for share in self.conn.listShares():
            if int(share["shi1_type"]) & 0x0FFFFFFF != DISKTREE:
                continue
            try:
                remark = str(share["shi1_remark"])
            except Exception:  # noqa: BLE001 -- an entry without a comment field has no comment
                remark = ""
            found.append((str(share["shi1_netname"]), remark))
        return found

    def root(self, share: str) -> str:
        return "\\\\" + self.host + chr(92) + share

    def can_read(self, share: str, path: str) -> None:
        """Open a file for reading and close it again; raises when it cannot be opened. Snaffler
        reports a file its rules name only if it can open it, whatever it then reads. impacket
        opens by the share's tree id, as its own getFile does (the lab's first run of this passed
        the share's name and a keyword of its own: both refused, and three lines were lost)."""
        tree = self.conn.connectTree(share)
        handle = self.conn.openFile(tree, path, desiredAccess=0x0001, shareMode=7)   # read data; shared
        self.conn.closeFile(tree, handle)

    def entry(self, share: str, path: str) -> Entry | None:
        """One file's or directory's own listing, or None when the host has no such thing."""
        for item in self.conn.listPath(share, path):
            name = item.get_longname()
            if name in (".", ".."):
                continue
            attributes = int(item.get_attributes())
            return Entry(name, bool(attributes & DIRECTORY), int(item.get_filesize()),
                         int(item.get_mtime()), attributes)
        return None

    def share_exists(self, name: str) -> bool | str:
        """Whether a share can be listed: True when it can, False when the host says there is no
        such share, and a sentence when it is there but refused ("exists, but: ...")."""
        try:
            self.conn.listPath(name, "*")
            return True
        except Exception as exc:  # noqa: BLE001 -- the status code says which of the three it is
            if status_of(exc) in NO_SUCH_SHARE:
                return False
            return "cannot be listed: " + reason(exc)

    def list_dir(self, share: str, path: str) -> list[Entry]:
        entries = []
        for item in self.conn.listPath(share, path + "\\*" if path else "*"):
            name = item.get_longname()
            if name in (".", ".."):
                continue
            attributes = int(item.get_attributes())
            entries.append(Entry(name, bool(attributes & DIRECTORY), int(item.get_filesize()),
                                 int(item.get_mtime()), attributes))
        return entries

    def read(self, share: str, path: str, limit: int) -> bytes | None:
        """A file's bytes, or None when it turned out larger than the limit. The file is never
        written anywhere: it is in this process's memory until the rules have run on it."""
        held = bytearray()

        def take(data: bytes) -> None:
            held.extend(data)
            if len(held) > limit:
                raise _TooLarge()

        try:
            self.conn.getFile(share, path, take, shareAccessMode=7)   # read, write and delete shared
        except _TooLarge:
            self.close()                     # the read was cut short: start a clean session
            self.connect()
            return None
        return bytes(held)

    def stream(self, share: str, path: str, sink) -> int:
        """Hand a file to `sink`, a chunk at a time, and return how many bytes it is: for a file
        that is kept (-m), which may be gigabytes and is never held in memory. impacket's own
        getFile with a callback; what the host refuses it raises. Periodic cyclic GC bounds RSS
        on multi-GiB transfers where impacket's SMB3 read loop leaves cyclic packet objects."""
        given = {"size": 0, "chunks": 0}

        def take(data: bytes) -> None:
            given["size"] += len(data)
            given["chunks"] += 1
            sink(data)
            if given["chunks"] % 16 == 0:
                gc.collect()

        self.conn.getFile(share, path, take, shareAccessMode=7)   # read, write and delete shared
        return given["size"]


# -- the walk ---------------------------------------------------------------------------------

KEEP_LIMIT = 0                   # Snaffler's -l (MaxSizeToSnaffle) is 10 MB; here a file has no size limit
KEEP_COUNT = 20                 # the most files one run keeps; the plan's own bound is the same
FILELIST_MAX = 1_000_000        # the most rows one run lists (--filelist), over every host; then one row says Cut
DISK_RESERVE = 2 * 1024 ** 3    # what the disk keeps free after a kept file is written (the plan's own reserve too)


class Options:
    def __init__(self, *, maxfile: int = 10 * MIB, before: int = 0, after: int = 0,
                 shares: list[str] | None = None, known_shares: bool = True,
                 keep_dir: pathlib.Path | None = None, keep_limit: int = KEEP_LIMIT, keep_count: int = KEEP_COUNT,
                 dry_run: bool = False, filelist: bool = False, disk_reserve: int = DISK_RESERVE,
                 dfs_paths: list[str] | None = None) -> None:
        self.maxfile, self.before, self.after, self.shares = maxfile, before, after, list(shares or [])
        # DFS namespace paths (--dfs) and the shares they resolved to, by host address. A host
        # with resolved shares walks those, as if --shares had named them.
        self.dfs_paths = list(dfs_paths or [])
        self.extra_shares: dict[str, list[str]] = {}
        self.known_shares = known_shares
        # keeping matched files (-m): streamed into keep_dir; keep_limit bytes each at most when one is
        # given with -l (0: none), keep_count of them, and the disk must have room for each
        self.keep_dir, self.keep_limit, self.keep_count = keep_dir, max(keep_limit, 0), max(keep_count, 0)
        self.disk_reserve = max(disk_reserve, 0)
        self.kept: list[pathlib.Path] = []
        self.keep_lock, self._keeping = threading.Lock(), 0
        # a dry run (--dry-run) opens no file: every rule that needs a file's bytes gives no line
        self.dry_run = dry_run
        # --filelist: a row for every share, folder and file the walk sees, at most FILELIST_MAX
        self.filelist = filelist
        self.listed, self.list_lock, self.list_cut = 0, threading.Lock(), False

    def list(self, out: queue.Queue, kind: str, unc: str, entry: Entry | None = None, note: str = "") -> None:
        """One row of the listing, when the run lists: kind, path, size, last write, and a share's
        comment. The path is written as a hit line's is (no backslash doubled); a tab or a line
        break in a name is written \t, \r, \n, so the row stays one row."""
        if not self.filelist:
            return
        with self.list_lock:
            if self.listed >= FILELIST_MAX:
                if not self.list_cut:
                    self.list_cut = True
                    out.put(("listed", "Cut\t%d\tthe listing stopped here: it is the most one run writes" % FILELIST_MAX))
                return
            self.listed += 1
        if entry is None:
            out.put(("listed", "\t".join((kind, _plain(unc), "", "", _plain(note)))))
        elif entry.is_dir:
            out.put(("listed", "\t".join((kind, _plain(unc), "", ""))))
        else:
            out.put(("listed", "\t".join((kind, _plain(unc), str(entry.size), filetime(entry.mtime)))))


class Stats:
    def __init__(self) -> None:
        self.files = 0          # files read
        self.size = 0           # their bytes
        self.skipped = 0        # files too large to read
        self.kept = 0           # files copied out (-m)
        self.seen = 0           # files the walk listed
        self.hit = 0            # files a rule named without their bytes (a hit in a dry run too)
        self.read_for = 0       # files a content or certificate rule would have read (a dry run says so)

    def take(self, other: "Stats") -> None:
        for name in ("files", "size", "skipped", "kept", "seen", "hit", "read_for"):
            setattr(self, name, getattr(self, name) + getattr(other, name))

    def said(self, opt: Options | None = None) -> str:
        """The run's last line. A dry run counts what it listed; otherwise what it read (the line
        the tool this one replaces wrote, unchanged), with the listing's count when there is one."""
        dry_run, filelist = bool(opt and opt.dry_run), bool(opt and opt.filelist)
        if dry_run:
            return ("Dry run: no file was opened. Files listed: %s. Hit by name or extension: %s. "
                    "Would have been read for a rule: %s" % (self.seen, self.hit, self.read_for))
        said = ("Total files downloaded: %s Totaling %s Skipped %s files because of size constraints"
                % (self.files, human(self.size), self.skipped))
        if filelist:
            said += " Listed: %s files" % self.seen
        return said


def _listed(names) -> list[tuple[str, str]]:
    """The shares to walk as (name, comment), each cut at its terminator. A host, or a stand-in,
    that gives names alone is read as names without comments."""
    found = []
    for item in names:
        name, comment = item if isinstance(item, (tuple, list)) else (item, "")
        found.append((clean(str(name)), clean(str(comment))))
    return found


def classify_host(session, host: str, rules: RuleSet, opt: Options, out: queue.Queue,
                  gate: threading.Semaphore | None = None, stats: Stats | None = None) -> None:
    """Walk one host's shares and queue ("hit", line) or ("error", line) for everything found."""
    stats = stats if stats is not None else Stats()
    requested = list(dict.fromkeys([*opt.shares, *opt.extra_shares.get(host, [])]))
    if requested:
        found = []
        for share in requested:
            answer = _ask(session, share)
            if answer is True:
                found.append(share)
            else:   # False (no such share) or why it cannot be listed: said once, and not walked
                out.put(("error", error_line(host, "%s: %s" % (share, "no such share" if answer is False else answer))))
    else:
        try:
            found = session.list_shares()
        except Exception as exc:  # noqa: BLE001 -- a host that will not say is said of, not fatal
            out.put(("error", error_line(host, "could not list the shares: " + reason(exc))))
            # SYSVOL, ADMIN$ and the drive shares are Windows': asked for over SMB only (over NFS
            # a host that will not say what it exports has nothing else to be asked)
            found = well_known(session, host, out) if opt.known_shares and getattr(session, "protocol", "smb") == "smb" else []
    for share, comment in _listed(found):
        scan, share_rules = rules.decide_share(leaf(share))
        if scan:
            walk(session, host, share, "", rules, opt, out, gate, stats, 0, share_rules, comment)


def leaf(share: str) -> str:
    """The name the share rules see: a share's own name over SMB (Users, ADMIN$), and over NFS the
    last component of the export's path (/srv/Users -> Users), which is the name its directory has."""
    return share.rsplit("/", 1)[-1]


def _ask(session, share: str) -> bool | str:
    """Whether a share by name can be listed: True, False (no such share), or why it cannot be."""
    try:
        return session.share_exists(share)
    except Exception as exc:  # noqa: BLE001 -- a probe that fails is a share not walked
        return "cannot be listed: " + reason(exc)


def well_known(session, host: str, out: queue.Queue) -> list[str]:
    """The shares a Windows host has by name whether or not it will list them: SYSVOL and NETLOGON
    on a domain controller, ADMIN$ and every drive's administrative share. Asked for by name, one
    request each, when the host has refused to say what it shares. That refusal was the end of the
    road for every tool this one stands beside: they found nothing on such a host."""
    found, there, unsaid = [], [], []
    for name in WELL_KNOWN:
        try:
            answer = session.share_exists(name)
        except Exception as exc:  # noqa: BLE001 -- a probe that broke off says nothing about the share
            answer = None
            unsaid.append(name)
        if answer is True:
            found.append(name)
        elif answer:
            there.append(name)           # it is there, and this login may not look inside
    out.put(("error", error_line(host, "the share list was refused: tried %d well-known names; can be read: %s; "
                                      "there but not listable: %s; no answer: %s"
                                  % (len(WELL_KNOWN), ", ".join(found) or "none", ", ".join(there) or "none",
                                     ", ".join(unsaid) or "none"))))
    return found


def walk(session, host: str, share: str, path: str, rules: RuleSet, opt: Options, out: queue.Queue,
         gate, stats: Stats, depth: int, share_rules: tuple = (), comment: str = "") -> None:
    """Walk a directory under a share. At the top (depth 0, the share's root) the share's own
    lines come first, as Snaffler writes them: one for each share rule that matched, and one Green
    line for the share itself with its comment, for every share this login can list."""
    if depth > MAX_DEPTH:
        out.put(("error", error_line(host, "stopped at %d levels deep: %s\\%s" % (MAX_DEPTH, root_of(session, host, share), path))))
        return
    unc_dir = root_of(session, host, share) + ("\\" + path if path else "")
    try:
        entries = session.list_dir(share, path)
    except Exception as exc:  # noqa: BLE001 -- an unreadable directory is reported and stepped over
        out.put(("error", error_line(host, "could not list %s: %s" % (unc_dir, reason(exc)))))
        return
    if depth == 0:
        for rule in share_rules:
            out.put(("hit", line(utcnow(), "Share", rule, unc_dir)))
        out.put(("hit", line(utcnow(), "Share", READABLE, unc_dir, context=comment)))
        opt.list(out, "Share", unc_dir, note=comment)
        if leaf(share) in SCCM and not opt.dry_run:   # the content library is walked by its pointers, not its files
            sccm(session, host, share, "", "", rules, opt, out, gate, stats, depth + 1)
            return
    for entry in entries:
        rel = path + "\\" + entry.name if path else entry.name
        unc = unc_dir + "\\" + entry.name
        if entry.is_dir:
            opt.list(out, "Dir", unc)
            if entry.name in SCCM and not opt.dry_run:
                sccm(session, host, share, rel, "", rules, opt, out, gate, stats, depth + 1)
                continue
            descend, dir_rules = rules.decide_dir(unc)
            if not descend:
                continue
            for rule in dir_rules:
                out.put(("hit", line(utcnow(), "Dir", rule, unc)))
            if not entry.attributes & REPARSE_POINT:   # a link: entering it is how a walk circles
                walk(session, host, share, rel, rules, opt, out, gate, stats, depth + 1)
            continue
        stats.seen += 1
        opt.list(out, "File", unc, entry)
        scan_file(session, host, share, rel, entry, rules, opt, out, gate, stats)


def sccm(session, host: str, share: str, library: str, under: str, rules: RuleSet, opt: Options,
         out: queue.Queue, gate, stats: Stats, depth: int) -> None:
    """An SCCM content library, as Snaffler walks it: not the library's own files but DataLib, a
    tree of small .INI pointers, each naming a stored file by its hash. The stored file is read and
    classified under the pointer's name -- the package's real name -- and its line gives the file's
    path and then, after #_as#, the name it was classified as. Nothing else under the library is
    walked; the directories' rules still apply inside DataLib.
    `library` is the library's own path under the share ("" when the share is the library) and
    `under` the directory being walked, below DataLib ("" at the top of it)."""
    if depth > MAX_DEPTH:
        out.put(("error", error_line(host, "stopped at %d levels deep: %s\\DataLib\\%s" % (MAX_DEPTH, root_of(session, host, share) + ("\\" + library if library else ""), under))))
        return
    root = library + "\\DataLib" if library else "DataLib"
    where = root + "\\" + under if under else root
    unc_dir = root_of(session, host, share) + "\\" + where
    try:
        entries = session.list_dir(share, where)
    except Exception as exc:  # noqa: BLE001 -- an unreadable directory is reported and stepped over
        out.put(("error", error_line(host, "could not list %s: %s" % (unc_dir, reason(exc)))))
        return
    stored_in = library + "\\FileLib" if library else "FileLib"     # beside DataLib, under the library's root
    folders = []
    for entry in entries:
        unc = unc_dir + "\\" + entry.name
        if entry.is_dir:
            opt.list(out, "Dir", unc)
            descend, dir_rules = rules.decide_dir(unc)
            if descend:
                for rule in dir_rules:
                    out.put(("hit", line(utcnow(), "Dir", rule, unc)))
                if not entry.attributes & REPARSE_POINT:
                    folders.append(entry.name)
            continue
        if not entry.name.endswith(".INI"):        # Snaffler's test, as it is written: lower case is skipped
            continue
        stats.seen += 1
        opt.list(out, "File", unc, entry)
        try:
            pointer = _read(session, share, where + "\\" + entry.name, opt, gate, stats)
        except Exception:  # noqa: BLE001 -- a pointer that cannot be read points at nothing for us
            continue
        if pointer is None or not pointer.startswith(b"[File]"):
            continue
        found = re.search(rb"Hash=([0-9A-Fa-f]+)", pointer)
        if not found:
            continue
        rel = stored_in + "\\" + found.group(1)[:4].decode() + "\\" + found.group(1).decode()
        try:
            stored = session.entry(share, rel)
        except Exception as exc:  # noqa: BLE001 -- a pointer to a file the server has pruned is
            if not_there(exc):       # the usual thing in an old content library, over either protocol
                continue
            out.put(("error", error_line(host, "could not find %s: %s" % (
                root_of(session, host, share) + "\\" + rel, reason(exc)))))
            continue
        if stored is None or stored.is_dir:
            continue
        scan_file(session, host, share, rel, stored, rules, opt, out, gate, stats, alt=unc[:-4])
    for name in folders:
        sccm(session, host, share, library, under + "\\" + name if under else name, rules, opt, out, gate, stats, depth + 1)


class _Sink:
    """What one file's scan writes: everything passes straight on to the walk's queue, and the
    hit lines and their rule names are kept beside, for keeping the file (-m)."""
    __slots__ = ("out", "hits", "rules")

    def __init__(self, out: queue.Queue) -> None:
        self.out, self.hits, self.rules = out, [], []

    def put(self, item) -> None:
        if item[0] == "hit":
            self.hits.append(item[1])
            self.rules.append(item[1].split("\t")[3])
        self.out.put(item)


def scan_file(session, host: str, share: str, rel: str, entry: Entry, rules: RuleSet, opt: Options,
              out: queue.Queue, gate, stats: Stats, alt: str = "") -> None:
    """One file against the rules, then -- when a directory was given to keep files in -- the
    file kept there, or a row saying why it was not. A dry run stops at the name (_scan_by_name)."""
    sink = _Sink(out)
    if opt.dry_run:
        _scan_by_name(session, host, share, rel, entry, rules, opt, sink, stats, alt)
        return
    _scan_file(session, host, share, rel, entry, rules, opt, sink, gate, stats, alt)
    if opt.keep_dir is not None and sink.hits:
        keep_file(session, host, share, rel, entry, opt, sink, gate, stats)


def _scan_by_name(session, host: str, share: str, rel: str, entry: Entry, rules: RuleSet, opt: Options,
                  out: "_Sink", stats: Stats, alt: str = "") -> None:
    """One file by its name, extension and path alone, as a dry run does it: nothing is opened, so
    every rule that needs the file's bytes -- a content rule, the certificate rule -- gives no line,
    and a file this login could not open is reported like any other (it is listed; Snaffler would
    have opened it first and reported nothing). The run's last line counts the files a full run
    would have read."""
    unc = root_of(session, host, share) + "\\" + rel
    name, path, shown = entry.name, unc, unc
    if alt:
        name, path, shown = alt.rsplit("\\", 1)[-1], alt, unc + "#_as_#" + alt
    matched = rules.decide_file(name, path)
    if matched is None or rules.post_match(name, path):
        return
    keys = [rule for rule in matched if rule.action == "CheckForKeys"]
    run = rules.to_run([rule for rule in matched if rule.action != "CheckForKeys"])
    contents = [rule for rule in run if rule.scope == "ContentsEnumeration"]
    if keys or (contents and entry.size <= opt.maxfile):
        stats.read_for += 1
    named = [rule for rule in run if rule.scope != "ContentsEnumeration"]
    if named:
        stats.hit += 1
    when = filetime(entry.mtime)
    for rule in named:
        out.put(("hit", line(utcnow(), "File", rule, shown, entry.size, when)))


def keep_file(session, host: str, share: str, rel: str, entry: Entry, opt: Options, sink: _Sink, gate,
              stats: Stats) -> None:
    """Snaffler's -m: a file that a rule hit is copied out when it can be read. It is STREAMED
    from the host into the directory given, a chunk at a time, and never held whole in memory,
    so it has no size limit (Snaffler's -l is 10 MB; -l given here sets one, and there is none by
    default): what bounds it is the disk, which is asked before a byte is taken and must keep
    `disk_reserve` free after the file. One row goes to the kept-files file
    (Snaffler_files_<time>.tsv) saying what became of it -- KEPT with where it was put and its
    SHA-256, or NO ROOM with what is free, what is kept in reserve and the file's size, or TOO
    BIG when -l was given, or UNREADABLE (the read broke), or NOT WRITTEN (the disk filled), or
    LIMIT when the run's count is used up. A read that breaks leaves nothing behind: the file is
    written beside its place and moved there only when it is whole. The hit line itself is left
    as it is: its text column is the client's, and it is what the plan seals; the row is where
    the plan reads why a file was not kept."""
    unc = sink.hits[0].split("\t")[8]
    rules_hit = ";".join(dict.fromkeys(sink.rules))

    def row(status: str, kept: str = "", digest: str = "", why: str = "") -> None:
        sink.out.put(("file", "\t".join((
            status, _plain(unc), str(entry.size), str(opt.keep_limit),
            _plain(rules_hit), _plain(kept), digest, _plain(why)))))

    def _safe_parts(parts: list[str]) -> list[str] | None:
        cleaned: list[str] = []
        for part in parts:
            if not part or part in (".", "..") or "/" in part or "\\" in part or "\x00" in part:
                return None
            if len(part) >= 2 and part[1] == ":" and part[0].isalpha():
                return None
            cleaned.append(part)
        return cleaned

    share_leaf = leaf(share)
    rel_parts = [part for part in rel.split("\\") if part]
    safe_head = _safe_parts([host, share_leaf])
    safe_rel = _safe_parts(rel_parts)
    if safe_head is None or safe_rel is None or not safe_rel:
        return row("NOT WRITTEN", why="refused unsafe remote path")
    keep_root = opt.keep_dir.resolve()
    target = keep_root.joinpath(*safe_head, *safe_rel)
    try:
        resolved = target.resolve()
        if not resolved.is_relative_to(keep_root) or resolved == keep_root:
            return row("NOT WRITTEN", why="refused remote path outside keep directory")
    except OSError as exc:
        return row("NOT WRITTEN", why=reason(exc))

    with opt.keep_lock:
        if len(opt.kept) + opt._keeping >= opt.keep_count:
            return row("LIMIT", why="over the count: at most %d files are kept in one run" % opt.keep_count)
        if opt.keep_limit and entry.size > opt.keep_limit:
            return row("TOO BIG", why="over the size limit: %s, the limit is %s" % (human(entry.size), human(opt.keep_limit)))
        opt._keeping += 1

    try:
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            free = shutil.disk_usage(str(target.parent)).free
        except OSError as exc:
            return row("NOT WRITTEN", why=reason(exc))
        budget = free - opt.disk_reserve
        if budget < entry.size:
            return row("NO ROOM", why="the disk has %s free and keeps %s in reserve, and the file is %s" % (
                human(free), human(opt.disk_reserve), human(entry.size)))
        given = {"size": 0, "digest": hashlib.sha256()}
        partial: pathlib.Path | None = None
        try:
            handle = tempfile.NamedTemporaryFile(mode="wb", dir=target.parent, prefix="th-", suffix=".part", delete=False)
            partial = pathlib.Path(handle.name)
        except OSError as exc:
            return row("NOT WRITTEN", why=reason(exc))

        def write(data: bytes) -> None:
            next_size = given["size"] + len(data)
            if opt.keep_limit and next_size > opt.keep_limit:
                err = OSError(errno.EFBIG, "stream exceeded size limit")
                raise _NotWritten(err) from err
            if next_size > budget:
                err = OSError(errno.ENOSPC, "stream exceeded free disk reserve")
                raise _NotWritten(err) from err
            try:
                handle.write(data)
            except OSError as exc:              # the disk's own refusal, told apart from a broken read
                raise _NotWritten(exc) from exc
            given["digest"].update(data)
            given["size"] = next_size

        def abandon() -> None:
            """Close what was open and remove the partial: nothing left beside the file's place (on
            Windows an open file cannot be removed, so closing comes first)."""
            with contextlib.suppress(OSError):
                handle.close()
            _drop(partial)

        try:                                     # the read: the host's to break
            if gate is None:                     # one file at a time per gate, as every read is
                session.stream(share, rel, write)
            else:
                with gate:
                    session.stream(share, rel, write)
        except _NotWritten as exc:               # the disk refused a chunk
            abandon()
            refused = exc.__cause__
            if isinstance(refused, OSError) and refused.errno == errno.EFBIG:
                return row("TOO BIG", why="over the size limit: %s, the limit is %s" % (
                    human(given["size"]), human(opt.keep_limit)))
            said = "the disk filled" if isinstance(refused, OSError) and refused.errno == errno.ENOSPC else reason(refused)
            return row("NOT WRITTEN", why=said + (" after %s" % human(given["size"]) if given["size"] else ""))
        except Exception as exc:                 # noqa: BLE001 -- the read broke; said of, the partial removed
            abandon()
            return row("UNREADABLE", why=reason(exc) + (" after %s" % human(given["size"]) if given["size"] else ""))
        try:                                     # the end of the writing: the disk's again
            with handle:
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(partial, target)
        except OSError as exc:
            abandon()
            _drop(target)
            return row("NOT WRITTEN", why=reason(exc))
        with opt.keep_lock:
            opt.kept.append(target)
        stats.kept += 1
        # where it was put, as one string with forward slashes whatever the run's own system writes
        row("KEPT", kept="/".join(safe_head + safe_rel), digest=given["digest"].hexdigest())
    finally:
        with opt.keep_lock:
            opt._keeping -= 1


def _scan_file(session, host: str, share: str, rel: str, entry: Entry, rules: RuleSet, opt: Options,
               out: "_Sink", gate, stats: Stats, alt: str = "") -> None:
    """One file against the rules, as Snaffler's FileScanner does it, with `alt` the name it is
    classified under instead of its own (an SCCM pointer's name: the line then carries both).
    What comes of it, in Snaffler's order:
      * a Discard rule, or a PostMatch rule, that names it: nothing;
      * the rules that matched by name, extension or path are reported WITHOUT the file being
        read, at any size; when content rules would have looked inside and the file is too large,
        those lines say so (the text "Skipped due to file size constraints");
      * a relay's content rules run when the file is small enough, and each that finds something
        is a line; the relay rule itself is never one;
      * the certificate rule reports every file of those extensions, with what the file is;
      * a file that cannot be opened is reported nowhere as a hit (Snaffler's doing): with -e it
        is one error line."""
    unc = root_of(session, host, share) + "\\" + rel
    name, path, shown = entry.name, unc, unc
    if alt:
        name, path, shown = alt.rsplit("\\", 1)[-1], alt, unc + "#_as_#" + alt
    matched = rules.decide_file(name, path)
    if matched is None:
        return
    if rules.post_match(name, path):
        return
    keys = [rule for rule in matched if rule.action == "CheckForKeys"]
    run = rules.to_run([rule for rule in matched if rule.action != "CheckForKeys"])
    named = [rule for rule in run if rule.scope != "ContentsEnumeration"]
    contents = [rule for rule in run if rule.scope == "ContentsEnumeration"]
    if contents and rules.added:          # the account names, in every file whose text is read
        contents = contents + rules.added
    when = filetime(entry.mtime)
    if entry.size > opt.maxfile:
        stats.skipped += 1
        for rule in named + keys:       # the certificate rule looks inside every file of any size in Snaffler
            out.put(("hit", line(utcnow(), "File", rule, shown, entry.size, when,
                                 SIZE_SKIPPED if contents or rule in keys else "")))
        return
    if not contents and not keys:
        try:
            if gate is None:
                session.can_read(share, rel)
            else:
                with gate:
                    session.can_read(share, rel)
        except Exception as exc:  # noqa: BLE001 -- listed, and not this login's to open
            out.put(("error", error_line(host, "could not open %s: %s" % (shown, reason(exc)))))
            return
        for rule in named:
            out.put(("hit", line(utcnow(), "File", rule, shown, entry.size, when)))
        return
    data = b""
    if entry.size:
        try:
            data = _read(session, share, rel, opt, gate, stats)
        except Exception as exc:  # noqa: BLE001 -- a locked or vanished file is said of and left
            out.put(("error", error_line(host, "could not read %s: %s" % (shown, reason(exc)))))
            return
        if data is None:             # it grew between the listing and the read
            stats.skipped += 1
            for rule in named:
                out.put(("hit", line(utcnow(), "File", rule, shown, entry.size, when, SIZE_SKIPPED)))
            return
    else:
        try:
            session.can_read(share, rel)
        except Exception as exc:  # noqa: BLE001 -- listed, and not this login's to open
            out.put(("error", error_line(host, "could not open %s: %s" % (shown, reason(exc)))))
            return
    text = decode(data)
    for rule in keys:
        out.put(("hit", line(utcnow(), "File", rule, shown, entry.size, when, ",".join(cert_reasons(data, name)))))
    for rule in named + contents:
        if rule.scope != "ContentsEnumeration":
            found = ""                   # the name or extension itself matched: no text to show
        else:
            found = rule.context(text, opt.before, opt.after)
            if not found:
                continue                 # a content rule that found nothing is no line
        out.put(("hit", line(utcnow(), "File", rule, shown, entry.size, when, found)))


def _read(session, share: str, rel: str, opt: Options, gate, stats: Stats):
    """A file's bytes up to the limit (None when it is larger), one file at a time per gate, and
    counted as read. Raises what the host answered when it could not be read."""
    if gate is None:
        data = session.read(share, rel, opt.maxfile)
    else:
        with gate:
            data = session.read(share, rel, opt.maxfile)
    if data is not None:
        stats.files += 1
        stats.size += len(data)
    return data


# -- the command line -------------------------------------------------------------------------


def parse_url(url: str) -> dict:
    """The login at the front of the command line, and nothing else. NTLM:
      smb2+ntlm-password://DOMAIN\\user:password@host
      smb2+ntlm-nt://DOMAIN\\user:<NT hash>@host
    Kerberos (the host is the first target; the run needs --dc and every host's DNS name):
      smb2+kerberos+password://DOMAIN\\user:password@host
      smb2+kerberos+nt://DOMAIN\\user:<NT hash>@host
      smb2+kerberos+aes128://DOMAIN\\user:<32 hex>@host
      smb2+kerberos+aes256://DOMAIN\\user:<64 hex>@host
      smb2+kerberos+ccache://DOMAIN\\user@host      (the ticket: the file KRB5CCNAME names)
    The secret is percent-encoded. A Kerberos login names the account's domain: it is the realm."""
    scheme, _, rest = url.partition("://")
    if scheme == "nfs":
        return parse_nfs_url(url)
    kind = ""
    if not SCHEMA.match(scheme):
        found = KERBEROS_SCHEMA.match(scheme)
        if not found:
            raise ValueError("the login is smb2+ntlm-password://, smb2+ntlm-nt:// or smb2+kerberos-"
                             "+password|nt|aes128|aes256|ccache://")
        kind = found.group(1)
    account, _, host = rest.rpartition("@")
    name, _, secret = account.partition(":")
    domain, _, user = name.rpartition("\\")
    if not user or not host:
        raise ValueError("the login is <scheme>://DOMAIN\\user[:secret]@host")
    if kind == "ccache":
        if secret:
            raise ValueError("a ticket login carries no secret: smb2+kerberos+ccache://DOMAIN\\user@host")
    elif not secret:
        raise ValueError("the login is <scheme>://DOMAIN\\user:secret@host")
    if kind and not domain:
        raise ValueError("a Kerberos login names the account's domain: <scheme>://DOMAIN\\user@host")
    secret = unquote(secret)
    if kind in KEY_LENGTH and not re.fullmatch(r"[0-9a-fA-F]{%d}" % KEY_LENGTH[kind], secret):
        raise ValueError("an %s key is %d hex characters" % (kind.upper(), KEY_LENGTH[kind]))
    return {"user": user, "secret": secret, "domain": domain, "host": host,
            "by_hash": scheme.endswith("-nt"), "kerberos": kind or None, "dc": None, "nfs": None}


NFS_KEYS = ("privport", "uid", "gid", "gids")
YES, NO = ("1", "true", "yes", "on"), ("0", "false", "no", "off")


def parse_nfs_url(url: str) -> dict:
    """nfs://host/?privport=1&uid=0&gid=0&gids=1,2 -- the form pySnaffler took for its -n. NFS
    has no login here: AUTH_SYS asserts a uid and gids, and the source port is a privileged one
    by default, as many servers require. No path: the exports are asked of the server."""
    _, _, rest = url.partition("://")
    where, _, query = rest.partition("?")
    host = where.strip().rstrip("/")
    if "@" in host:
        raise ValueError("an NFS URL carries no login (nfs://host/?...): AUTH_SYS asserts a uid, it proves nothing")
    if not host or "/" in host or chr(92) in host:
        raise ValueError("an NFS URL is nfs://host/?privport=1&uid=0&gid=0&gids=0: the host, and no path")
    settings = {"uid": 0, "gid": 0, "gids": [], "privport": True}
    for word in [part for part in query.split("&") if part.strip()]:
        key, _, value = word.partition("=")
        key, value = key.strip().lower(), value.strip()
        if key not in NFS_KEYS:
            raise ValueError("an NFS URL takes privport, uid, gid and gids, and %r is none of them" % key)
        if key == "privport":
            if value.lower() not in YES + NO:
                raise ValueError("privport is 1 or 0")
            settings["privport"] = value.lower() in YES
        elif key == "gids":
            settings["gids"] = [_gid_number(part) for part in value.split(",") if part.strip()][:16]
        else:
            settings[key] = _gid_number(value)
    return {"user": "", "secret": "", "domain": "", "host": host, "by_hash": False, "kerberos": None,
            "dc": None, "nfs": settings}


def _gid_number(text: str) -> int:
    if not text.isdigit() or not 0 <= int(text) < 2 ** 32:
        raise ValueError("uid, gid and gids are numbers from 0 to 4294967295, and %r is not one" % text)
    return int(text)


def host_names(text: str) -> dict[str, str]:
    """--hostnames "address=DNS name,address=DNS name": what a Kerberos login names each target by."""
    names = {}
    for item in text.split(","):
        item = item.strip()
        if not item:
            continue
        address, _, name = item.partition("=")
        address, name = address.strip(), name.strip().rstrip(".").lower()
        try:
            address = str(ipaddress.ip_address(address))
        except ValueError:
            raise ValueError("--hostnames gives address=DNS name, and %r is not an address" % address) from None
        if not FQDN.match(name) or name.replace(".", "").isdigit():
            raise ValueError("--hostnames gives address=DNS name, and %r is not a host's DNS name" % name)
        names[address] = name
    return names


def kerberos_needs(login: dict, hosts: list[str], dc: str | None, names: dict[str, str], *, has_dfs: bool = False) -> str | None:
    """What the run still needs before anything is asked of any host, or None. A Kerberos login
    asks the KDC by address (this runner resolves no name) and names each host by the DNS name
    its service ticket is issued for (cifs/<name>): an address is no name to a KDC."""
    if login.get("nfs"):
        if dc is not None or names:
            return "--dc and --hostnames go with a Kerberos login only: an NFS URL has no login"
        return None
    if not login.get("kerberos"):
        if dc is not None or (names and not has_dfs):
            return "--dc and --hostnames go with a Kerberos login only"
        return None
    if dc is None:
        return "a Kerberos login needs --dc: the domain controller's address (this runner resolves no name)"
    try:
        ipaddress.ip_address(dc)
    except ValueError:
        return "--dc is the domain controller's address, and %r is not one (this runner resolves no name)" % dc
    missing = [host for host in hosts if host not in names]
    if missing:
        return ("a Kerberos login needs each host's DNS name, the one its service ticket is issued for: "
                "--hostnames %s" % ",".join("%s=fs01.domain.example" % host for host in missing[:2]))
    return None


def kerberos_arguments(login: dict) -> dict:
    """What SMBConnection.kerberosLogin is given for this login, besides the user and the domain."""
    kind = login["kerberos"]
    if kind == "ccache":
        return {"password": "", "kdcHost": login["dc"], "useCache": True}
    if kind in KEY_LENGTH:
        return {"password": "", "aesKey": login["secret"], "kdcHost": login["dc"], "useCache": False}
    if kind == "nt":
        return {"password": "", "nthash": login["secret"], "kdcHost": login["dc"], "useCache": False}
    return {"password": login["secret"], "kdcHost": login["dc"], "useCache": False}


def kerberos_login(conn, login: dict, user: str, domain: str) -> None:
    """SMBConnection.kerberosLogin for this login, with the two failures of a ticket that are no
    KDC's answer said for what they are. impacket reads the ticket from the file KRB5CCNAME names
    and, finding none, quietly goes on to ask the KDC with empty hands (seen on the lab's server,
    which is no domain controller: the line blamed the controller); and a file that does not read
    as a cache comes out of it as a bare unpacking error."""
    if login["kerberos"] == "ccache" and not os.path.isfile(os.environ.get("KRB5CCNAME", "")):
        raise ValueError("no ticket: KRB5CCNAME names no file here, and a ticket login is the cache it names")
    try:
        conn.kerberosLogin(user, domain=domain, **kerberos_arguments(login))
    except Exception as exc:  # noqa: BLE001 -- sorted below by what kind of failure it is
        if type(exc).__module__.split(".")[-1] == "kerberosv5" or status_of(exc) is not None \
                or "SessionError" in type(exc).__name__:
            raise                    # the KDC's answer, or the host's: said in words by explain()
        if login["kerberos"] == "ccache":
            raise ValueError("the ticket's cache did not read as one (%s): the file KRB5CCNAME names is "
                             "not a Kerberos credential cache, or not one this library reads" % reason(exc)) from exc
        raise


# What a Kerberos login that does not work means, by the protocol's error code (RFC 4120). impacket
# raises it on an object with getErrorCode(); 37, the clock skew, is the one that reads like a
# wrong password everywhere else.
KERBEROS_ERRORS = {
    6: "the domain has no account named {user}@{domain}: the domain controller does not know that principal",
    7: "the domain has no service named cifs/{name}: the host's DNS name is wrong, or the host is not joined to the domain",
    10: "the domain controller does not serve the domain {domain}: check the account's domain and the controller's address",
    24: "the domain controller refused the secret: that password, hash or key is not the account's",
    14: "the domain controller would not take that key's type for this account",
    32: "the ticket has expired",
    44: "the ticket is not valid yet: this runner's clock is behind the domain controller's by more than a few minutes",
    37: CLOCK_SKEW,
}
UNREACHABLE = ("connection refused", "no route to host", "timed out", "unreachable", "network is unreachable",
               "name or service not known", "errno 111", "errno 113", "errno 110", "errno 101")


def explain(exc: Exception, login: dict, name: str) -> str:
    """A failed login in plain words, with what the server said after it."""
    said = reason(exc)
    # impacket's KerberosError (krb5.kerberosv5) carries the protocol's code; the session error
    # that SMBConnection raises for the host's refusal carries an NT status, and is not read here
    kerberos = type(exc).__module__.split(".")[-1] == "kerberosv5" or type(exc).__name__ == "KerberosError"
    getter = getattr(exc, "getErrorCode", None)
    if callable(getter) and kerberos:
        try:
            code = getter()
        except Exception:  # noqa: BLE001 -- an error that will not say its code is just its text
            code = None
        if code in KERBEROS_ERRORS:
            return "%s (%s)" % (KERBEROS_ERRORS[code].format(user=login.get("user", ""), domain=login.get("domain", ""),
                                                              name=name), said)
    dc = login.get("dc")
    if dc is not None:
        low = str(exc).lower()
        if isinstance(exc, (TimeoutError, ConnectionRefusedError)) or any(word in low for word in UNREACHABLE):
            return "the domain controller at %s did not answer on port 88, or the host did not answer: %s" % (dc, said)
    return said


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="shareclass", description="CORVUS's share classifier (Snaffler's rules).")
    parser.add_argument("--no-progress", action="store_false", help="accepted: this tool prints no progress")
    parser.add_argument("-e", "--errors", action="store_true", help="write failures to the error file too")
    parser.add_argument("-w", "--worker-count", type=int, default=100, help="hosts walked at once")
    parser.add_argument("--dl-total", type=int, default=20, help="files read at once, over every host")
    parser.add_argument("--dl-per-machine", type=int, default=5, help="accepted; a host reads one file at a time")
    parser.add_argument("--maxfile", type=int, default=10 * MIB, help="the most bytes read from a file")
    parser.add_argument("--chars-before-match", type=int, default=0, help="characters shown before each match")
    parser.add_argument("--chars-after-match", type=int, default=0, help="characters shown after each match")
    parser.add_argument("-b", "--base-path", default="snaffler_downloads", help="accepted and created; unused")
    parser.add_argument("-o", "--out-file", default=".", help="where the two files are written")
    parser.add_argument("--shares", default="", help="share names to walk, comma-separated, instead of the host's list")
    parser.add_argument("--dfs", default="",
                        help="DFS namespace paths (\\\\domain\\namespace\\link), comma-separated: resolve each "
                             "through a host and walk the target shares, only on the hosts given")
    parser.add_argument("--no-known-shares", action="store_true",
                        help="when the host will not list its shares, do not ask for the well-known names")
    parser.add_argument("--dc", default="",
                        help="the domain controller's address, for a Kerberos login (the KDC is asked by address)")
    parser.add_argument("--hostnames", default="",
                        help="address=DNS name for each host a Kerberos login names: the name its service ticket is for")
    parser.add_argument("-m", "--keep", default="",
                        help="keep every file a rule hit, under this directory, up to -l bytes each (Snaffler's -m)")
    parser.add_argument("-l", "--keep-limit", type=int, default=KEEP_LIMIT,
                        help="the largest file kept, in bytes (Snaffler's -l; the plan passes 49152)")
    parser.add_argument("--keep-count", type=int, default=KEEP_COUNT,
                        help="the most files kept in one run; beyond it each hit's file gets a LIMIT row")
    parser.add_argument("--users", default="",
                        help="a file of account names to look for in files' text, one a line (Snaffler's -u)")
    parser.add_argument("--user-min-len", type=int, default=USER_MIN_LEN,
                        help="a name shorter than this is not looked for (Snaffler's DomainUserMinLen)")
    parser.add_argument("--dry-run", action="store_true",
                        help="open no file: list the shares and apply the rules that need a name, extension or path only")
    parser.add_argument("--filelist", action="store_true",
                        help="write every share, folder and file the walk sees to Snaffler_filelist_<time>.tsv")
    parser.add_argument("--timeout", type=int, default=TIMEOUT,
                        help="seconds a wait on one connection may last, for every request (default %d)" % TIMEOUT)
    parser.add_argument("--rules", default="",
                        help="a directory of Snaffler rule files (.toml) that replaces the default rule set")
    parser.add_argument("--add-rules", default="",
                        help="a directory of Snaffler rule files (.toml) laid over the default rule set: "
                             "a rule with a default's name takes its place, any other is added")
    parser.add_argument("url", help="smb2+ntlm-password://DOMAIN\\user:password@host or smb2+ntlm-nt://DOMAIN\\user:hash@host")
    parser.add_argument("targets", nargs="*", help="the hosts to classify")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        login = parse_url(args.url)
    except ValueError as exc:
        print("shareclass: %s" % exc, file=sys.stderr)
        return 2
    hosts = list(dict.fromkeys(args.targets or [login["host"]]))
    login["dc"] = args.dc.strip() or None
    try:
        dfs_paths = [path.strip() for path in args.dfs.split(",") if path.strip()]
        if len(dfs_paths) > DFS_MAX_PATHS:
            raise ValueError("--dfs takes at most %d namespace paths" % DFS_MAX_PATHS)
        for path in dfs_paths:
            dfs_path(path)  # validated here, before anything is asked of any host
    except ValueError as exc:
        print("shareclass: %s" % exc, file=sys.stderr)
        return 2
    try:
        names = host_names(args.hostnames)
        need = kerberos_needs(login, hosts, login["dc"], names, has_dfs=bool(dfs_paths))
    except ValueError as exc:
        need = str(exc)
    if need:
        print("shareclass: %s" % need, file=sys.stderr)
        return 2
    if dfs_paths and login.get("nfs"):
        # a referral is asked over SMB and names SMB shares; an NFS run has neither
        print("shareclass: --dfs resolves SMB shares and goes with an SMB login, not an NFS URL",
              file=sys.stderr)
        return 2
    if args.dry_run and (args.keep or args.users):
        # both need a file's bytes, and a dry run opens none: said before anything is asked of a host
        print("shareclass: --dry-run opens no file, so it can keep none (-m) and look for no account name "
              "in any text (--users): drop --dry-run, or drop %s" % ("-m" if args.keep else "--users"), file=sys.stderr)
        return 2
    try:
        rules = RuleSet.load(instead=pathlib.Path(args.rules) if args.rules else None,
                             extra=pathlib.Path(args.add_rules) if args.add_rules else None)
        if args.users:
            # `accounts`, not `names`: that is the hosts' DNS names, read a few lines above, and
            # overwriting it with this list made every Kerberos run fail on it (seen at once)
            accounts = [name for name in pathlib.Path(args.users).read_text(encoding="utf-8", errors="replace").splitlines()
                        if name.strip() and not name.startswith("#")]
            rules.with_users(accounts, max(args.user_min_len, 1))
    except (OSError, tomllib.TOMLDecodeError, re.error, ValueError) as exc:
        print("shareclass: the rules could not be read: %s" % exc, file=sys.stderr)
        return 1
    pathlib.Path(args.base_path).mkdir(parents=True, exist_ok=True)
    out_dir = pathlib.Path(args.out_file)
    out_dir.mkdir(parents=True, exist_ok=True)
    opt = Options(maxfile=max(args.maxfile, 0), before=max(args.chars_before_match, 0),
                  after=max(args.chars_after_match, 0),
                  shares=[s.strip() for s in args.shares.split(",") if s.strip()],
                  known_shares=not args.no_known_shares,
                  keep_dir=pathlib.Path(args.keep) if args.keep else None,
                  keep_limit=args.keep_limit, keep_count=args.keep_count,
                  dry_run=args.dry_run, filelist=args.filelist, dfs_paths=dfs_paths)
    if opt.keep_dir is not None:
        opt.keep_dir.mkdir(parents=True, exist_ok=True)
    # A DFS referral is asked once, through the first host (a domain controller or a namespace
    # server: the plan says so), before the walks start: every resolved target has to be one of
    # the hosts already allowed, and a host's walk then sees the shares resolved for it.
    dfs_said: list[str] = []
    if opt.dfs_paths:
        session = None
        try:
            session = make_host(hosts[0], login, names.get(hosts[0], ""), args.timeout)
            session.connect()
            opt.extra_shares, dfs_said = resolve_dfs(session, opt.dfs_paths, hosts, names)
        except Exception as exc:  # noqa: BLE001 -- one failed referral source is said, and the walk goes on
            said = str(exc) if login.get("nfs") else explain(exc, login, getattr(session, "name", hosts[0]))
            dfs_said.append(error_line(hosts[0], "DFS referrals could not be asked: " + said))
        finally:
            if session is not None:
                try:
                    session.close()
                except Exception:  # noqa: BLE001 -- closing a broken session is best effort
                    pass
    found: queue.Queue = queue.Queue()
    gate = threading.Semaphore(max(args.dl_total, 1))
    stats, lock = Stats(), threading.Lock()

    def one(name: str) -> None:
        mine = Stats()
        session = None
        try:
            # the session is made inside: a failure in making it is an error line too, and "done"
            # always arrives (it was made outside the try first, and a failure there left the
            # run waiting for it forever: seen as a unit test that never ended, 2026-12-12)
            session = make_host(name, login, names.get(name, ""), args.timeout)
            try:
                session.connect()
            except Exception as exc:  # noqa: BLE001 -- a refused login is an error line, not a crash
                said = str(exc) if login.get("nfs") else explain(exc, login, session.name)
                found.put(("error", error_line(name, ("could not reach the NFS server: " if login.get("nfs")
                                                       else "could not log in: ") + said)))
                return
            classify_host(session, name, rules, opt, found, gate, mine)
        except Exception as exc:  # noqa: BLE001 -- what broke on one host is said; the rest go on
            found.put(("error", error_line(name, "the walk stopped: " + reason(exc))))
        finally:
            try:
                if session is not None:
                    session.close()
            except Exception:  # noqa: BLE001 -- closing a broken session is best effort
                pass
            with lock:
                stats.take(mine)
            found.put(("done", name))

    started = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    with contextlib.ExitStack() as stack:
        results = stack.enter_context(open(out_dir / f"Snaffler_{started}.tsv", "w", encoding="utf-8", newline=""))
        errors = (stack.enter_context(open(out_dir / f"Snaffler_error_{started}.tsv", "w", encoding="utf-8", newline=""))
                  if args.errors else None)
        kept = (stack.enter_context(open(out_dir / f"Snaffler_files_{started}.tsv", "w", encoding="utf-8", newline=""))
                if opt.keep_dir is not None else None)
        listing = (stack.enter_context(open(out_dir / f"Snaffler_filelist_{started}.tsv", "w", encoding="utf-8", newline=""))
                   if opt.filelist else None)
        pool = stack.enter_context(concurrent.futures.ThreadPoolExecutor(
            max_workers=max(min(args.worker_count, len(hosts)), 1)))
        for text in dfs_said:
            # a refused or failed referral is the operator's to see, with or without -e
            if errors is not None:
                errors.write(text + "\r\n")
            print(text, file=sys.stderr)
        for name in hosts:
            pool.submit(one, name)
        ended = 0
        while ended < len(hosts):
            kind, text = found.get()
            if kind == "done":
                ended += 1
            elif kind == "hit":
                results.write(text + "\r\n")
            elif kind == "file" and kept is not None:
                kept.write(text + "\r\n")
            elif kind == "listed" and listing is not None:
                listing.write(text + "\r\n")
            elif errors is not None:
                errors.write(text + "\r\n")
    print(stats.said(opt) + (" Kept %s files" % stats.kept if opt.keep_dir is not None else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
