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
    rules to run on the file's text once its name or extension matched.
  Not applied in this version, on purpose: the two PostMatch rules and the one CheckForKeys rule
  (a certificate check). That is 85 of the 88 rules.

WHAT IS WRITTEN (what the plan reads: tools/snaffle.py):
  <utc time>\\t[File|Dir|Share]\\t<Triage>\\t<RuleName>\\tR\\t<size>\\t<size human>\\t<last write>\\t
  <\\\\host\\share\\path>\\t<text around the match>
  each line ending in CRLF, in <out>/Snaffler_<time>.tsv. With -e, failures are written as
  ERROR\\t<host>\\t<what> in <out>/Snaffler_error_<time>.tsv. The exit status is 0 whenever the
  tool ran, as it was for the tool it replaces: what went wrong is in the error file, where the
  plan looks for it.

SIZES AND TEXT. A file larger than --maxfile is not read, and every rule it matched gives a line
whose text is "Skipped due to file size constraints". A file of 0 bytes gives no line. Anything
else is read into memory -- never written to disk -- as latin-1, whole; the text shown is N
characters before and after each match, written on one line: a tab and a line feed as \t and \n, a
backslash as \\, and a carriage return as \\r (two backslashes: it is written out first, and every
backslash in the text is then doubled). That is how the tool this one replaces wrote them, as seen
on a real share (lab/snaffle/check.sh and golden.tsv), and the plan reads them that way.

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
  <url> <host>...            the login, then the hosts; the URL's own host is not a target
The login is NTLM only, as the plan allows: smb2+ntlm-password://DOMAIN\\user:password@host or
smb2+ntlm-nt://DOMAIN\\user:<NT hash>@host, the secret percent-encoded; without a domain the
account is a local one. A directory that is a reparse point is not entered and a walk stops at
forty levels, so a link loop cannot run it forever. A failure on one host, share, directory or
file is one error line; the rest goes on.

WHICH SHARES. Without --shares the host is asked what it shares (NetShareEnum) and every disk
share it names is offered to the share rules, hidden ones included. A share named with --shares is
asked for by name first: one that is not there, or that this login cannot list, is one error line
and is not walked. When the host refuses to list its shares at all, the well-known names are asked
for instead, one request each: SYSVOL and NETLOGON (a domain controller), ADMIN$ and the
administrative share of every drive from C to Z. The ones this login can read are walked; the
ones that are there and refused are named in the error file, which is worth reading: an ADMIN$
that exists says the host is up and its SMB answers, whoever the login is. --no-known-shares
turns that off.

WHERE IT HAS RUN. Against Samba lab servers only (lab/snaffle), never against a Windows file
server. Three things that were wrong until a real server showed them, 2026-12-12: a share name
that came back with its terminator was asked for that way and was "not found"; the error class
SMBConnection raises does not have the method the first version read the status from, so a share
that was not there read as "there, and cannot be listed"; and a stand-in in the tests that was
written to the same wrong assumption passed on both.

STILL NOT WHAT SNAFFLER.EXE DOES: it reports a name or extension match without opening the file,
at any size; it decodes UTF-16 and UTF-32; it applies the two PostMatch rules and the certificate
check; it logs in with Kerberos; it walks an SCCM content library; it can copy the matched files
out and take a custom rule directory. Each is a group of work in its own right.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import datetime
import pathlib
import queue
import re
import sys
import threading
import tomllib
from urllib.parse import unquote

RULES_DIR = pathlib.Path(__file__).resolve().parent / "rules" / "snaffler" / "DefaultRules"
SCHEMA = re.compile(r"^smb2\+ntlm-(password|nt)$")
MAX_DEPTH = 40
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
        found = []
        for pattern in self.patterns:
            for match in pattern.finditer(text):
                piece = match.group(0)
                if before > 0:
                    piece = text[max(match.start() - before, 0):match.start()] + piece
                if after > 0:
                    piece += text[match.end():match.end() + after]
                found.append(piece)
        return "\r\n".join(found)


class RuleSet:
    def __init__(self, rules: list[Rule]) -> None:
        self.all = {rule.name: rule for rule in rules}
        self.shares = [r for r in rules if r.scope == "ShareEnumeration"]
        self.dirs = [r for r in rules if r.scope == "DirectoryEnumeration"]
        self.files = [r for r in rules if r.scope == "FileEnumeration"]

    @classmethod
    def load(cls, directory: pathlib.Path = RULES_DIR) -> "RuleSet":
        if not directory.is_dir():
            raise FileNotFoundError(f"no rule directory at {directory}")
        rules = []
        for path in sorted(directory.rglob("*.toml")):
            with open(path, "rb") as handle:
                for row in tomllib.load(handle).get("ClassifierRules", []):
                    rule = Rule(row)
                    if rule.scope == "PostMatch" or rule.action == "CheckForKeys":
                        continue                  # not applied in this version (see the module's top)
                    rules.append(rule)
        return cls(rules)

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
        """Snaffler's: a .bak is looked through (notes.txt.bak is .txt), and a bare x.bak is .bak."""
        if name.lower().endswith(".bak"):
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
        now, kind, rule.triage, rule.name, *measured, unc, escape(context))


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


# -- what a host looks like: three calls, so the walk runs without a server in the tests -------

class Entry:
    __slots__ = ("name", "is_dir", "size", "mtime", "attributes")

    def __init__(self, name: str, is_dir: bool, size: int = 0, mtime: int = 0, attributes: int = 0) -> None:
        self.name, self.is_dir, self.size, self.mtime = name, bool(is_dir), size, mtime
        self.attributes = attributes if attributes else (DIRECTORY if is_dir else 0)


class _TooLarge(Exception):
    pass


class ImpacketHost:
    """One SMB session to one host: list shares, list a directory, read a file. impacket is
    imported here and only here."""

    def __init__(self, host: str, user: str, secret: str, domain: str, by_hash: bool) -> None:
        self.host, self.user, self.secret, self.domain, self.by_hash = host, user, secret, domain, by_hash
        self.conn = None

    def connect(self) -> None:
        from impacket.smbconnection import SMBConnection

        conn = SMBConnection(self.host, self.host, sess_port=445, timeout=30)
        if self.by_hash:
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

    def list_shares(self) -> list[str]:
        """The host's own list (NetShareEnum over srvsvc): the disk shares, hidden ones included.
        Which of them are walked is the share rules' decision, not this one's."""
        return [str(share["shi1_netname"]) for share in self.conn.listShares()
                if int(share["shi1_type"]) & 0x0FFFFFFF == DISKTREE]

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


# -- the walk ---------------------------------------------------------------------------------


class Options:
    def __init__(self, *, maxfile: int = 10 * MIB, before: int = 0, after: int = 0,
                 shares: list[str] | None = None, known_shares: bool = True) -> None:
        self.maxfile, self.before, self.after, self.shares = maxfile, before, after, list(shares or [])
        self.known_shares = known_shares


class Stats:
    def __init__(self) -> None:
        self.files = 0          # files read
        self.size = 0           # their bytes
        self.skipped = 0        # files too large to read

    def take(self, other: "Stats") -> None:
        self.files += other.files
        self.size += other.size
        self.skipped += other.skipped

    def said(self) -> str:
        return ("Total files downloaded: %s Totaling %s Skipped %s files because of size constraints"
                % (self.files, human(self.size), self.skipped))


def classify_host(session, host: str, rules: RuleSet, opt: Options, out: queue.Queue,
                  gate: threading.Semaphore | None = None, stats: Stats | None = None) -> None:
    """Walk one host's shares and queue ("hit", line) or ("error", line) for everything found."""
    stats = stats if stats is not None else Stats()
    if opt.shares:
        names = []
        for share in opt.shares:
            answer = _ask(session, share)
            if answer is True:
                names.append(share)
            else:   # False (no such share) or why it cannot be listed: said once, and not walked
                out.put(("error", error_line(host, "%s: %s" % (share, "no such share" if answer is False else answer))))
    else:
        try:
            names = [clean(str(name)) for name in session.list_shares()]
        except Exception as exc:  # noqa: BLE001 -- a host that will not say is said of, not fatal
            out.put(("error", error_line(host, "could not list the shares: " + reason(exc))))
            names = well_known(session, host, out) if opt.known_shares else []
    for share in names:
        scan, share_rules = rules.decide_share(share)
        if scan:
            for rule in share_rules:
                out.put(("hit", line(utcnow(), "Share", rule, "\\\\" + host + "\\" + share)))
            walk(session, host, share, "", rules, opt, out, gate, stats, 0)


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
         gate, stats: Stats, depth: int) -> None:
    if depth > MAX_DEPTH:
        out.put(("error", error_line(host, "stopped at %d levels deep: \\\\%s\\%s\\%s" % (MAX_DEPTH, host, share, path))))
        return
    unc_dir = "\\\\" + host + "\\" + share + ("\\" + path if path else "")
    try:
        entries = session.list_dir(share, path)
    except Exception as exc:  # noqa: BLE001 -- an unreadable directory is reported and stepped over
        out.put(("error", error_line(host, "could not list %s: %s" % (unc_dir, reason(exc)))))
        return
    for entry in entries:
        rel = path + "\\" + entry.name if path else entry.name
        unc = unc_dir + "\\" + entry.name
        if entry.is_dir:
            descend, dir_rules = rules.decide_dir(unc)
            if not descend:
                continue
            for rule in dir_rules:
                out.put(("hit", line(utcnow(), "Dir", rule, unc)))
            if not entry.attributes & REPARSE_POINT:   # a link: entering it is how a walk circles
                walk(session, host, share, rel, rules, opt, out, gate, stats, depth + 1)
            continue
        matched = rules.decide_file(entry.name, unc)
        if matched is None:
            continue
        if entry.size > opt.maxfile:
            stats.skipped += 1
            _skipped(matched, unc, entry, out)
            continue
        if entry.size == 0:
            continue
        try:
            if gate is None:
                data = session.read(share, rel, opt.maxfile)
            else:
                with gate:
                    data = session.read(share, rel, opt.maxfile)
        except Exception as exc:  # noqa: BLE001 -- a locked or vanished file is said of and left
            out.put(("error", error_line(host, "could not read %s: %s" % (unc, reason(exc)))))
            continue
        if data is None:
            stats.skipped += 1
            _skipped(matched, unc, entry, out)
            continue
        stats.files += 1
        stats.size += entry.size
        text = data.decode("latin-1")
        for rule in rules.to_run(matched):
            if rule.scope == "ContentsEnumeration":
                found = rule.context(text, opt.before, opt.after)
                if not found:
                    continue                 # a content rule that found nothing is no line
            else:
                found = ""                   # the name or extension itself matched: no text to show
            out.put(("hit", line(utcnow(), "File", rule, unc, entry.size, filetime(entry.mtime), found)))


def _skipped(matched: list[Rule], unc: str, entry: Entry, out: queue.Queue) -> None:
    for rule in matched:
        out.put(("hit", line(utcnow(), "File", rule, unc, entry.size, filetime(entry.mtime), SIZE_SKIPPED)))


# -- the command line -------------------------------------------------------------------------


def parse_url(url: str) -> dict:
    scheme, _, rest = url.partition("://")
    if not SCHEMA.match(scheme):
        raise ValueError("the login must be smb2+ntlm-password:// or smb2+ntlm-nt:// (NTLM only)")
    account, _, host = rest.rpartition("@")
    name, _, secret = account.partition(":")
    domain, _, user = name.rpartition("\\")
    if not user or not host or not secret:
        raise ValueError("the login is <scheme>://DOMAIN\\user:secret@host")
    return {"user": user, "secret": unquote(secret), "domain": domain, "host": host,
            "by_hash": scheme.endswith("-nt")}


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
    parser.add_argument("--no-known-shares", action="store_true",
                        help="when the host will not list its shares, do not ask for the well-known names")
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
    try:
        rules = RuleSet.load()
    except (OSError, tomllib.TOMLDecodeError, re.error) as exc:
        print("shareclass: the rules could not be read: %s" % exc, file=sys.stderr)
        return 1
    hosts = list(dict.fromkeys(args.targets or [login["host"]]))
    pathlib.Path(args.base_path).mkdir(parents=True, exist_ok=True)
    out_dir = pathlib.Path(args.out_file)
    out_dir.mkdir(parents=True, exist_ok=True)
    opt = Options(maxfile=max(args.maxfile, 0), before=max(args.chars_before_match, 0),
                  after=max(args.chars_after_match, 0),
                  shares=[s.strip() for s in args.shares.split(",") if s.strip()],
                  known_shares=not args.no_known_shares)
    found: queue.Queue = queue.Queue()
    gate = threading.Semaphore(max(args.dl_total, 1))
    stats, lock = Stats(), threading.Lock()

    def one(name: str) -> None:
        mine = Stats()
        session = ImpacketHost(name, login["user"], login["secret"], login["domain"], login["by_hash"])
        try:
            try:
                session.connect()
            except Exception as exc:  # noqa: BLE001 -- a refused login is an error line, not a crash
                found.put(("error", error_line(name, "could not log in: " + reason(exc))))
                return
            classify_host(session, name, rules, opt, found, gate, mine)
        except Exception as exc:  # noqa: BLE001 -- what broke on one host is said; the rest go on
            found.put(("error", error_line(name, "the walk stopped: " + reason(exc))))
        finally:
            session.close()
            with lock:
                stats.take(mine)
            found.put(("done", name))

    started = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    with contextlib.ExitStack() as stack:
        results = stack.enter_context(open(out_dir / f"Snaffler_{started}.tsv", "w", encoding="utf-8", newline=""))
        errors = (stack.enter_context(open(out_dir / f"Snaffler_error_{started}.tsv", "w", encoding="utf-8", newline=""))
                  if args.errors else None)
        pool = stack.enter_context(concurrent.futures.ThreadPoolExecutor(
            max_workers=max(min(args.worker_count, len(hosts)), 1)))
        for name in hosts:
            pool.submit(one, name)
        ended = 0
        while ended < len(hosts):
            kind, text = found.get()
            if kind == "done":
                ended += 1
            elif kind == "hit":
                results.write(text + "\r\n")
            elif errors is not None:
                errors.write(text + "\r\n")
    print(stats.said())
    return 0


if __name__ == "__main__":
    sys.exit(main())
