"""CORVUS's own share classifier (turboharness/shareclass.py): Snaffler's rules read as data, the
decisions they give, and the lines the plan reads.

Nothing here talks to a server: the walk runs on a tree held in memory, behind the three calls a
real host answers (list shares, list a directory, read a file). What is held down:
  * the rule set is Snaffler's at the commit named in core/src/turboharness/rules/snaffler/NOTICE.md,
    all of it compiling and all 88 rules applied: the two PostMatch rules and the one certificate
    rule included since 2026-12-12;
  * the lines are the ones the plan parses: the two REAL_LINES in tests/test_snaffle.py, which the
    tool this one replaces really wrote, are reproduced field for field;
  * the files of lab/snaffle/samba.sh give the table in lab/snaffle/EXPECTED.md, including what
    Snaffler does that the old tool did not (text read by its mark, PostMatch, certificates, the
    SCCM content library, a line for every share);
  * size, discard, relay, reparse points, unreadable directories and locked files behave as the
    module says.
"""

from __future__ import annotations

import datetime
import os
from pathlib import Path
import queue
import struct
import threading
import tomllib

import pytest

from turboharness import shareclass as sc
from turboharness.tools import snaffle

from test_snaffle import REAL_LINES

HOST = "172.31.0.2"


def unc(path: str) -> str:
    return "\\\\" + HOST + "\\" + path


class FakeHost:
    """A host in memory: its shares, what each directory holds, what each file says. A file entry
    made without a size is given the size of its content, as a real listing would report it."""

    def __init__(self, shares: list[str], dirs: dict[str, list[sc.Entry]], files: dict[str, bytes], *,
                 unreadable: set[str] = frozenset(), locked: set[str] = frozenset(),
                 no_share_list: bool = False, refused: set[str] = frozenset(),
                 comments: dict[str, str] | None = None) -> None:
        self.shares, self.dirs, self.files = shares, dirs, files
        self.unreadable, self.locked, self.no_share_list = set(unreadable), set(locked), no_share_list
        self.refused, self.comments = set(refused), dict(comments or {})
        self.asked: list[str] = []
        self.read_calls: list[tuple[str, str]] = []
        self.opened: list[tuple[str, str]] = []

    def list_shares(self) -> list[tuple[str, str]]:
        if self.no_share_list:
            raise PermissionError("STATUS_ACCESS_DENIED")
        return [(name, self.comments.get(name, "")) for name in self.shares]

    def share_exists(self, name: str):
        """What a host says of a share asked for by name: it can be listed, there is no such share,
        or it is there and this login may not list it."""
        self.asked.append(name)
        if name.lower() not in {share.lower() for share in self.shares}:
            return False
        if name in self.refused:
            return "cannot be listed: STATUS_ACCESS_DENIED"
        return True

    def list_dir(self, share: str, path: str) -> list[sc.Entry]:
        where = share + "\\" + path if path else share
        if where in self.unreadable:
            raise PermissionError("STATUS_ACCESS_DENIED")
        entries = []
        for entry in self.dirs.get(where, []):
            data = self.files.get(where + "\\" + entry.name)
            if not entry.is_dir and entry.size == 0 and data:
                entry.size = len(data)
            entries.append(entry)
        return entries

    def can_read(self, share: str, path: str) -> None:
        self.opened.append((share, path))
        if share + "\\" + path in self.locked:
            raise OSError("STATUS_ACCESS_DENIED")

    def entry(self, share: str, path: str):
        parent, _, name = path.rpartition("\\")
        for entry in self.list_dir(share, parent):
            if entry.name == name:
                return entry
        return None

    def read(self, share: str, path: str, limit: int) -> bytes:
        self.read_calls.append((share, path))
        if share + "\\" + path in self.locked:
            raise OSError("STATUS_SHARING_VIOLATION")
        data = self.files[share + "\\" + path]
        return data if len(data) <= limit else None

    def stream(self, share: str, path: str, sink) -> int:
        """A file handed to `sink` a chunk at a time, as impacket's getFile and the NFS client's
        stream do for a kept file: a read, counted as one, and never held whole."""
        self.read_calls.append((share, path))
        if share + "\\" + path in self.locked:
            raise OSError("STATUS_SHARING_VIOLATION")
        data = self.files[share + "\\" + path]
        for at in range(0, len(data), 4096):
            sink(data[at:at + 4096])
        return len(data)


def run(host: FakeHost, rules: sc.RuleSet | None = None, **options) -> tuple[list[str], list[str], sc.Stats]:
    out: queue.Queue = queue.Queue()
    stats = sc.Stats()
    sc.classify_host(host, HOST, rules or sc.RuleSet.load(), sc.Options(**options), out, threading.Semaphore(2), stats)
    hits, errors = [], []
    while not out.empty():
        kind, text = out.get()
        (hits if kind == "hit" else errors).append(text)
    return hits, errors, stats


def tripped(hits: list[str], every: bool = False) -> list[tuple[str, str, str, str]]:
    """(triage, rule, kind, UNC path) of every line; the time, the size and the text are left out.
    The Green line every share gets (rule ReadableShare) is left out too, unless `every`."""
    rows = [(p[2], p[3], p[1], p[8]) for p in (hit.split("\t") for hit in hits)]
    return rows if every else [row for row in rows if row[1] != "ReadableShare"]


def texts(hits: list[str]) -> dict[str, str]:
    """rule name -> the text column of its line, for the lines that are not a share's own."""
    shown: dict[str, str] = {}
    for hit in hits:
        parts = hit.split("\t")
        if parts[3] != "ReadableShare":
            shown.setdefault(parts[3], parts[9])
    return shown


def lines_of(hits: list[str]) -> list[tuple[str, str, str]]:
    """(rule, file name, text) of every line that is not a share's own, in the order written."""
    return [(p[3], p[8].rsplit("\\", 1)[-1], p[9]) for p in (hit.split("\t") for hit in hits)
            if p[3] != "ReadableShare"]


def stamp(iso: str) -> int:
    """A timestamp as SMB's last-write time: 100 ns since 1601."""
    return (datetime.datetime.fromisoformat(iso) - sc.FILETIME_EPOCH) // datetime.timedelta(microseconds=1) * 10


# -- the rule set ------------------------------------------------------------------------------

def test_the_rule_set_is_snafflers_at_one_commit_and_all_of_it_compiles():
    files = sorted(sc.RULES_DIR.rglob("*.toml"))
    names = set()
    for path in files:
        with open(path, "rb") as handle:
            for row in tomllib.load(handle).get("ClassifierRules", []):
                names.add(row["RuleName"])
    rules = sc.RuleSet.load()
    assert len(files) == 86 and len(names) == 88 and len(rules.all) == 88
    assert set(rules.all) == names                     # every rule applied, the PostMatch and certificate ones too
    assert [r.name for r in rules.post] == ["DiscardPostMatchByName", "DiscardPostMatchByPath"]
    assert (len(rules.shares), len(rules.dirs), len(rules.files)) == (3, 2, 60)
    assert rules.all["RelayCertByExtension"].action == "CheckForKeys" and rules.all["RelayCertByExtension"].triage == "Red"
    assert sum(1 for r in rules.all.values() if r.scope == "ContentsEnumeration") == 21
    assert (sc.RULES_DIR.parent / "LICENSE").is_file() and (sc.RULES_DIR.parent / "NOTICE.md").is_file()
    with pytest.raises(FileNotFoundError):            # no rule directory is an error, not an empty set
        sc.RuleSet.load(sc.RULES_DIR / "no-such-folder")


def test_every_list_type_is_a_regular_expression_with_only_the_anchors_added():
    wrap = sc.anchors
    assert wrap("Exact")(".ps1") == "^.ps1$" and wrap("EndsWith")("x") == "x$"
    assert wrap("StartsWith")("x") == "^x" and wrap("Regex")("a.b") == "a.b" and wrap("Contains")("a.b") == "a.b"
    # the entries are written as expressions: escaping them would miss every extension
    rule = sc.Rule({"RuleName": "t", "EnumerationScope": "FileEnumeration", "MatchAction": "Snaffle",
                    "MatchLocation": "FileExtension", "WordListType": "Exact", "WordList": [r"\.ps1"], "Triage": "Green"})
    assert rule.matches(".ps1") and rule.matches(".PS1") and not rule.matches("ps1") and not rule.matches(".ps1x")
    rules = sc.RuleSet.load()
    assert rules.decide_file("x.ps1", unc("s\\x.ps1")) and not rules.decide_file("x.psl", unc("s\\x.psl"))
    assert rules.decide_share("print$")[0] is False and rules.decide_share("IPC$")[0] is False
    assert rules.decide_share("C$")[0] and [r.name for r in rules.decide_share("C$")[1]] == ["KeepDollarShares"]
    assert rules.decide_share("scripts") == (True, [])
    assert rules.all["KeepDbConnStringPw"].scope == "ContentsEnumeration"


# -- the lines --------------------------------------------------------------------------------

def test_the_two_lines_the_old_tool_really_wrote_are_reproduced_field_for_field():
    rules = sc.RuleSet.load()
    for real in REAL_LINES:
        p = real.rstrip("\r\n").split("\t")
        # the text around the match as the file held it: the written-out forms put back
        held = p[9].replace("\\\\", "\x00").replace("\\r", "\r").replace("\\n", "\n").replace("\\t", "\t").replace("\x00", "\\")
        mine = sc.line(p[0], "File", rules.all[p[3]], p[8], int(p[5]), p[7], held)
        assert mine == real.rstrip("\r\n"), p[3]
        assert snaffle.parse_line(mine + "\r\n") == snaffle.parse_line(real)    # the plan reads the same


def test_the_human_size_the_timestamp_and_the_written_out_text():
    assert [sc.human(n) for n in (63, 300, 1024, 1536, 5 * 1024 ** 2, 3 * 1024 ** 3, 0)] == [
        "63.0B", "300.0B", "1.0KiB", "1.5KiB", "5.0MiB", "3.0GiB", "0.0B"]
    assert sc.filetime(0) == "1601-01-01T00:00:00"
    assert sc.filetime(stamp("2026-12-11T18:09:30.126642")) == "2026-12-11T18:09:30.126642"
    cr, bs, tab, lf = chr(13), chr(92), chr(9), chr(10)
    # a carriage return is written out first and then doubled with every other backslash:
    # the order the lines were written in before this tool (seen on a real share), kept so
    # that the plan reads them the same
    assert sc.escape("a" + bs + "b" + cr + lf + tab + "c") == "a" + bs * 2 + "b" + bs * 2 + "r" + bs + "n" + bs + "t" + "c"
    assert sc.escape("$p" + bs + "t" + cr) == "$p" + bs * 2 + "t" + bs * 2 + "r"
    assert sc.error_line(HOST, "x\ty\nz") == "ERROR\t%s\tx y z" % HOST
    rule = sc.Rule({"WordListType": "Regex", "WordList": [r"pass\w*"], "Triage": "Red"})
    assert rule.context("the pass is here", 3, 3) == "he pass is"      # the match, three around it
    assert rule.context("the pass is here", 0, 0) == "pass" and rule.context("nothing", 3, 3) == ""
    assert rule.context("pass and password", 0, 0) == "pass\r\npassword"   # every match, joined with CRLF
    share = sc.line("T", "Share", sc.Rule({"RuleName": "r", "Triage": "Black"}), unc("C$"))
    assert share == "T\t[Share]\tBlack\tr\tR\t0\t\t\t" + unc("C$") + "\t"


# -- the lab table ----------------------------------------------------------------------------

LAB = {
    "scripts\\reset.ps1": b'$user = "CORP\\svc_web"\n$pass = "Sm0ke-Pass-2026!"\nInvoke-Something -Credentials $pass\n',
    "scripts\\web.config": b'connectionString="Server=dc01;User Id=sa;Password=Sql-Pass-9;"\n',
    "SYSVOL\\unattend.xml": b'<?xml version="1.0"?>\n<unattend><Password><Value>Xml-Pass-1</Value></Password></unattend>\n',
    "Users\\admin\\vault.kdbx": b"\x11" * 300,
    "Users\\admin\\vnc.ini": b"[connection]\npassword = Vnc-Pass-3\n",
    "public\\readme.txt": b"a readme with nothing in it\n",
}


def lab_host() -> FakeHost:
    dirs = {"scripts": [sc.Entry("reset.ps1", False), sc.Entry("web.config", False)],
            "SYSVOL": [sc.Entry("unattend.xml", False)],
            "Users": [sc.Entry("admin", True)],
            "Users\\admin": [sc.Entry("vault.kdbx", False), sc.Entry("vnc.ini", False)],
            "public": [sc.Entry("readme.txt", False)]}
    return FakeHost(["scripts", "SYSVOL", "Users", "public"], dirs, dict(LAB))


def test_the_lab_files_give_the_table_in_expected_md():
    host = lab_host()
    hits, errors, stats = run(host)
    assert errors == []
    assert tripped(hits) == [
        ("Yellow", "KeepDbConnStringPw", "[File]", unc("scripts\\web.config")),
        ("Red", "KeepPassOrKeyInCode", "[File]", unc("SYSVOL\\unattend.xml")),
        ("Black", "KeepPassMgrsByExtension", "[File]", unc("Users\\admin\\vault.kdbx"))]
    # five are read, because a rule relayed their name or extension to content rules -- the script
    # too, whose "$pass" line matches nothing (the rule set wants "password"), and the readme,
    # whose .txt is relayed. What they hold is what decides whether a line is written. The keystore
    # is not read: only its name matched, so it is opened and nothing more (Snaffler's doing).
    read = sorted(k.split("\\", 1) for k in LAB if "vault.kdbx" not in k)
    assert sorted(host.read_calls) == [tuple(part) for part in read] and host.opened == [("Users", "admin\\vault.kdbx")]
    assert stats.files == 5 and stats.skipped == 0
    assert stats.size == sum(len(v) for k, v in LAB.items() if "vault.kdbx" not in k)
    # a content line carries what was matched (with no characters asked for, the match alone); a
    # line about a name or an extension carries none
    config = [h.split("\t") for h in hits if "web.config" in h][0]
    assert lines_of(hits)[2] == ("KeepPassMgrsByExtension", "vault.kdbx", "")
    assert config[4] == "R" and config[5] == "63" and config[6] == "63.0B" and config[7] == "1601-01-01T00:00:00"
    assert config[9] == 'connectionString="Server=dc01;User Id=sa;Passw'
    assert re_full(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}", config[0]) and config[8] == unc("scripts\\web.config")
    # ... and what a line carries is what the plan keeps
    kept = snaffle.collect(hits, hosts={HOST}, min_triage="yellow", max_hits=300)
    assert [(h["triage"], h["rule"], h["path"]) for h in kept["hits"]] == [
        ("Yellow", "KeepDbConnStringPw", "web.config"), ("Red", "KeepPassOrKeyInCode", "unattend.xml"),
        ("Black", "KeepPassMgrsByExtension", "admin\\vault.kdbx")]     # the path, from the share down
    assert kept["counts"] == {"Black": 1, "Red": 1, "Yellow": 1, "Green": 4, "Gray": 0}   # four shares: four Green lines
    assert kept["total"] == 7 and kept["eligible"] == 3                   # the shares' lines are counted, and not kept at yellow
    assert "manual_pull" in kept["records"][2]["tags"] and "Passw" in kept["records"][0]["value"]
    # with context asked for (as the plan asks), the file's line feed after the match is written out
    hits, _, _ = run(lab_host(), before=160, after=160)
    assert texts(hits)["KeepDbConnStringPw"] == 'connectionString="Server=dc01;User Id=sa;Password=Sql-Pass-9;"\\n'


def re_full(pattern: str, text: str) -> bool:
    import re
    return bool(re.fullmatch(pattern, text))


# -- sizes, discard, relay, and what goes wrong ------------------------------------------------

def test_a_file_too_large_to_read_is_still_a_hit_and_an_empty_one_is_too():
    # Snaffler reports a file its rules name without reading it, whatever its size. With no content
    # rule to look inside it there is nothing to skip, so the line carries no text.
    host = FakeHost(["Users"], {"Users": [sc.Entry("v.vmdk", False, 10 * 1024 ** 2 + 1), sc.Entry("empty.kdbx", False, 0)]},
                    {"Users\\v.vmdk": b"\x00" * 4096, "Users\\empty.kdbx": b""})
    hits, errors, stats = run(host)
    assert tripped(hits) == [("Red", "KeepVMDisksByExtension", "[File]", unc("Users\\v.vmdk")),
                             ("Black", "KeepPassMgrsByExtension", "[File]", unc("Users\\empty.kdbx"))]
    assert texts(hits) == {"KeepVMDisksByExtension": "", "KeepPassMgrsByExtension": ""}
    big = [h.split("\t") for h in hits if "KeepVMDisksByExtension" in h][0]
    assert big[5] == str(10 * 1024 ** 2 + 1) and big[6] == "10.0MiB"
    empty = [h.split("\t") for h in hits if "Users\\empty.kdbx" in h][0]
    assert empty[5] == "0" and empty[6] == "0.0B"            # 0 bytes: its name is still a hit
    assert host.read_calls == [] and host.opened == [("Users", "empty.kdbx")] and errors == []
    assert stats.said() == "Total files downloaded: 0 Totaling 0.0B Skipped 1 files because of size constraints"
    # a smaller limit (80 bytes): what is named is still reported, opened and not read; what only a
    # relay named is not reported at all, as in Snaffler
    hits, _, stats = run(lab_host(), maxfile=80)
    assert texts(hits) == {"KeepPassMgrsByExtension": "", "KeepDbConnStringPw": 'connectionString="Server=dc01;User Id=sa;Passw'}
    assert stats.skipped == 3            # the script, the answer file and the keystore: too large for the limit
    assert stats.files == 3              # the three the limit still allowed were read


def test_what_a_large_file_says_depends_on_what_would_have_looked_inside_it():
    def rule(name: str, scope: str, action: str, location: str, words: list[str], targets=None) -> sc.Rule:
        return sc.Rule({"RuleName": name, "EnumerationScope": scope, "MatchAction": action,
                        "MatchLocation": location, "WordListType": "Regex", "WordList": words,
                        "RelayTargets": targets or [], "Triage": "Black" if action == "Snaffle" else "Gray"})

    rules = sc.RuleSet([
        rule("Named", "FileEnumeration", "Snaffle", "FileExtension", [r"\.kdbx$"]),
        rule("Relayed", "FileEnumeration", "Relay", "FileExtension", [r"\.conf$"], ["Content"]),
        rule("Both", "FileEnumeration", "Relay", "FileName", [r"both"], ["Content"]),
        rule("Content", "ContentsEnumeration", "Snaffle", "FileContentAsString", [r"password = \w+"]),
    ])
    big = 10 * 1024 ** 2 + 1
    names = ["only-named.kdbx", "only-relayed.conf", "both.kdbx"]
    host = FakeHost(["s"], {"s": [sc.Entry(n, False, big) for n in names]},
                    {"s\\" + n: b'password = x\n' for n in names})
    hits, errors, stats = run(host, rules)
    assert tripped(hits) == [("Black", "Named", "[File]", unc("s\\only-named.kdbx")),
                             ("Black", "Named", "[File]", unc("s\\both.kdbx"))]
    # nothing would have looked inside the first: no text; a content rule would have inside the
    # second, and its line says so; the third only a relay named, and that is no line at all
    assert [h.split("\t")[9] for h in hits if "only-named" in h] == [""]
    assert [h.split("\t")[9] for h in hits if "both.kdbx" in h] == [sc.SIZE_SKIPPED]
    assert [h for h in hits if "only-relayed" in h] == []
    assert host.read_calls == [] and errors == [] and stats.skipped == 3
    # small enough: the content rule runs on the two it was relayed to, and nothing is skipped
    host = FakeHost(["s"], {"s": [sc.Entry(n, False) for n in names]},
                    {"s\\" + n: b'password = x\n' for n in names})
    hits, errors, stats = run(host, rules)
    assert lines_of(hits) == [
        # a line about a name or an extension carries no text, whatever else ran on the file
        ("Named", "only-named.kdbx", ""), ("Content", "only-relayed.conf", "password = x"),
        ("Named", "both.kdbx", ""), ("Content", "both.kdbx", "password = x")]
    assert stats.skipped == 0 and stats.files == 2 and errors == []
    # a file that grew between the listing and the read is the large case
    host.read = lambda share, path, limit: None
    hits, errors, stats = run(host, rules)
    assert [h.split("\t")[9] for h in hits if "both.kdbx" in h] == [sc.SIZE_SKIPPED]
    assert stats.skipped == 2            # the two a content rule was relayed to; the third is not read at all


def test_a_file_that_cannot_be_opened_is_no_hit_and_one_error_line():
    # Snaffler reports a file its rules name only if it can open it (FileResult opens every one)
    host = FakeHost(["s"], {"s": [sc.Entry("a.kdbx", False, 10), sc.Entry("b.kdbx", False, 10)]},
                    {"s\\a.kdbx": b"k" * 10, "s\\b.kdbx": b"k" * 10}, locked={"s\\a.kdbx"})
    hits, errors, _ = run(host)
    assert tripped(hits) == [("Black", "KeepPassMgrsByExtension", "[File]", unc("s\\b.kdbx"))]
    assert errors == ["ERROR\t%s\tcould not open %s: STATUS_ACCESS_DENIED" % (HOST, unc("s\\a.kdbx"))]
    assert host.read_calls == [] and sorted(host.opened) == [("s", "a.kdbx"), ("s", "b.kdbx")]


def test_a_discarded_path_is_not_walked_and_a_discarded_extension_drops_the_file():
    host = FakeHost(["public"], {"public": [sc.Entry("Windows", True), sc.Entry("x.bmp", False), sc.Entry("Data", True)],
                                 "public\\Windows\\System32": [sc.Entry("a.kdbx", False)],
                                 "public\\Data": [sc.Entry("b.kdbx", False)]},
                    {"public\\x.bmp": b"BM", "public\\Windows\\System32\\a.kdbx": b"k", "public\\Data\\b.kdbx": b"k"})
    hits, errors, _ = run(host)
    # system32 is discarded wherever it sits; a .bmp is dropped though no other rule names it
    assert tripped(hits) == [("Black", "KeepPassMgrsByExtension", "[File]", unc("public\\Data\\b.kdbx"))]
    assert errors == [] and ("public", "x.bmp") not in host.read_calls
    assert sc.RuleSet.load().decide_file("x.bmp", unc("p\\x.bmp")) is None


def test_shares_the_rules_discard_are_skipped_and_dollar_shares_are_reported():
    host = FakeHost(["IPC$", "print$", "ADMIN$", "C$", "SCCMContentLib$", "public"],
                    {"public": [], "C$": []}, {})
    hits, _, _ = run(host)
    assert tripped(hits) == [("Black", "KeepDollarShares", "[Share]", unc("ADMIN$")), ("Black", "KeepDollarShares", "[Share]", unc("C$")),
                             ("Yellow", "KeepSCCMShares", "[Share]", unc("SCCMContentLib$"))]
    # and the Green line every listed share gets: ADMIN$, C$, SCCMContentLib$ (with no DataLib under
    # it here, which is said of) and public; not for the two the rules discard
    assert [t[3] for t in tripped(hits, every=True) if t[1] == "ReadableShare"] == [
        unc("ADMIN$"), unc("C$"), unc("SCCMContentLib$"), unc("public")]
    # a host that will not say what it shares: the well-known names are asked for instead, and
    # of them only ADMIN$ and C$ are there
    host.no_share_list = True
    hits, errors, _ = run(host)
    assert tripped(hits) == [("Black", "KeepDollarShares", "[Share]", unc("ADMIN$")),
                             ("Black", "KeepDollarShares", "[Share]", unc("C$"))]
    assert errors == ["ERROR\t%s\tcould not list the shares: STATUS_ACCESS_DENIED" % HOST,
                      "ERROR\t%s\tthe share list was refused: tried 27 well-known names; can be read: ADMIN$, C$; "
                      "there but not listable: none; no answer: none" % HOST]
    assert run(host, shares=["public"])[1] == []      # a share named is asked for by name: no list is needed
    quiet = run(host, known_shares=False)
    assert quiet[0] == [] and len(quiet[1]) == 1      # and the fallback can be switched off


def _throws(exc: Exception):
    def call(*args, **kwargs):
        raise exc
    return call


def test_the_well_known_names_are_asked_for_when_a_host_will_not_list_its_shares():
    # SYSVOL and NETLOGON can be read; ADMIN$ and C$ are there and this login may not list them
    host = FakeHost(["Users", "sysvol", "NETLOGON", "ADMIN$", "C$"],
                    {"SYSVOL": [sc.Entry("unattend.xml", False)]},
                    {"SYSVOL" + BS + "unattend.xml": LAB["SYSVOL" + BS + "unattend.xml"]},
                    no_share_list=True, refused={"ADMIN$", "C$"})
    hits, errors, _ = run(host, before=160, after=160)
    assert tripped(hits) == [("Red", "KeepPassOrKeyInCode", "[File]", unc("SYSVOL" + BS + "unattend.xml"))]
    assert errors == ["ERROR\t%s\tcould not list the shares: STATUS_ACCESS_DENIED" % HOST,
                      "ERROR\t%s\tthe share list was refused: tried 27 well-known names; can be read: SYSVOL, NETLOGON; "
                      "there but not listable: ADMIN$, C$; no answer: none" % HOST]
    # one request per name, in a fixed order, and no other share is looked for: Users is not a
    # well-known name and is not found this way
    assert host.asked == list(sc.WELL_KNOWN) and sc.WELL_KNOWN[:4] == ("SYSVOL", "NETLOGON", "ADMIN$", "C$")
    assert sc.WELL_KNOWN[-1] == "Z$" and len(set(sc.WELL_KNOWN)) == 27
    # the lab's server, which lists nothing under Docker Desktop: of its eight lines, the three
    # the well-known names reach -- what lab/snaffle/check.sh sees there
    server = server_host()
    server.no_share_list = True
    hits, errors, _ = run(server, before=160, after=160)
    # (in the order the names are asked for: SYSVOL before ADMIN$)
    assert tripped(hits, every=True) == [
        ("Green", "ReadableShare", "[Share]", unc("SYSVOL")),
        ("Red", "KeepPassOrKeyInCode", "[File]", unc("SYSVOL" + BS + "unattend.xml")),
        ("Black", "KeepDollarShares", "[Share]", unc("ADMIN$")), ("Green", "ReadableShare", "[Share]", unc("ADMIN$")),
        ("Black", "KeepPassMgrsByExtension", "[File]", unc("ADMIN$" + BS + "admin.kdbx"))]
    assert len(errors) == 2 and "can be read: SYSVOL, ADMIN$; there but not listable: none" in errors[1]
    # a probe that itself breaks off says nothing about the share: it is named under "no answer"
    ask = server.share_exists
    server.share_exists = lambda name: (_throws(OSError("STATUS_IO_TIMEOUT"))(name) if name == "ADMIN$" else ask(name))
    hits, errors, _ = run(server, before=160, after=160)
    assert len(errors) == 2 and "can be read: SYSVOL; there but not listable: none; no answer: ADMIN$" in errors[1]


def test_a_share_name_that_comes_back_with_its_terminator_is_cut_there():
    """Seen on the lab's Samba 4.17 (2026-12-12): every name of the share list came back with a
    NUL at its end, and a share asked for by such a name is 'not found' -- so the walk of every
    share on such a server failed, one error line each, and nothing was found."""
    class Conn:
        def listShares(self):
            return [{"shi1_netname": "scripts\x00", "shi1_type": 0, "shi1_remark": "the scripts\x00"},
                    {"shi1_netname": "IPC$\x00", "shi1_type": 0x80000003, "shi1_remark": "IPC\x00"},   # not a disk share
                    {"shi1_netname": "ADMIN$\x00", "shi1_type": 0},                        # no comment field at all
                    {"shi1_netname": "plain", "shi1_type": 0, "shi1_remark": ""}]

    host = sc.ImpacketHost("10.0.0.5", sc.parse_url(r"smb2+ntlm-password://CORP\u:p@10.0.0.5"))
    host.conn = Conn()
    assert host.list_shares() == [("scripts\x00", "the scripts\x00"), ("ADMIN$\x00", ""), ("plain", "")]   # as sent
    assert sc.clean("public\x00\x00") == "public" and sc.clean("plain") == "plain" and sc.clean("\x00") == ""
    # the cut is made where the list is used, so a host that lists its shares that way is walked
    # like any other
    padded = lab_host()
    padded.shares = [name + "\x00" for name in padded.shares]
    hits, errors, _ = run(padded)
    assert tripped(hits) == [("Yellow", "KeepDbConnStringPw", "[File]", unc("scripts" + BS + "web.config")),
                             ("Red", "KeepPassOrKeyInCode", "[File]", unc("SYSVOL" + BS + "unattend.xml")),
                             ("Black", "KeepPassMgrsByExtension", "[File]", unc("Users" + BS + "admin" + BS + "vault.kdbx"))]
    assert errors == []


def test_a_share_named_is_asked_for_by_name_and_said_of_when_it_is_not_there():
    # a host that lists its shares as usual, and three shares named for it
    host = FakeHost(["SYSVOL", "Users", "ADMIN$"], {"SYSVOL": [sc.Entry("unattend.xml", False)], "Users": []},
                    dict(LAB), refused={"ADMIN$"})
    hits, errors, _ = run(host, shares=["SYSVOL", "nope", "ADMIN$"])
    assert tripped(hits) == [("Red", "KeepPassOrKeyInCode", "[File]", unc("SYSVOL" + BS + "unattend.xml"))]
    assert errors == ["ERROR\t%s\tnope: no such share" % HOST,
                      "ERROR\t%s\tADMIN$: cannot be listed: STATUS_ACCESS_DENIED" % HOST]
    assert host.asked == ["SYSVOL", "nope", "ADMIN$"]     # the host was not asked for its list at all
    # a share whose listing fails outright: said of, not a crash, and nothing else is walked
    broken = FakeHost(["public"], {"public": [sc.Entry("a.kdbx", False)]}, {"public" + BS + "a.kdbx": b"k"})
    broken.share_exists = _throws(OSError("STATUS_IO_TIMEOUT"))
    hits, errors, _ = run(broken, shares=["public"])
    assert hits == [] and errors == ["ERROR\t%s\tpublic: cannot be listed: STATUS_IO_TIMEOUT" % HOST]
    assert tripped(run(broken)[0], every=True) == [("Green", "ReadableShare", "[Share]", unc("public")),
                                                   ("Black", "KeepPassMgrsByExtension", "[File]", unc("public" + BS + "a.kdbx"))]
    # the flag that switches the fallback off
    parsed = sc.build_parser().parse_args(["--no-known-shares", r"smb2+ntlm-nt://a:bb@h", "10.0.0.9"])
    assert parsed.no_known_shares is True and parsed.shares == ""
    assert sc.build_parser().parse_args([r"smb2+ntlm-nt://a:bb@h"]).no_known_shares is False
    assert sc.Options().known_shares is True and sc.Options(known_shares=False).known_shares is False
    assert sc.NO_SUCH_SHARE == {0xC00000CC, 0xC0000034}


def test_the_share_codes_are_told_apart_by_what_the_host_answers():
    """ImpacketHost.share_exists, on a stand-in connection: three answers, three outcomes. The
    stand-in errors have the two shapes impacket 0.13.1 raises (read in the runner image): the one
    SMBConnection raises has getErrorCode() and holds a number; the one the SMB 2/3 layer raises
    has get_error_code() and holds the status as four bytes. The first version of the test gave
    the stand-in a method of neither shape, and so proved nothing on the lab server."""
    class Refused(Exception):
        def __init__(self, code: int) -> None:
            super().__init__("SessionError")
            self.code = code

        def getErrorCode(self) -> int:      # smbconnection.SessionError
            return self.code

    class LowRefused(Exception):
        def __init__(self, code: int | bytes) -> None:
            super().__init__("SessionError")
            self.packet = {"Status": code if isinstance(code, bytes) else code.to_bytes(4, "little")}

        def get_error_code(self):           # smb3.SessionError
            return self.packet["Status"]

    class Conn:
        def __init__(self, answer) -> None:
            self.answer = answer

        def listPath(self, share: str, pattern: str):
            assert (share, pattern) == ("C$", "*")
            if isinstance(self.answer, Exception):
                raise self.answer
            return self.answer

    host = sc.ImpacketHost("10.0.0.5", sc.parse_url(r"smb2+ntlm-password://CORP\u:p@10.0.0.5"))
    host.conn = Conn([1])
    assert host.share_exists("C$") is True
    host.conn = Conn(Refused(0xC00000CC))
    assert host.share_exists("C$") is False              # STATUS_BAD_NETWORK_NAME
    host.conn = Conn(Refused(0xC0000034))
    assert host.share_exists("C$") is False              # STATUS_OBJECT_NAME_NOT_FOUND
    host.conn = Conn(LowRefused(0xC00000CC))
    assert host.share_exists("C$") is False              # the other class, the same two statuses
    host.conn = Conn(LowRefused(0xC0000022))
    assert host.share_exists("C$").startswith("cannot be listed: ")
    host.conn = Conn(Refused(0xC0000022))
    assert host.share_exists("C$").startswith("cannot be listed: ")   # STATUS_ACCESS_DENIED: there, refused
    host.conn = Conn(ConnectionRefusedError("connection reset"))
    assert host.share_exists("C$") == "cannot be listed: connection reset"
    # the status itself, however it is handed over
    assert sc.status_of(Refused(0xC00000CC)) == 0xC00000CC and sc.status_of(LowRefused(0xC0000034)) == 0xC0000034
    assert sc.status_of(OSError("no status here")) is None
    assert sc.status_of(LowRefused(bytes([0xCC, 0]))) is None      # a status is four bytes or nothing


def test_an_unreadable_directory_and_a_locked_file_are_error_lines_and_the_walk_goes_on():
    host = FakeHost(["public"], {"public": [sc.Entry("locked.kdbx", False), sc.Entry("users", True), sc.Entry("a.kdbx", False)],
                                 "public\\users": [sc.Entry("v.vnc.ini", False)]},
                    {"public\\locked.kdbx": b"k", "public\\users\\v.vnc.ini": b"password = x\n", "public\\a.kdbx": b"k"},
                    unreadable={"public\\users"}, locked={"public\\locked.kdbx"})
    hits, errors, _ = run(host)
    assert tripped(hits) == [("Black", "KeepPassMgrsByExtension", "[File]", unc("public\\a.kdbx"))]
    assert sorted(errors) == [
        "ERROR\t%s\tcould not list %s: STATUS_ACCESS_DENIED" % (HOST, unc("public\\users")),
        "ERROR\t%s\tcould not open %s: STATUS_ACCESS_DENIED" % (HOST, unc("public\\locked.kdbx"))]


def test_a_reparse_point_directory_is_not_entered():
    loop = sc.Entry("loop", True, attributes=sc.DIRECTORY | sc.REPARSE_POINT)
    host = FakeHost(["public"], {"public": [loop, sc.Entry("a.kdbx", False)], "public\\loop": [loop]},
                    {"public\\a.kdbx": b"k"})
    hits, errors, _ = run(host)
    assert tripped(hits) == [("Black", "KeepPassMgrsByExtension", "[File]", unc("public\\a.kdbx"))] and errors == []


def test_a_relay_runs_the_named_content_rules_in_their_order_and_a_bak_is_looked_through():
    rules = sc.RuleSet.load()
    web = rules.decide_file("web.config", unc("s\\web.config"))
    assert web and all(r.action == "Relay" for r in web) and "RelayConfigByExtension" in [r.name for r in web]
    targets = [r.name for r in rules.to_run(web)]
    assert "KeepDbConnStringPw" in targets and all(rules.all[n].scope == "ContentsEnumeration" for n in targets)
    assert len(targets) == len(set(targets))
    assert (rules._extension("notes.txt.bak"), rules._extension("x.bak"), rules._extension("x")) == (".txt", ".bak", "")
    assert rules._extension("notes.txt.BAK") == ".BAK"      # Snaffler's test is on '.bak' as it is spelled
    assert rules.decide_file("notes.txt.bak", unc("s\\notes.txt.bak")) and rules.decide_file("x", unc("s\\x")) is None


def test_the_login_url_and_the_command_line_the_plan_passes():
    got = sc.parse_url(r"smb2+ntlm-password://CORP\jdoe:P%40ss%3Aw%2Fd@10.0.0.5")
    assert got == {"user": "jdoe", "secret": "P@ss:w/d", "domain": "CORP", "host": "10.0.0.5", "by_hash": False,
                   "kerberos": None, "dc": None, "nfs": None}
    local = sc.parse_url(r"smb2+ntlm-nt://jdoe:aabb@h")
    assert local["by_hash"] is True and local["domain"] == "" and local["secret"] == "aabb" and local["kerberos"] is None
    for bad in ("smb2+kerberos://a:b@h", "smb2+kerberos+rc4://d\\a:b@h", "smb2+ntlm-password://onlyuser@h", "file:///x"):
        with pytest.raises(ValueError):
            sc.parse_url(bad)
    parsed = sc.build_parser().parse_args([
        "--no-progress", "-e", "-w", "16", "--dl-total", "4", "--dl-per-machine", "2", "--maxfile", "10485760",
        "--chars-before-match", "160", "--chars-after-match", "160", "-b", "/ws/dl", "-o", "/ws/out",
        r"smb2+ntlm-password://a:b@h", "10.0.0.9", "10.0.0.9"])
    assert parsed.targets == ["10.0.0.9", "10.0.0.9"] and parsed.errors and parsed.chars_after_match == 160
    assert parsed.maxfile == 10485760 and parsed.out_file == "/ws/out"


def test_text_is_read_by_the_mark_at_the_front_of_the_file():
    text = '$password = "Zaq12wsX"\n'
    for data in (b"\xef\xbb\xbf" + text.encode(), bytes((255, 254)) + text.encode("utf-16-le"),
                 bytes((254, 255)) + text.encode("utf-16-be"), bytes((255, 254, 0, 0)) + text.encode("utf-32-le"),
                 bytes((0, 0, 254, 255)) + text.encode("utf-32-be")):
        assert sc.decode(data) == text, data[:4]
    assert sc.decode(text.encode()) == text and sc.decode(b"") == ""
    assert sc.decode(b"caf\xe9") == "caf�"          # no mark: UTF-8, and what is not UTF-8 is U+FFFD
    assert sc.decode(text.encode("utf-16-le")) == "".join(c + "\x00" for c in text)   # no mark: not UTF-16 to Snaffler
    # ... and so the rules see a UTF-16 script's password, as Snaffler's do (File.ReadAllText)
    host = FakeHost(["s"], {"s": [sc.Entry("a.ps1", False), sc.Entry("b.ps1", False), sc.Entry("c.ps1", False)]},
                    {"s\\a.ps1": bytes((255, 254)) + text.encode("utf-16-le"),          # UTF-16, its mark
                     "s\\b.ps1": text.encode("utf-16-le"),                              # no mark
                     "s\\c.ps1": b"\xef\xbb\xbf" + text.encode()})                      # UTF-8, its mark
    hits, errors, _ = run(host, before=160, after=160)
    assert lines_of(hits) == [
        ("KeepCmdCredentials", "a.ps1", '$password = "Zaq12wsX"' + BS + "n"), ("KeepPassOrKeyInCode", "a.ps1", '$password = "Zaq12wsX"' + BS + "n"),
        ("KeepCmdCredentials", "c.ps1", '$password = "Zaq12wsX"' + BS + "n"), ("KeepPassOrKeyInCode", "c.ps1", '$password = "Zaq12wsX"' + BS + "n")]
    assert errors == []
    # a file that grew between the listing and the read is skipped: a line only for what a rule named by itself
    grow = FakeHost(["s"], {"s": [sc.Entry("web.config", False, 10)]}, {"s\\web.config": b"x" * 50})
    grow.read = lambda share, path, limit: None
    hits, _, stats = run(grow)
    assert tripped(hits) == [] and stats.skipped == 1


# -- the golden file: the lab server's answer, replayed without a server ---------------------------------

CR, BS = chr(13), chr(92)


SCCM_SHARE = "SCCMContentLib$"
SCCM_HASH = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
SCCM_STORED = "FileLib" + BS + "ABCD" + BS + SCCM_HASH
CERTS = Path(__file__).resolve().parents[2] / "lab" / "snaffle" / "certs"


def server_host() -> FakeHost:
    """lab/snaffle/samba.sh's server, file for file (EXPECTED.md)."""
    def marked(mark: bytes, text: str, codec: str) -> bytes:
        return mark + text.encode(codec)

    files = {
        "scripts" + BS + "reset.ps1": b'$user = "CORP\\svc_web"\n$pass = "Sm0ke-Pass-2026!"\nInvoke-Something -Credentials $pass\n',
        "scripts" + BS + "web.config": b'connectionString="Server=dc01;User Id=sa;Password=Sql-Pass-9;"\n',
        "scripts" + BS + "crlf.ps1": ('$password = "Crlf-Pass-5"' + CR + "\n" + '$path = "C:' + BS + 'temp"' + CR + "\n").encode(),
        "SYSVOL" + BS + "unattend.xml": b'<?xml version="1.0"?>\n<unattend><Password><Value>Xml-Pass-1</Value></Password></unattend>\n',
        "Users" + BS + "admin" + BS + "vault.kdbx": bytes(range(256)) + bytes(44),
        "Users" + BS + "admin" + BS + "vnc.ini": b"[connection]\npassword = Vnc-Pass-3\n",
        "Users" + BS + "admin" + BS + "utf16.ps1": marked(bytes((255, 254)), '$password = "U16-Pass-6"', "utf-16-le"),
        "public" + BS + "readme.txt": b"a readme with nothing in it\n",
        "public" + BS + "empty.kdbx": b"",
        "public" + BS + "big.vmdk": b"",
        "public" + BS + "big.ps1": b"",
        "public" + BS + "Windows" + BS + "System32" + BS + "x.kdbx": b"k",
        "public" + BS + "locked" + BS + "locked.kdbx": b"k",
        "ADMIN$" + BS + "admin.kdbx": b"k",
        "print$" + BS + "driver.kdbx": b"k",
        "public" + BS + "utf8bom.ps1": marked(b"\xef\xbb\xbf", '$password = "U8-Pass-8"\n', "utf-8"),
        "public" + BS + "utf16be.ps1": marked(bytes((254, 255)), '$password = "U16BE-Pass-11"', "utf-16-be"),
        "public" + BS + "utf32.ps1": marked(bytes((255, 254, 0, 0)), '$password = "U32-Pass-12"', "utf-32-le"),
        "public" + BS + "utf16nobom.ps1": '$password = "U16NoBom-Pass-14"'.encode("utf-16-le"),
        "public" + BS + "sdk" + BS + "credentialprovider.idl": b"interface ICredentialProvider {}\n",
        SCCM_SHARE + BS + SCCM_STORED: b'$password = "Sccm-Pass-13"\n',
        SCCM_SHARE + BS + "FileLib" + BS + "ZZZZ" + BS + "unpointed.kdbx": b"k",
        SCCM_SHARE + BS + "DataLib" + BS + "LabApp" + BS + "Deploy.ps1.INI": b"[File]\nHash=" + SCCM_HASH.encode() + b"\n",
        SCCM_SHARE + BS + "DataLib" + BS + "LabApp" + BS + "notes.txt": b"not a pointer\n",
        SCCM_SHARE + BS + "DataLib" + BS + "LabApp" + BS + "Gone.ps1.INI": b"[File]\nHash=0123456789ABCDEF0123456789ABCDEF01\n",
    }
    for name in ("lab-open.pem", "lab-ca.p12", "lab-locked.pfx", "lab-nocert.der", "lab-onlykey.pem"):
        files["public" + BS + "certs" + BS + name] = (CERTS / name).read_bytes()
    users_admin = "Users" + BS + "admin"
    system32 = "public" + BS + "Windows" + BS + "System32"
    certs = "public" + BS + "certs"
    datalib_app = SCCM_SHARE + BS + "DataLib" + BS + "LabApp"
    dirs = {
        "scripts": [sc.Entry("reset.ps1", False), sc.Entry("web.config", False), sc.Entry("crlf.ps1", False)],
        "SYSVOL": [sc.Entry("unattend.xml", False)],
        "Users": [sc.Entry("admin", True)],
        users_admin: [sc.Entry("vault.kdbx", False), sc.Entry("vnc.ini", False), sc.Entry("utf16.ps1", False)],
        "public": [sc.Entry("readme.txt", False), sc.Entry("empty.kdbx", False), sc.Entry("big.vmdk", False, 10485761),
                   sc.Entry("big.ps1", False, 10485761), sc.Entry("Windows", True), sc.Entry("locked", True),
                   sc.Entry("utf8bom.ps1", False), sc.Entry("utf16be.ps1", False), sc.Entry("utf32.ps1", False),
                   sc.Entry("utf16nobom.ps1", False), sc.Entry("sdk", True), sc.Entry("certs", True)],
        "public" + BS + "Windows": [sc.Entry("System32", True)],
        system32: [sc.Entry("x.kdbx", False)],
        "public" + BS + "sdk": [sc.Entry("credentialprovider.idl", False)],
        certs: [sc.Entry(name, False) for name in sorted(p.name for p in CERTS.iterdir())],
        "ADMIN$": [sc.Entry("admin.kdbx", False)],
        "print$": [sc.Entry("driver.kdbx", False)],
        "public" + BS + "locked": [sc.Entry("locked.kdbx", False)],
        SCCM_SHARE: [sc.Entry("DataLib", True), sc.Entry("FileLib", True)],
        SCCM_SHARE + BS + "DataLib": [sc.Entry("LabApp", True)],
        datalib_app: [sc.Entry("Deploy.ps1.INI", False), sc.Entry("notes.txt", False), sc.Entry("Gone.ps1.INI", False)],
        SCCM_SHARE + BS + "FileLib": [sc.Entry("ABCD", True), sc.Entry("ZZZZ", True)],
        SCCM_SHARE + BS + "FileLib" + BS + "ABCD": [sc.Entry(SCCM_HASH, False)],
        SCCM_SHARE + BS + "FileLib" + BS + "ZZZZ": [sc.Entry("unpointed.kdbx", False)],
    }
    return FakeHost(["scripts", "Users", "SYSVOL", "public", "ADMIN$", "print$", SCCM_SHARE], dirs, files,
                    unreadable={"public" + BS + "locked"})


LAB_SHARES = ["scripts", "Users", "SYSVOL", "public", "ADMIN$", "print$", SCCM_SHARE]


def _compare(monkeypatch, result: str) -> tuple[int, str]:
    """Run lab/snaffle/compare.py on a result file against the golden file; (exit code, what it said)."""
    import contextlib
    import importlib.util
    import io
    import sys
    lab = Path(__file__).resolve().parents[2] / "lab" / "snaffle"
    spec = importlib.util.spec_from_file_location("snaffle_compare", lab / "compare.py")
    compare = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(compare)
    monkeypatch.setattr(sys, "argv", ["compare.py", str(lab / "golden.tsv"), result])
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = compare.main()
    return code, out.getvalue()


def _write(path, lines: list[str]) -> str:
    with open(path, "w", encoding="utf-8", newline="") as handle:
        for line in lines:
            handle.write(line + CR + "\n")
    return str(path)


def test_the_golden_file_is_what_the_lab_server_gives_replayed_in_memory(monkeypatch, tmp_path):
    host = server_host()
    hits, errors, stats = run(host, before=160, after=160, shares=LAB_SHARES)
    code, said = _compare(monkeypatch, _write(tmp_path / "a.tsv", hits))
    assert code == 0, said
    assert "golden file: 31 lines | written now: 31 lines | the same (triage, rule, kind, path, text): 31" in said
    # what is not written is as much a part of it: the unreadable directory is an error line, and
    # none of the files that give nothing gives a line
    assert len(hits) == 31 and len(errors) == 1 and "public" + BS + "locked" in errors[0]
    assert stats.files == 19 and stats.skipped == 2          # 17 files, 2 pointers; 2 too large
    assert sorted(host.opened) == [("ADMIN$", "admin.kdbx"), ("Users", "admin" + BS + "vault.kdbx"),
                                   ("public", "empty.kdbx")]   # opened, and not read: nothing would look inside
    silent = ("readme.txt", "reset.ps1", "vnc.ini", "x.kdbx", "driver.kdbx", "utf16nobom.ps1",
              "credentialprovider.idl", "big.ps1", "unpointed.kdbx", "Gone.ps1", "notes.txt")
    assert not [name for name in silent if any(name in hit for hit in hits)]
    # the one line whose text the engine bundle changed, and why (golden.tsv's note says it too)
    lab = Path(__file__).resolve().parents[2] / "lab" / "snaffle" / "golden.tsv"
    (vmdk,) = [row.split("\t") for row in lab.read_text(encoding="utf-8").splitlines() if "big.vmdk" in row]
    assert vmdk[4] == "" and "its text changed 2026-12-12" in vmdk[5]
    # the plan reads the lab's lines as they are, the content library's two included
    kept = snaffle.collect(hits, hosts={HOST}, min_triage="green", max_hits=300)
    assert kept["total"] == 31 and len(kept["hits"]) == 31 and kept["counts"] == {
        "Black": 4, "Red": 19, "Yellow": 2, "Green": 6, "Gray": 0}
    (stored,) = [h for h in kept["hits"] if h["share"] == SCCM_SHARE and h["rule"] == "KeepCmdCredentials"]
    assert stored["path"] == "FileLib" + BS + "ABCD" + BS + SCCM_HASH + "#_as_#" + unc(SCCM_SHARE + BS + "DataLib" + BS + "LabApp" + BS + "Deploy.ps1")
    assert stored["triage"] == "Red" and stored["size"] == "27" and stored["manual_pull"] is False
    shares = [h for h in kept["hits"] if h["rule"] == "ReadableShare"]
    assert len(shares) == 6 and all(h["path"] == "" for h in shares)
    # at the plan's own lowest triage (yellow) the shares' Green lines are counted and not kept
    yellow = snaffle.collect(hits, hosts={HOST}, min_triage="yellow", max_hits=300)
    assert yellow["total"] == 31 and len(yellow["hits"]) == 25 and yellow["counts"]["Green"] == 6
    # a line the golden file has and the run does not write: named, and the check fails
    code, said = _compare(monkeypatch, _write(tmp_path / "b.tsv", hits[1:]))
    first = hits[0].split("\t")
    assert code == 1 and "MISSING, in the golden file and not written now: %s %s %s" % (first[2], first[3], first[1]) in said
    # a line the golden file does not have: named too
    extra = list(first)
    extra[8] = extra[8] + ".copy"
    code, said = _compare(monkeypatch, _write(tmp_path / "c.tsv", hits + ["\t".join(extra)]))
    assert code == 1 and "EXTRA, written now and not in the golden file: " in said
    # and other text around a match
    code, said = _compare(monkeypatch, _write(tmp_path / "d.tsv", [hit.replace("Sql-Pass-9", "Sql-Pass-8") for hit in hits]))
    assert code == 1 and "TEXT DIFFERS: Yellow KeepDbConnStringPw [File]" in said


# -- what Snaffler does that the engine bundle built ------------------------------------------------


def test_every_share_this_login_can_list_gets_a_green_line_with_its_comment():
    host = FakeHost(["public", "ADMIN$", "print$", "Users"], {"public": [], "ADMIN$": []}, {},
                    comments={"public": "shared docs\\drafts", "ADMIN$": "Far away", "print$": "printers"})
    host.unreadable.add("Users")
    hits, errors, _ = run(host)
    assert tripped(hits, every=True) == [
        ("Green", "ReadableShare", "[Share]", unc("public")),
        ("Black", "KeepDollarShares", "[Share]", unc("ADMIN$")),     # Snaffler writes both for such a share
        ("Green", "ReadableShare", "[Share]", unc("ADMIN$"))]
    rows = [h.split("\t") for h in hits]
    assert [r[9] for r in rows] == ["shared docs" + BS * 2 + "drafts", "", "Far away"]
    assert rows[0][4] == "R" and rows[0][5] == "0" and rows[0][6] == "" and rows[0][7] == ""
    # print$ is discarded by a share rule and Users cannot be listed: no line for either
    assert errors == ["ERROR\t%s\tcould not list %s: STATUS_ACCESS_DENIED" % (HOST, unc("Users"))]
    # a share that was asked for by name, or found under a well-known name, has no comment to show
    assert run(host, shares=["public"])[0][0].split("\t")[9] == ""
    host.no_share_list = True
    assert all(h.split("\t")[9] == "" for h in run(host)[0])
    # the comment is the client's data: it goes to the depot as the share item's sealed value, nowhere else
    kept = snaffle.collect(hits, hosts={HOST}, min_triage="green", max_hits=300)
    assert kept["counts"]["Green"] == 2 and kept["hits"][0]["rule"] == "ReadableShare"
    assert kept["records"][0]["kind"] == "share" and kept["records"][0]["value"] == "shared docs" + BS * 2 + "drafts"
    assert "drafts" not in str(kept["hits"]) and "drafts" not in str(kept["counts"])


def test_a_file_a_post_match_rule_names_is_dropped_after_the_rules_matched_it():
    rules = sc.RuleSet.load()
    path = unc("public" + BS + "sdk" + BS + "credentialprovider.idl")
    assert [r.name for r in rules.decide_file("credentialprovider.idl", path)] == ["KeepNameContainsGreen"]
    assert rules.post_match("credentialprovider.idl", path)                 # by name, spelled either way
    assert rules.post_match("PSEXEC.EXE", unc("tools" + BS + "PSEXEC.EXE"))
    assert rules.post_match("x.dll", unc("Program Files" + BS + "Git" + BS + "mingw64" + BS + "bin" + BS + "x.dll"))   # by path
    assert not rules.post_match("notes.idl", unc("sdk" + BS + "notes.idl")) and not rules.post_match("x.dll", unc("bin" + BS + "x.dll"))
    host = FakeHost(["public"], {"public": [sc.Entry("sdk", True)],
                                 "public" + BS + "sdk": [sc.Entry("credentialprovider.idl", False), sc.Entry("other.idl", False)]},
                    {"public" + BS + "sdk" + BS + "credentialprovider.idl": b"interface ICredentialProvider {}\n",
                     "public" + BS + "sdk" + BS + "other.idl": b"interface IOther {}\n"})
    hits, errors, _ = run(host)
    assert tripped(hits) == [] and errors == [] and host.read_calls == [] and host.opened == []


def _cert(password: bytes | None, common_name: str = "made-in-a-test") -> bytes:
    """A .pfx made here, with the password given (None: whatever this library does with none)."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import pkcs12
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=365)).sign(key, hashes.SHA256()))
    encryption = serialization.NoEncryption() if password is None else serialization.BestAvailableEncryption(password)
    return pkcs12.serialize_key_and_certificates(b"made", key, cert, None, encryption)


def test_the_certificate_rule_reports_every_file_of_those_extensions_with_what_it_is():
    """Snaffler's one CheckForKeys rule, in its words. The lab's five files are kept in
    lab/snaffle/certs (made by a script like _cert, valid 2026 to 2040)."""
    expected = {
        "lab-open.pem": ["HasPrivateKey", "NoPasswordRequired", "Subject:CN=lab-open", "KeyEncipherment, DigitalSignature",
                         "Server Authentication|Client Authentication", "DNS Name=lab-open.lab",
                         "Expiry:2040-01-01 00:00:00", "Issuer:CN=lab-open"],
        "lab-ca.p12": ["PasswordCracked: mimikatz", "HasPrivateKey", "Subject:CN=lab-ca", "IsCACert",
                       "CrlSign, KeyCertSign, DigitalSignature", "Expiry:2040-01-01 00:00:00", "Issuer:CN=lab-ca"],
        "lab-locked.pfx": ["HasPassword", "LookNearbyFor.txtFiles"],     # not one of the guesses, nor its own name
        "lab-nocert.der": [],                                            # a certificate, and no key: nothing to say
        "lab-onlykey.pem": ["HasPrivateKey", "NoPasswordRequired"],      # a key and no certificate (Snaffler says nothing)
    }
    for name, reasons in expected.items():
        assert sc.cert_reasons((CERTS / name).read_bytes(), name) == reasons, name
    # made here: a password that is one of the guesses is named; one that is the file's own name is
    # named too; one that is neither keeps the file closed; a file that is no certificate at all is
    # "closed" too, as in Snaffler
    made = sc.cert_reasons(_cert(b"changeme"), "a.pfx")
    assert made[:3] == ["PasswordCracked: changeme", "HasPrivateKey", "Subject:CN=made-in-a-test"]
    assert made[-2].startswith("Expiry:") and made[-1] == "Issuer:CN=made-in-a-test" and "DigitalSignature" not in made
    assert sc.cert_reasons(_cert(b"Zq8-own-name-9"), "Zq8-own-name-9.pfx")[0] == "PasswordCracked: Zq8-own-name-9"
    assert sc.cert_reasons(_cert(b"not-a-guess-at-all"), "plain.pfx") == ["HasPassword", "LookNearbyFor.txtFiles"]
    assert sc.cert_reasons(b"this is not a certificate", "x.pfx") == ["HasPassword", "LookNearbyFor.txtFiles"]
    assert sc.cert_reasons(b"this is not a certificate", "x.pem") == [] and sc.cert_reasons(b"\x30\x00", "x.der") == []
    assert sc.cert_reasons(_cert(None), "none.pfx")[:2] == ["HasPrivateKey", "NoPasswordRequired"]
    # a blank password: the file opens with "" and not with nothing (a stand-in for the library's
    # two answers, since this library will not make such a file)
    import cryptography.hazmat.primitives.serialization.pkcs12 as pkcs12

    from cryptography import x509

    certificate = x509.load_der_x509_certificate((CERTS / "lab-nocert.der").read_bytes())

    def blank_password(data: bytes, password):
        if password is None:
            raise ValueError("Invalid password or PKCS12 data")
        return "key", certificate, []

    real, pkcs12.load_key_and_certificates = pkcs12.load_key_and_certificates, blank_password
    try:
        blank = sc.cert_reasons(b"blank", "blank.pfx")
        assert blank[:2] == ["PasswordBlank", "HasPrivateKey"] and "Subject:CN=lab-nocert" in blank
    finally:
        pkcs12.load_key_and_certificates = real
    # through the walk: one Red line for every file of those extensions, the rule's own triage
    names = sorted(expected) + ["made.PFX", "garbage.pkcs12"]
    files = {"public" + BS + n: (CERTS / n).read_bytes() for n in expected}
    files["public" + BS + "made.PFX"] = _cert(b"1234")
    files["public" + BS + "garbage.pkcs12"] = b"not a certificate"
    host = FakeHost(["public"], {"public": [sc.Entry(n, False) for n in names]}, files)
    hits, errors, _ = run(host)
    assert tripped(hits) == [("Red", "RelayCertByExtension", "[File]", unc("public" + BS + n)) for n in names]
    shown = {h.split("\t")[8].rsplit(BS, 1)[-1]: h.split("\t")[9] for h in hits}
    assert shown["lab-ca.p12"].startswith("PasswordCracked: mimikatz,HasPrivateKey,") and shown["lab-nocert.der"] == ""
    assert shown["made.PFX"].startswith("PasswordCracked: 1234,HasPrivateKey,Subject:CN=made-in-a-test,") and shown["garbage.pkcs12"] == "HasPassword,LookNearbyFor.txtFiles"
    assert len(host.read_calls) == 7 and errors == []
    # too large to read: the line says so (Snaffler's certificate rule has no size limit of its own);
    # one that cannot be opened: no hit, one error line
    big = FakeHost(["public"], {"public": [sc.Entry("a.pem", False, 11 * 1024 ** 2), sc.Entry("b.pem", False)]},
                   {"public" + BS + "a.pem": b"", "public" + BS + "b.pem": b"k"}, locked={"public" + BS + "b.pem"})
    hits, errors, _ = run(big)
    assert tripped(hits) == [("Red", "RelayCertByExtension", "[File]", unc("public" + BS + "a.pem"))]
    assert [h for h in hits if "a.pem" in h][0].split("\t")[9] == sc.SIZE_SKIPPED
    assert errors == ["ERROR\t%s\tcould not read %s: STATUS_SHARING_VIOLATION" % (HOST, unc("public" + BS + "b.pem"))]


def test_a_file_is_opened_the_way_impacket_opens_one():
    """ImpacketHost.can_read on a stand-in connection with impacket 0.13.1's signatures
    (SMBConnection.openFile(self, treeId, pathName, desiredAccess=3, shareMode=1, ...) and
    closeFile(self, treeId, fileId)). The first version of this called openFile with a share's
    name and a keyword of its own; the walk's own stand-in had answered to both, and the lab's
    server refused every one of the three files it was asked about."""
    calls: list[tuple] = []

    class Conn:
        def connectTree(self, share):
            calls.append(("tree", share))
            return 7

        def openFile(self, treeId, pathName, desiredAccess=3, shareMode=1, creationOption=64,
                     creationDisposition=1, fileAttributes=128, impersonationLevel=2, securityFlags=0,
                     oplockLevel=0, createContexts=None):
            calls.append(("open", treeId, pathName, desiredAccess, shareMode))
            return 9

        def closeFile(self, treeId, fileId):
            calls.append(("close", treeId, fileId))

    host = sc.ImpacketHost("10.0.0.5", sc.parse_url(r"smb2+ntlm-password://CORP\u:p@10.0.0.5"))
    host.conn = Conn()
    host.can_read("Users", "admin" + BS + "vault.kdbx")
    assert calls == [("tree", "Users"), ("open", 7, "admin" + BS + "vault.kdbx", 1, 7), ("close", 7, 9)]
    # and one file's own listing, the way a pointer's target is looked for
    class Item:
        def get_longname(self):
            return "ABCDEF"

        def get_attributes(self):
            return 0x80

        def get_filesize(self):
            return 27

        def get_mtime(self):
            return 0

    class Listing(Conn):
        def listPath(self, share, path):
            assert (share, path) == ("Users", "admin" + BS + "ABCDEF")
            return [Item()]

    host.conn = Listing()
    entry = host.entry("Users", "admin" + BS + "ABCDEF")
    assert (entry.name, entry.size, entry.is_dir, entry.attributes) == ("ABCDEF", 27, False, 0x80)


def test_an_sccm_content_library_is_walked_by_its_pointers():
    host = server_host()
    hits, errors, stats = run(host, shares=[SCCM_SHARE], before=160, after=160)
    stored = unc(SCCM_SHARE + BS + SCCM_STORED) + "#_as_#" + unc(SCCM_SHARE + BS + "DataLib" + BS + "LabApp" + BS + "Deploy.ps1")
    assert tripped(hits, every=True) == [
        ("Yellow", "KeepSCCMShares", "[Share]", unc(SCCM_SHARE)),
        ("Green", "ReadableShare", "[Share]", unc(SCCM_SHARE)),
        ("Red", "KeepCmdCredentials", "[File]", stored), ("Red", "KeepPassOrKeyInCode", "[File]", stored)]
    # the file is read where it is stored, and its line gives that path, then the pointer's name
    # without .INI, as the name it was classified under (a .ps1: the rules for scripts ran on it)
    assert sorted(host.read_calls) == sorted([
        (SCCM_SHARE, "DataLib" + BS + "LabApp" + BS + "Deploy.ps1.INI"),
        (SCCM_SHARE, "DataLib" + BS + "LabApp" + BS + "Gone.ps1.INI"), (SCCM_SHARE, SCCM_STORED)])
    row = [h.split("\t") for h in hits if "KeepCmdCredentials" in h][0]
    assert row[5] == "27" and row[9] == '$password = "Sccm-Pass-13"' + BS + "n" and errors == []
    # the pointer to a file that is not there, the note that is no pointer, the file in the file
    # library that nothing points at, the library's own files at its root: nothing for any of them
    assert not any(word in hit for hit in hits for word in ("Gone", "notes.txt", "unpointed", "ZZZZ"))
    # the same library as a directory inside a share
    inside = "public" + BS + "SCCMContentLib"
    share, dirs, files = host.shares, host.dirs, host.files
    host = FakeHost(["public"], {inside + k[len(SCCM_SHARE):]: v for k, v in dirs.items() if k.startswith(SCCM_SHARE)} | {"public": [sc.Entry("SCCMContentLib", True)]},
                    {inside + k[len(SCCM_SHARE):]: v for k, v in files.items() if k.startswith(SCCM_SHARE)})
    hits, errors, _ = run(host, before=160, after=160)
    assert tripped(hits) == [("Red", "KeepCmdCredentials", "[File]", stored.replace(unc(SCCM_SHARE), unc(inside))),
                             ("Red", "KeepPassOrKeyInCode", "[File]", stored.replace(unc(SCCM_SHARE), unc(inside)))]
    assert tripped(hits, every=True)[0] == ("Green", "ReadableShare", "[Share]", unc("public")) and errors == []
    # a pointer to a file the server has pruned is the usual thing in an old library: the host
    # answers "no such thing", and nothing is said of it (the lab's server answered exactly so)
    class Gone(Exception):
        def getErrorCode(self) -> int:      # smbconnection.SessionError, as SMBConnection raises it
            return 0xC0000034

    broken = server_host()
    server_entry = server_host().entry
    broken.entry = lambda share, path: (_throws(Gone())(share, path) if "FileLib" + BS + "0123" in path
                                         else server_entry(share, path))
    hits, errors, _ = run(broken, shares=[SCCM_SHARE])
    assert len(hits) == 4 and errors == []
    # a library with no DataLib under it is said of, and nothing else is walked there
    bare = FakeHost([SCCM_SHARE], {SCCM_SHARE: [sc.Entry("root.kdbx", False)]}, {SCCM_SHARE + BS + "root.kdbx": b"k"},
                    unreadable={SCCM_SHARE + BS + "DataLib"})
    hits, errors, _ = run(bare)
    assert tripped(hits) == [("Yellow", "KeepSCCMShares", "[Share]", unc(SCCM_SHARE))]
    assert len(errors) == 1 and errors[0].startswith("ERROR\t%s\tcould not list %s: " % (HOST, unc(SCCM_SHARE + BS + "DataLib")))


def test_a_rule_directory_can_replace_the_default_set_or_be_laid_over_it(tmp_path):
    custom = tmp_path / "rules"
    custom.mkdir()
    (custom / "lab.toml").write_text(
        "[[ClassifierRules]]\nEnumerationScope = \"FileEnumeration\"\nRuleName = \"KeepLabFiles\"\n"
        "MatchAction = \"Relay\"\nMatchLocation = \"FileExtension\"\nWordListType = \"Regex\"\n"
        "WordList = [\"\\\\.lab$\"]\nTriage = \"Gray\"\nRelayTargets = [\"KeepLabWord\"]\n"
        "[[ClassifierRules]]\nEnumerationScope = \"ContentsEnumeration\"\nRuleName = \"KeepLabWord\"\n"
        "MatchAction = \"Snaffle\"\nMatchLocation = \"FileContentAsString\"\nWordListType = \"Regex\"\n"
        "WordList = [\"lab-secret-\\\\d+\"]\nTriage = \"Black\"\n", encoding="utf-8")
    (custom / "over.toml").write_text(
        "[[ClassifierRules]]\nEnumerationScope = \"ShareEnumeration\"\nRuleName = \"KeepDollarShares\"\n"
        "MatchAction = \"Snaffle\"\nMatchLocation = \"ShareName\"\nWordListType = \"EndsWith\"\n"
        "WordList = [\"\\\\$\"]\nTriage = \"Yellow\"\n", encoding="utf-8")
    default = sc.RuleSet.load()
    assert len(default.all) == 88 and "KeepLabWord" not in default.all
    instead = sc.RuleSet.load(instead=custom)                         # Snaffler's -p: in place of the defaults
    assert set(instead.all) == {"KeepLabFiles", "KeepLabWord", "KeepDollarShares"}
    assert [r.name for r in instead.shares] == ["KeepDollarShares"] and instead.post == []
    over = sc.RuleSet.load(extra=custom)                              # laid over them
    assert set(over.all) == set(default.all) | {"KeepLabFiles", "KeepLabWord"} and len(over.post) == 2
    assert over.all["KeepDollarShares"].triage == "Yellow" and default.all["KeepDollarShares"].triage == "Black"
    assert over.files[0].name == "KeepLabFiles"                        # the added rules come first
    # and through the walk: the lab's files under the replaced set, and under the laid-over one
    host = FakeHost(["public", "C$"], {"public": [sc.Entry("x.lab", False), sc.Entry("vault.kdbx", False)]},
                    {"public" + BS + "x.lab": b"the lab-secret-4711 is here\n", "public" + BS + "vault.kdbx": b"k"})
    hits, _, _ = run(host, rules=instead)
    assert tripped(hits, every=True) == [("Green", "ReadableShare", "[Share]", unc("public")),
                                         ("Black", "KeepLabWord", "[File]", unc("public" + BS + "x.lab")),
                                         ("Yellow", "KeepDollarShares", "[Share]", unc("C$")),
                                         ("Green", "ReadableShare", "[Share]", unc("C$"))]
    hits, _, _ = run(host, rules=over)
    assert tripped(hits) == [("Black", "KeepLabWord", "[File]", unc("public" + BS + "x.lab")),
                             ("Black", "KeepPassMgrsByExtension", "[File]", unc("public" + BS + "vault.kdbx")),
                             ("Yellow", "KeepDollarShares", "[Share]", unc("C$"))]
    # a rule that does not compile is said of, not walked with
    (custom / "broken.toml").write_text("[[ClassifierRules]]\nRuleName = \"Bad\"\nEnumerationScope = \"FileEnumeration\"\n"
                                        "MatchAction = \"Snaffle\"\nMatchLocation = \"FileName\"\nWordList = [\"(\"]\n", encoding="utf-8")
    import re
    with pytest.raises(re.error):
        sc.RuleSet.load(extra=custom)
    with pytest.raises(FileNotFoundError):
        sc.RuleSet.load(instead=tmp_path / "nowhere")
    parsed = sc.build_parser().parse_args([r"--rules", str(custom), r"smb2+ntlm-nt://a:bb@h", "10.0.0.9"])
    assert parsed.rules == str(custom) and parsed.add_rules == ""
    parsed = sc.build_parser().parse_args([r"--add-rules", str(custom), r"smb2+ntlm-nt://a:bb@h"])
    assert parsed.add_rules == str(custom) and parsed.rules == ""
    # main: a rule directory that is not there ends the run with the reason, before anything is asked of a host
    assert sc.main([r"--rules", str(tmp_path / "nowhere"), r"smb2+ntlm-nt://a:bb@127.0.0.1"]) == 1


# -- Kerberos: the login, the controller's address, each host's name, and the failures in words ----------------


def _login(scheme: str, secret: str = "") -> dict:
    tail = ":" + secret if secret else ""
    return sc.parse_url(("smb2+kerberos+%s://CORP" + BS + "jdoe%s@10.0.0.5") % (scheme, tail))


def test_the_kerberos_logins_are_read_from_the_url_and_nothing_else():
    password = _login("password", "P%40ss")
    assert (password["user"], password["secret"], password["domain"], password["host"]) == ("jdoe", "P@ss", "CORP", "10.0.0.5")
    assert password["kerberos"] == "password" and password["by_hash"] is False and password["dc"] is None
    assert _login("nt", "ab" * 16)["kerberos"] == "nt"
    key128, key256 = _login("aes128", "cd" * 16), _login("aes256", "cd" * 32)
    assert (key128["kerberos"], key256["kerberos"]) == ("aes128", "aes256")
    ticket = _login("ccache")
    assert ticket == {"user": "jdoe", "secret": "", "domain": "CORP", "host": "10.0.0.5", "by_hash": False,
                      "kerberos": "ccache", "dc": None, "nfs": None}
    # what is refused, before anything is asked of any host
    for url, words in (
            (r"smb2+kerberos+ccache://CORP\jdoe:x@10.0.0.5", "carries no secret"),
            (r"smb2+kerberos+password://jdoe:x@10.0.0.5", "names the account's domain"),
            (r"smb2+kerberos+password://CORP\jdoe@10.0.0.5", "user:secret"),
            (r"smb2+kerberos+aes128://CORP\jdoe:cd@10.0.0.5", "AES128 key is 32 hex"),
            (r"smb2+kerberos+aes256://CORP\jdoe:" + "cd" * 16 + "@10.0.0.5", "AES256 key is 64 hex"),
            (r"smb2+kerberos+aes256://CORP\jdoe:" + "zz" * 32 + "@10.0.0.5", "64 hex")):
        with pytest.raises(ValueError, match=words):
            sc.parse_url(url)


def test_each_host_is_named_for_a_kerberos_login_and_the_controller_is_an_address():
    assert sc.host_names(" 10.0.0.5 = FS01.Corp.Example. ,10.0.0.6=fs02.corp.example") == {
        "10.0.0.5": "fs01.corp.example", "10.0.0.6": "fs02.corp.example"}
    assert sc.host_names("") == {}
    for given, words in (("fs01=fs01.corp.example", "is not an address"),
                         ("10.0.0.5=fs01", "is not a host's DNS name"),
                         ("10.0.0.5=10.0.0.6", "is not a host's DNS name"),
                         ("10.0.0.5=fs01.corp.example;rm", "is not a host's DNS name"),
                         ("10.0.0.5", "is not a host's DNS name")):
        with pytest.raises(ValueError, match=words):
            sc.host_names(given)
    hosts = ["10.0.0.5", "10.0.0.9"]
    both = {"10.0.0.5": "fs01.corp.example", "10.0.0.9": "fs02.corp.example"}
    # NTLM needs nothing of this, and refuses them: they would say the run is something it is not
    ntlm = sc.parse_url(r"smb2+ntlm-password://CORP\jdoe:x@10.0.0.5")
    assert ntlm["kerberos"] is None and sc.kerberos_needs(ntlm, hosts, None, {}) is None
    refused = "--dc and --hostnames go with a Kerberos login only"
    assert sc.kerberos_needs(ntlm, hosts, "10.0.0.1", {}) == refused
    assert sc.kerberos_needs(ntlm, hosts, None, both) == refused     # the names alone, too
    # a Kerberos login: the controller's address, and every host's name
    need = sc.kerberos_needs(_login("ccache"), hosts, None, both)
    assert need == "a Kerberos login needs --dc: the domain controller's address (this runner resolves no name)"
    assert "is not one" in sc.kerberos_needs(_login("aes256", "cd" * 32), hosts, "dc01.corp.example", both)
    need = sc.kerberos_needs(_login("ccache"), hosts, "10.0.0.1", {"10.0.0.5": "fs01.corp.example"})
    assert need == ("a Kerberos login needs each host's DNS name, the one its service ticket is issued for: "
                    "--hostnames 10.0.0.9=fs01.domain.example")
    assert sc.kerberos_needs(_login("nt", "ab" * 16), hosts, "10.0.0.1", both) is None
    assert sc.kerberos_needs(_login("aes128", "cd" * 16), hosts, "10.0.0.1", both) is None
    # what is handed to impacket for each kind: the KDC by address, and only the one secret
    for login, expected in ((_login("ccache"), {"password": "", "kdcHost": "10.0.0.1", "useCache": True}),
                            (_login("aes256", "cd" * 32), {"password": "", "aesKey": "cd" * 32, "kdcHost": "10.0.0.1", "useCache": False}),
                            (_login("aes128", "cd" * 16), {"password": "", "aesKey": "cd" * 16, "kdcHost": "10.0.0.1", "useCache": False}),
                            (_login("nt", "ab" * 16), {"password": "", "nthash": "ab" * 16, "kdcHost": "10.0.0.1", "useCache": False}),
                            (_login("password", "S3cret"), {"password": "S3cret", "kdcHost": "10.0.0.1", "useCache": False})):
        login["dc"] = "10.0.0.1"
        assert sc.kerberos_arguments(login) == expected, login["kerberos"]


def test_the_session_is_opened_by_the_hosts_address_and_the_kerberos_ticket_is_asked_for_its_name(monkeypatch, tmp_path):
    """ImpacketHost.connect, on a stand-in for impacket's SMBConnection with its signatures
    (SMBConnection(remoteName, remoteHost, ..., sess_port, timeout), login(user, password, domain, lmhash, nthash),
    kerberosLogin(user, password, domain, lmhash, nthash, aesKey, kdcHost, TGT, TGS, useCache)).
    The session is made by the host's address; the name is the first argument because impacket asks
    the ticket for cifs/<that> (CCache.parseFile(domain, user, 'cifs/%s' % self.getRemoteName()))."""
    import sys
    import types

    made: dict = {}

    class Conn:
        def __init__(self, remoteName, remoteHost, sess_port=None, timeout=None):
            made["session"] = (remoteName, remoteHost, sess_port, timeout)

        def login(self, user, password, domain, lmhash="", nthash=""):
            made["login"] = (user, password, domain, lmhash, nthash)

        def kerberosLogin(self, user, password="", domain="", lmhash="", nthash="", aesKey="", kdcHost=None,
                          TGT=None, TGS=None, useCache=True):
            made["login"] = (user, password, domain, lmhash, nthash, aesKey, kdcHost, TGT, TGS, useCache)

    stub = types.ModuleType("impacket.smbconnection")
    stub.SMBConnection = Conn
    monkeypatch.setitem(sys.modules, "impacket.smbconnection", stub)
    cache = tmp_path / "krb5ccache"
    cache.write_bytes(bytes([5, 4]) + b"ab")          # the file the runner writes for a ticket job
    monkeypatch.setenv("KRB5CCNAME", str(cache))
    # NTLM, as before: by the address, twice, and nothing of Kerberos
    host = sc.ImpacketHost("10.0.0.5", sc.parse_url(r"smb2+ntlm-password://CORP\u:p@10.0.0.5"), "fs01.corp.example")
    host.connect()
    assert made["session"] == ("10.0.0.5", "10.0.0.5", 445, 30) and made["login"] == ("u", "p", "CORP", "", "")
    # a ticket: the name first, the address second, the cache read through KRB5CCNAME
    login = _login("ccache")
    login["dc"] = "10.0.0.1"
    host = sc.ImpacketHost("10.0.0.5", login, "fs01.corp.example")
    host.connect()
    assert made["session"] == ("fs01.corp.example", "10.0.0.5", 445, 30)
    assert made["login"] == ("jdoe", "", "CORP", "", "", "", "10.0.0.1", None, None, True)
    # a key: the key and the address of the KDC, and the cache not read
    login = _login("aes256", "cd" * 32)
    login["dc"] = "10.0.0.1"
    sc.ImpacketHost("10.0.0.5", login, "fs01.corp.example").connect()
    assert made["login"] == ("jdoe", "", "CORP", "", "", "cd" * 32, "10.0.0.1", None, None, False)
    login = _login("nt", "ab" * 16)
    login["dc"] = "10.0.0.1"
    sc.ImpacketHost("10.0.0.5", login, "fs01.corp.example").connect()
    assert made["login"] == ("jdoe", "", "CORP", "", "ab" * 16, "", "10.0.0.1", None, None, False)
    # with no name given, the address stands in (and the run refuses that before coming here)
    assert sc.ImpacketHost("10.0.0.5", login).name == "10.0.0.5"
    ntlm = sc.parse_url(r"smb2+ntlm-password://CORP\jdoe:p@10.0.0.5")
    assert sc.ImpacketHost("10.0.0.5", ntlm, "fs01.corp.example").name == "10.0.0.5"     # NTLM has no use for a name


class KerberosError(Exception):
    """What impacket raises for a Kerberos failure (krb5.kerberosv5.KerberosError): a code."""

    def __init__(self, code: int) -> None:
        super().__init__("Kerberos SessionError: KDC_ERR_PREAUTH_FAILED(Preauthentication failed)")
        self.code = code

    def getErrorCode(self) -> int:
        return self.code


def test_a_kerberos_login_that_fails_is_said_in_plain_words_and_a_clock_skew_is_not_a_wrong_password():
    login = _login("ccache")
    login["dc"] = "10.0.0.1"
    skew = sc.explain(KerberosError(37), login, "fs01.corp.example")
    assert skew.startswith("the domain controller's clock and this runner's differ by more than five minutes")
    assert "not a wrong secret" in skew and "bring this runner's clock into step" in skew and "Kerberos SessionError" in skew
    assert sc.explain(KerberosError(44), login, "fs01.corp.example").startswith("the ticket is not valid yet")
    assert "refused the secret" in sc.explain(KerberosError(24), login, "fs01.corp.example")
    assert sc.explain(KerberosError(32), login, "fs01.corp.example").startswith("the ticket has expired")
    # the two that are about names: the account's, and the host's
    assert "no account named jdoe@CORP" in sc.explain(KerberosError(6), login, "fs01.corp.example")
    said = sc.explain(KerberosError(7), login, "fs01.corp.example")
    assert "no service named cifs/fs01.corp.example" in said and "not joined to the domain" in said
    assert "does not serve the domain CORP" in sc.explain(KerberosError(10), login, "fs01.corp.example")
    # a controller that cannot be reached
    said = sc.explain(ConnectionRefusedError("[Errno 111] Connection refused"), login, "fs01.corp.example")
    assert said.startswith("the domain controller at 10.0.0.1 did not answer on port 88") and "[Errno 111]" in said
    assert "did not answer" in sc.explain(TimeoutError("timed out"), login, "fs01.corp.example")
    assert "did not answer" in sc.explain(OSError("[Errno 113] No route to host"), login, "fs01.corp.example")
    # an NTLM login is told as it was: its own text, and none of Kerberos' readings
    plain = sc.explain(PermissionError("STATUS_LOGON_FAILURE"), sc.parse_url(r"smb2+ntlm-password://CORP\u:p@10.0.0.5"), "x")
    assert plain == "STATUS_LOGON_FAILURE"
    # ... and a Kerberos code is read as one whoever raises it: an NTLM session never raises one
    # (it has no KDC to ask), so there is no NTLM reading of it to prefer
    assert "refused the secret" in sc.explain(KerberosError(24), sc.parse_url(r"smb2+ntlm-password://CORP\u:p@10.0.0.5"), "x")


def test_a_ticket_login_with_no_ticket_or_an_unreadable_one_is_said_to_be_that(monkeypatch, tmp_path):
    """Seen on the lab's server, which is no domain controller: with no cache file impacket goes on
    to ask the KDC with empty hands (and the line blamed the controller), and with a file that is
    no cache it fails in an unpacking error. The runner's stand-in takes impacket's part."""
    import struct
    import sys
    import types

    made: dict = {}

    class KerberosError(Exception):
        def getErrorCode(self):
            return 37

    class Conn:
        def __init__(self, *args, **kwargs) -> None:
            pass

        def kerberosLogin(self, user, password="", domain="", **kwargs):
            made["asked"] = True
            cache = os.environ.get("KRB5CCNAME")
            if cache is None:
                raise ConnectionRefusedError("[Errno 111] Connection refused")     # what the lab showed
            if open(cache, "rb").read(6) != bytes([5, 4]) + b"ab":
                raise struct.error("unpack requires a buffer of 4 bytes")
            raise KerberosError()

    stub = types.ModuleType("impacket.smbconnection")
    stub.SMBConnection = Conn
    monkeypatch.setitem(sys.modules, "impacket.smbconnection", stub)
    monkeypatch.delenv("KRB5CCNAME", raising=False)
    login = _login("ccache")
    login["dc"] = "10.0.0.1"
    # no file where KRB5CCNAME points (or no KRB5CCNAME at all): said, and impacket not asked
    with pytest.raises(ValueError, match="no ticket: KRB5CCNAME names no file here"):
        sc.ImpacketHost("10.0.0.5", login, "fs01.corp.example").connect()
    assert "asked" not in made
    # a file that is no cache: said for what it is, with what the library said
    (tmp_path / "cache").write_bytes(b"not a cache at all")
    monkeypatch.setenv("KRB5CCNAME", str(tmp_path / "cache"))
    with pytest.raises(ValueError, match="did not read as one .*unpack requires a buffer"):
        sc.ImpacketHost("10.0.0.5", login, "fs01.corp.example").connect()
    # the KDC's own answer passes through to be read in words
    (tmp_path / "cache").write_bytes(bytes([5, 4]) + b"ab")
    with pytest.raises(KerberosError):
        sc.ImpacketHost("10.0.0.5", login, "fs01.corp.example").connect()
    # and none of this touches a login by key: an error that is neither the KDC's nor the host's is
    # raised as it came, with nothing said about a ticket
    (tmp_path / "cache").write_bytes(b"not a cache at all")     # the stand-in fails on it for any login
    keyed = _login("aes256", "cd" * 32)
    keyed["dc"] = "10.0.0.1"
    with pytest.raises(struct.error):
        sc.ImpacketHost("10.0.0.5", keyed, "fs01.corp.example").connect()
    # through the walk: one error line, in those words, and no result
    monkeypatch.delenv("KRB5CCNAME", raising=False)
    found: queue.Queue = queue.Queue()
    session = sc.ImpacketHost("10.0.0.5", login, "fs01.corp.example")
    try:
        session.connect()
    except Exception as exc:  # noqa: BLE001 -- as main() does
        found.put(("error", sc.error_line("10.0.0.5", "could not log in: " + sc.explain(exc, login, session.name))))
    assert queue_out(found) == ["ERROR\t10.0.0.5\tcould not log in: no ticket: KRB5CCNAME names no file here, "
                                "and a ticket login is the cache it names"]


def queue_out(found: queue.Queue) -> list[str]:
    lines = []
    while not found.empty():
        lines.append(found.get()[1])
    return lines


def test_a_kerberos_run_that_lacks_something_ends_before_any_host_is_asked(capsys, monkeypatch):
    def no_network(self) -> None:
        raise AssertionError("the run reached a host: it should have ended at the command line")

    monkeypatch.setattr(sc.ImpacketHost, "connect", no_network)
    url = r"smb2+kerberos+ccache://CORP\jdoe@10.0.0.5"
    cases = [
        ([url], "needs --dc: the domain controller's address"),
        (["--dc", "dc01.corp.example", url], "is not one"),
        (["--dc", "10.0.0.1", url], "--hostnames 10.0.0.5=fs01.domain.example"),
        (["--dc", "10.0.0.1", "--hostnames", "10.0.0.5=fs01", url], "is not a host's DNS name"),
        (["--dc", "10.0.0.1", "--hostnames", "10.0.0.9=fs01.corp.example", url, "10.0.0.5", "10.0.0.9"],
         "--hostnames 10.0.0.5=fs01.domain.example"),
        (["--dc", "10.0.0.1", r"smb2+ntlm-password://CORP\jdoe:p@10.0.0.5"], "go with a Kerberos login only"),
        (["--hostnames", "10.0.0.5=fs01.corp.example", r"smb2+ntlm-nt://CORP\jdoe:ab@10.0.0.5"], "go with a Kerberos login only"),
        ([r"smb2+ntlm-password://CORP\jdoe:p@10.0.0.5", "--hostnames", "10.0.0.5=fs01.corp.example", "10.0.0.5"],
         "go with a Kerberos login only"),
        ([r"smb2+kerberos+password://jdoe:p@10.0.0.5"], "names the account's domain"),
    ]
    for argv, words in cases:
        assert sc.main(argv) == 2, argv
        assert words in capsys.readouterr().err, argv
    parsed = sc.build_parser().parse_args(["--dc", "10.0.0.1", "--hostnames", "10.0.0.5=fs01.corp.example", url, "10.0.0.5"])
    assert (parsed.dc, parsed.hostnames) == ("10.0.0.1", "10.0.0.5=fs01.corp.example")


# -- NFS: CORVUS's own client (nfsv3.py), on the server tests/test_nfsv3.py holds in memory ---------------------

from test_nfsv3 import online as nfs_online  # noqa: E402,F401  (the fixture: every connection goes to a stand-in)
from test_nfsv3 import Server as NfsServer  # noqa: E402

NFS_HOST = "10.0.0.5"


def test_the_nfs_url_takes_what_auth_sys_asserts_and_nothing_else():
    url = sc.parse_url("nfs://10.0.0.5/?privport=1&uid=0&gid=0")
    assert url == {"user": "", "secret": "", "domain": "", "host": "10.0.0.5", "by_hash": False, "kerberos": None,
                   "dc": None, "nfs": {"uid": 0, "gid": 0, "gids": [], "privport": True}}
    assert sc.parse_url("nfs://10.0.0.5/")["nfs"] == {"uid": 0, "gid": 0, "gids": [], "privport": True}
    asked = sc.parse_url("nfs://FS01/?privport=off&uid=4294967295&gid=1001&gids=1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18")["nfs"]
    assert asked == {"uid": 4294967295, "gid": 1001, "gids": list(range(1, 17)), "privport": False}   # sixteen gids, no more
    for url, words in (
            ("nfs://user:pass@10.0.0.5/", "carries no login"),
            ("nfs://10.0.0.5/export", "the host, and no path"),
            ("nfs:///", "the host, and no path"),
            ("nfs://10.0.0.5/?port=1", "takes privport, uid, gid and gids"),
            ("nfs://10.0.0.5/?uid=root", "are numbers from 0 to 4294967295"),
            ("nfs://10.0.0.5/?uid=4294967296", "are numbers from 0 to 4294967295"),
            ("nfs://10.0.0.5/?privport=maybe", "privport is 1 or 0"),
            ("nfs://10.0.0.5/?gid=-1", "are numbers from 0 to 4294967295")):
        with pytest.raises(ValueError, match=words):
            sc.parse_url(url)
    # the Kerberos options are refused for it, and it needs none of them
    login = sc.parse_url("nfs://10.0.0.5/")
    assert sc.kerberos_needs(login, ["10.0.0.5"], None, {}) is None
    assert "an NFS URL has no login" in sc.kerberos_needs(login, ["10.0.0.5"], "10.0.0.1", {})
    assert "an NFS URL has no login" in sc.kerberos_needs(login, ["10.0.0.5"], None, {"10.0.0.5": "fs01.corp.example"})
    # the name the share rules see: a share's own over SMB, an export's last component over NFS
    assert sc.leaf("Users") == "Users" and sc.leaf("/srv/byname/ADMIN$") == "ADMIN$"
    assert sc.leaf("/SCCMContentLib$") in sc.SCCM
    assert sc.RuleSet.load().decide_share(sc.leaf("/srv/byname/ADMIN$"))[0] is True


def test_a_share_is_written_on_a_line_the_way_its_protocol_writes_it():
    class OverNfs:
        def root(self, share):
            return "10.0.0.5:" + share

    assert sc.root_of(OverNfs(), "10.0.0.5", "/srv/Users") == "10.0.0.5:/srv/Users"
    # a stand-in that has no word in it, as the walk's own has not: SMB's form
    assert sc.root_of(object(), "10.0.0.5", "Users") == "\\\\10.0.0.5\\Users"
    ntlm = sc.parse_url(r"smb2+ntlm-password://CORP\u:p@10.0.0.5")
    assert sc.ImpacketHost("10.0.0.5", ntlm).root("C$") == "\\\\10.0.0.5\\C$"
    # and the session a run walks a host through is chosen by the URL
    assert type(sc.make_host("10.0.0.5", ntlm)).__name__ == "ImpacketHost"
    assert type(sc.make_host("10.0.0.5", sc.parse_url("nfs://10.0.0.5/"))).__name__ == "Host"


def nfs_lab_server() -> NfsServer:
    """The lab's tree (server_host()), as the NFS lab server exports it: an export for each share
    under its name, the files under it with the separators NFS uses."""
    smb = server_host()
    server = NfsServer(exports=list(LAB_SHARES), deny=("public/locked",))
    for key in smb.dirs:
        server.add(key.replace(BS, "/"), is_dir=True)
    for key, data in smb.files.items():
        parts = key.split(BS)
        if len(parts) < 2:
            continue
        if not data and parts[-1] in ("big.vmdk", "big.ps1"):
            data = b"\0" * 10485761
        server.add("/".join(parts), data=data)
    return server


def test_the_lab_tree_walked_over_nfs_gives_the_golden_file(nfs_online, monkeypatch, tmp_path):
    """The same files, the same rule set, another protocol: every line of golden.tsv, with the
    path written the NFS way. What the lab's server shows over the wire (lab/snaffle/check.sh),
    replayed here on the stand-in server."""
    serve = nfs_online
    serve(NFS_HOST, nfs_lab_server())
    login = sc.parse_url("nfs://10.0.0.5/?privport=0")
    session = sc.make_host(NFS_HOST, login)
    session.connect()                                     # as the run does, before the walk
    out: queue.Queue = queue.Queue()
    stats = sc.Stats()
    sc.classify_host(session, NFS_HOST, sc.RuleSet.load(),
                     sc.Options(before=160, after=160), out, threading.Semaphore(2), stats)
    hits, errors = [], []
    while not out.empty():
        kind, text = out.get()
        (hits if kind == "hit" else errors).append(text)
    code, said = _compare(monkeypatch, _write(tmp_path / "nfs.tsv", hits))
    assert code == 0, said
    assert "golden file: 31 lines | written now: 31 lines | the same (triage, rule, kind, path, text): 31" in said
    paths = [h.split("\t")[8] for h in hits]
    assert NFS_HOST + ":/scripts" + BS + "web.config" in paths and NFS_HOST + ":/ADMIN$" in paths
    # the content library's two lines carry the stored file's path and, after #_as_#, the pointer's
    stored = {p for p in paths if "#_as_#" in p}
    assert len(hits) == 31 and len(stored) == 1
    assert stored == {NFS_HOST + ":/SCCMContentLib$" + BS + "FileLib" + BS + "ABCD" + BS + SCCM_HASH + "#_as_#"
                      + NFS_HOST + ":/SCCMContentLib$" + BS + "DataLib" + BS + "LabApp" + BS + "Deploy.ps1"}
    # the one error line is the directory the login cannot list; a pointer to a pruned file is
    # passed over in silence over NFS as over SMB
    assert errors == ["ERROR\t%s\tcould not list %s: NFS error: status 13 (NFS3ERR_ACCES: permission denied)"
                      % (NFS_HOST, NFS_HOST + ":/public" + BS + "locked")]
    assert stats.files == 19 and stats.skipped == 2
    # with the exports named, as the plan can name them: only those, under their paths
    out = queue.Queue()
    sc.classify_host(session, NFS_HOST, sc.RuleSet.load(),
                     sc.Options(shares=["/SYSVOL", "/nope", "/ADMIN$"]), out, threading.Semaphore(2), sc.Stats())
    lines = []
    while not out.empty():
        lines.append(out.get()[1])
    said, written = [l for l in lines if l.startswith("ERROR")], [l for l in lines if not l.startswith("ERROR")]
    assert said == ["ERROR\t%s\t/nope: no such share" % NFS_HOST] and len(written) == 5
    assert [(l.split("\t")[3], l.split("\t")[8]) for l in written] == [
        ("ReadableShare", NFS_HOST + ":/SYSVOL"), ("KeepPassOrKeyInCode", NFS_HOST + ":/SYSVOL" + BS + "unattend.xml"),
        ("KeepDollarShares", NFS_HOST + ":/ADMIN$"), ("ReadableShare", NFS_HOST + ":/ADMIN$"),
        ("KeepPassMgrsByExtension", NFS_HOST + ":/ADMIN$" + BS + "admin.kdbx")]
    # a host that will not say what it exports: one error line. The well-known names (SYSVOL,
    # ADMIN$, the drives) are Windows' and are not asked for over NFS
    serve("10.0.0.6", NfsServer(exports=(), auth_too_weak=True))
    quiet = sc.make_host("10.0.0.6", login)
    quiet.connect()
    out = queue.Queue()
    sc.classify_host(quiet, "10.0.0.6", sc.RuleSet.load(), sc.Options(), out, None, sc.Stats())
    said = [out.get()[1] for _ in range(1)] + ([out.get()[1]] if not out.empty() else [])
    assert said == ["ERROR	10.0.0.6	could not list the shares: RPC auth error: AUTH_TOOWEAK: the server wants a "
                    "stronger authentication than AUTH_SYS"]
    # a host that cannot be reached is said so, in the client's words
    serve("10.0.0.9", NfsServer(exports=(), no_mapper=True, no_usual_ports=True))
    try:
        sc.make_host("10.0.0.9", login).connect()
        raise AssertionError("it reached a host")
    except Exception as exc:  # noqa: BLE001 -- as main() does
        found = sc.error_line("10.0.0.9", "could not reach the NFS server: " + str(exc))
    assert found == ("ERROR\t10.0.0.9\tcould not reach the NFS server: the port mapper's port 111 did not answer "
                     "([Errno 111] Connection refused), and the NFS daemon was not on its usual port 2049 either")


def test_an_nfs_run_with_a_kerberos_option_ends_at_the_command_line(capsys, monkeypatch):
    def no_network(*args, **kwargs):
        raise AssertionError("the run reached a host")

    monkeypatch.setattr(sc, "make_host", no_network)
    for argv, words in ((["--dc", "10.0.0.1", "nfs://10.0.0.5/"], "an NFS URL has no login"),
                        (["--hostnames", "10.0.0.5=fs01.corp.example", "nfs://10.0.0.5/"], "an NFS URL has no login"),
                        (["nfs://u:p@10.0.0.5/"], "carries no login"),
                        (["nfs://10.0.0.5/?uid=x"], "are numbers from 0 to 4294967295")):
        assert sc.main(argv) == 2, argv
        assert words in capsys.readouterr().err




# -- keeping the files a rule hit (Snaffler's -m) and looking for account names (its -u) ----------------------------

import hashlib  # noqa: E402


def run_all(host, rules=None, **options) -> list:
    """Everything the walk queues, in order: (kind, text), hit, error and file rows alike."""
    out: queue.Queue = queue.Queue()
    sc.classify_host(host, HOST, rules or sc.RuleSet.load(), sc.Options(**options), out, threading.Semaphore(2), sc.Stats())
    items = []
    while not out.empty():
        items.append(out.get())
    return items


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def lab_tree() -> tuple:
    """The lab's files with real sizes and bytes, on a stand-in host: what samba.sh serves, the
    certificate files included (read from the repository)."""
    smb = server_host()
    host = FakeHost(list(LAB_SHARES), {key: list(value) for key, value in smb.dirs.items()},
                    {key: bytes(value) for key, value in smb.files.items()}, unreadable={"public" + BS + "locked"})
    return host, smb


def files_of(items: list) -> list:
    return [text.split("\t") for kind, text in items if kind == "file"]


def test_a_file_a_rule_hit_is_kept_under_the_directory_with_a_row_saying_so(tmp_path):
    host, smb = lab_tree()
    keep = tmp_path / "kept"
    items = run_all(host, keep_dir=keep)
    rows = files_of(items)
    hit_files = {h.split("\t")[8] for kind, h in items if kind == "hit" and h.split("\t")[1] == "[File]"}
    # one row per file that a rule hit, each once, and every one kept: with no -l there is no size
    # limit, and the disk image (10 MB and one byte, once over Snaffler's own limit) is kept too
    assert [row[0] for row in rows].count("KEPT") == 17 and {row[0] for row in rows} == {"KEPT"}
    assert {row[1] for row in rows} == hit_files and len(hit_files) == 17
    web = [row for row in rows if row[1].endswith("scripts" + BS + "web.config")][0]
    assert web == ["KEPT", unc("scripts" + BS + "web.config"), "63", "0", "KeepDbConnStringPw",
                   HOST + "/scripts/web.config", sha(smb.files["scripts" + BS + "web.config"]), ""]
    # the file is there, under the host, the share and its path, and it is the file that was hit
    assert (keep / web[5]).read_bytes() == smb.files["scripts" + BS + "web.config"]
    # the disk image: 10485761 as the host lists it (over Snaffler's -l by one byte), and what the
    # stand-in holds for it, kept like any other file
    big = [row for row in rows if row[1].endswith("big.vmdk")][0]
    held = smb.files["public" + BS + "big.vmdk"]
    assert big[2] == "10485761" and (keep / big[5]).read_bytes() == held and big[6] == sha(held)
    assert not list(keep.rglob("*.part"))                 # nothing left beside a kept file's place
    stored = [row for row in rows if "#_as_#" in row[1]]
    assert len(stored) == 1 and stored[0][5] == HOST + "/SCCMContentLib$/FileLib/ABCD/" + SCCM_HASH
    assert stored[0][4] == "KeepCmdCredentials;KeepPassOrKeyInCode"      # a file with two hit lines: kept once, both named
    # the keystore was not read for its hit (its name alone matched) and is read for the keeping
    vault = [row for row in rows if row[1].endswith("Users" + BS + "admin" + BS + "vault.kdbx")][0]
    assert vault[0] == "KEPT" and vault[4] == "KeepPassMgrsByExtension" and ("Users", "admin" + BS + "vault.kdbx") in host.read_calls
    # every line the walk writes is as it was: the hit lines are the golden file's
    hits = [h for kind, h in items if kind == "hit"]
    assert len(hits) == 31 and not [h for h in hits if "KEPT" in h or "kept" in h]
    # the count and the size limit, and what a row says then: six files are kept (the first six
    # that fit), a file over the limit is never one of them and does not use up the count, and
    # every file that would have fitted after the sixth gets LIMIT
    items = run_all(lab_tree()[0], keep_dir=tmp_path / "few", keep_limit=100, keep_count=6)
    rows = files_of(items)
    statuses = {row[1]: row for row in rows}
    assert [row[0] for row in rows].count("KEPT") == 6 and len(rows) == 17
    assert all(int(row[2]) <= 100 for row in rows if row[0] == "KEPT")           # only what fits is kept
    assert all(row[0] in ("TOO BIG", "LIMIT") for row in rows if int(row[2]) > 100)
    assert statuses[unc("Users" + BS + "admin" + BS + "vault.kdbx")][0] == "TOO BIG"      # third hit file, 300 bytes
    limit = [row for row in rows if row[0] == "LIMIT"]
    assert limit and limit[0][7] == "over the count: at most 6 files are kept in one run"
    assert [row[0] for row in rows].index("LIMIT") > [row[0] for row in rows].index("TOO BIG")
    assert len([p for p in (tmp_path / "few").rglob("*") if p.is_file()]) == 6
    items = run_all(lab_tree()[0], keep_dir=tmp_path / "small", keep_limit=100)
    rows = {row[1].rsplit(BS, 1)[-1]: row for row in files_of(items)}
    assert rows["web.config"][0] == "KEPT" and rows["empty.kdbx"][0] == "KEPT"      # 0 bytes: kept, empty
    assert (tmp_path / "small" / rows["empty.kdbx"][5]).read_bytes() == b""
    assert rows["vault.kdbx"][0] == "TOO BIG" and rows["vault.kdbx"][7] == "over the size limit: 300.0B, the limit is 100.0B"
    assert rows["big.vmdk"][:4] == ["TOO BIG", unc("public" + BS + "big.vmdk"), str(10485761), "100"]
    assert rows["lab-open.pem"][0] == "TOO BIG" and rows["utf32.ps1"][0] == "TOO BIG"     # 2803 and 104 bytes
    # a file that opened for its hit and then cannot be read for the keeping: said of, and the
    # walk goes on (a file that cannot even be open is no hit at all, as over SMB, so no row)
    locked = FakeHost(["s"], {"s": [sc.Entry("vault.kdbx", False, 10), sc.Entry("a.kdbx", False, 3)]},
                      {"s" + BS + "vault.kdbx": b"k" * 10, "s" + BS + "a.kdbx": b"k" * 3})
    stream = locked.stream
    locked.stream = lambda share, path, sink: (_ for _ in ()).throw(OSError("STATUS_SHARING_VIOLATION")) \
        if path == "vault.kdbx" else stream(share, path, sink)
    items = run_all(locked, keep_dir=tmp_path / "l")
    rows = files_of(items)
    assert sorted((row[0], row[1]) for row in rows) == [
        ("KEPT", unc("s" + BS + "a.kdbx")), ("UNREADABLE", unc("s" + BS + "vault.kdbx"))]
    assert [row[7] for row in rows if row[0] == "UNREADABLE"] == ["STATUS_SHARING_VIOLATION"]
    assert not list((tmp_path / "l").rglob("*.part"))
    # its hit line is still written, as it was
    assert tripped([h for kind, h in items if kind == "hit"])[0][2:] == ("[File]", unc("s" + BS + "vault.kdbx"))
    # without a directory to keep in: no row at all, and the walk is what it was
    assert files_of(run_all(lab_tree()[0])) == [] and sc.Options().keep_dir is None
    assert sc.Options().keep_limit == sc.KEEP_LIMIT == 0 and sc.Options().keep_count == 20
    assert sc.Options().disk_reserve == sc.DISK_RESERVE == 2 * 1024 ** 3


def test_a_kept_file_is_stated_first_and_the_disk_asked_and_a_broken_keep_leaves_nothing(tmp_path):
    import errno
    import shutil

    host, smb = lab_tree()
    # the disk cannot take a file with the reserve left: said with the numbers, and not a byte read.
    # (a reserve no disk here has: ten terabytes kept back)
    reserve = 10 * 1024 ** 4
    items = run_all(host, keep_dir=tmp_path / "noroom", disk_reserve=reserve)
    rows = files_of(items)
    free = shutil.disk_usage(str(tmp_path)).free
    assert len(rows) == 17 and {row[0] for row in rows} == {"NO ROOM"}
    assert rows[0][7] == "the disk has %s free and keeps %s in reserve, and the file is %s" % (
        sc.human(free), sc.human(reserve), sc.human(int(rows[0][2])))
    assert free - reserve < int(rows[0][2])                     # so the refusal is the disk's own answer
    assert not [p for p in (tmp_path / "noroom").rglob("*") if p.is_file()] and not [p for p in (tmp_path / "noroom").rglob("*.part")]
    # the reserve itself turns it: with none kept back, the same disk takes the same files
    assert {row[0] for row in files_of(run_all(lab_tree()[0], keep_dir=tmp_path / "room", disk_reserve=0))} == {"KEPT"}

    class Breaking(FakeHost):
        """The host's read breaks after two bytes of the file have been handed over."""
        def stream(self, share, path, sink):
            self.read_calls.append((share, path))
            sink(b"k" * 2)
            raise OSError(errno.EIO, "Connection reset by peer")

    broke = Breaking(["s"], {"s": [sc.Entry("vault.kdbx", False, 5)]}, {"s" + BS + "vault.kdbx": b"k" * 5})
    rows = files_of(run_all(broke, keep_dir=tmp_path / "broke"))
    assert rows == [["UNREADABLE", unc("s" + BS + "vault.kdbx"), "5", "0", "KeepPassMgrsByExtension", "", "",
                     "[Errno 5] Connection reset by peer after 2.0B"]]
    made = [p for p in (tmp_path / "broke").rglob("*") if p.is_file()]
    assert made == [] and (tmp_path / "broke" / HOST / "s").is_dir()    # the directories, and not a file in them


def test_a_disk_that_fills_while_a_file_is_kept_leaves_nothing_and_says_after_how_much(tmp_path, monkeypatch):
    import errno

    # the disk's refusal is the write's: the classifier opens its partial file through tempfile, and
    # the handle here takes the first chunk (4096 bytes, as the stand-in hands them) and then has no
    # room for the second
    real = sc.tempfile.NamedTemporaryFile

    class Full:
        def __init__(self, inner) -> None:
            self.inner = inner

        def write(self, data):
            if self.inner.tell() + len(data) > 5000:
                raise OSError(errno.ENOSPC, "No space left on device")
            return self.inner.write(data)

        def __getattr__(self, name):
            return getattr(self.inner, name)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return self.inner.__exit__(*exc)

    monkeypatch.setattr(sc.tempfile, "NamedTemporaryFile", lambda *args, **kwargs: Full(real(*args, **kwargs)))
    body = b"k" * 8192
    host = FakeHost(["s"], {"s": [sc.Entry("vault.kdbx", False, len(body))]}, {"s" + BS + "vault.kdbx": body})
    rows = files_of(run_all(host, keep_dir=tmp_path / "full"))
    assert rows == [["NOT WRITTEN", unc("s" + BS + "vault.kdbx"), "8192", "0", "KeepPassMgrsByExtension", "", "",
                     "the disk filled after 4.0KiB"]]
    assert not [p for p in (tmp_path / "full").rglob("*") if p.is_file()] and not list((tmp_path / "full").rglob("*.part"))


def test_account_names_are_looked_for_in_the_text_of_the_files_that_are_read():
    rules = sc.RuleSet.load()
    assert sc.user_names(["svc_sql", "adm", "bad" + chr(10) + "name", "administrator", " svc_sql ", ""]) == [
        "administrator", "svc_sql"]                     # six characters at least, once, nothing a line cannot carry
    assert sc.user_patterns(["a.b", "c$d"]) == ["(| |'|\")(?:a\\.b|c\\$d)(| |'|\")"]   # Snaffler's, with its two empty groups
    # one rule of this engine's own, since the default set has no KeepConfigRegexRed
    rules.with_users(["svc_sql", "administrator", "x"])
    (added,) = rules.added
    assert added.name == sc.USER_RULE == "KeepDomainUserNames" and added.triage == "Red" and added.scope == "ContentsEnumeration"
    assert rules.all[sc.USER_RULE] is added and "KeepConfigRegexRed" not in rules.all
    host = FakeHost(["s"], {"s": [sc.Entry("web.config", False), sc.Entry("notes.txt", False), sc.Entry("vault.kdbx", False)]},
                    {"s" + BS + "web.config": b'User Id=svc_sql;Password=x\nrun as Administrator\n',
                     "s" + BS + "notes.txt": b"nothing here\n", "s" + BS + "vault.kdbx": b"svc_sql"})
    hits, errors, _ = run(host, rules=rules, before=160, after=160)
    # the rule runs on a file whose text is read, once, with every name it found; not on one that
    # is not read for its content (the keystore: its name alone matched)
    found = [h for h in hits if "KeepDomainUserNames" in h]
    assert len(found) == 1 and found[0].split("\t")[8] == unc("s" + BS + "web.config")
    # every name the file holds, both on the one line (the two contexts are joined with CRLF)
    assert found[0].split("\t")[2] == "Red" and "run as Administrator" in found[0].split("\t")[9] \
        and "svc_sql" in found[0].split("\t")[9]
    # and nothing else changes: apart from that line, the rule set with the names writes what the
    # one without them writes for the same files
    plain_hits, _, _ = run(host, before=160, after=160)
    assert [t for t in tripped(hits) if t[1] != sc.USER_RULE] == tripped(plain_hits) and tripped(plain_hits)
    assert errors == []
    # into the rule Snaffler names, when a rule set has it
    target = sc.RuleSet.load().with_users(["svc_sql"])
    custom = sc.RuleSet([sc.Rule({"RuleName": sc.USER_TARGET, "EnumerationScope": "ContentsEnumeration",
                                  "MatchAction": "Snaffle", "MatchLocation": "FileContentAsString", "Triage": "Red",
                                  "WordListType": "Regex", "WordList": [r"password"]})])
    custom.with_users(["svc_sql"])
    assert custom.added == [] and len(custom.all[sc.USER_TARGET].patterns) == 2 and custom.all[sc.USER_TARGET].matches("x svc_sql y")
    # nothing long enough: no rule, and nothing changes for a file
    plain = sc.RuleSet.load().with_users(["adm", "x"])
    assert plain.added == [] and sc.USER_RULE not in plain.all
    assert tripped(run(lab_host(), rules=plain)[0]) == tripped(run(lab_host())[0])


class _OfflineHost(FakeHost):
    """The lab's stand-in host as the run's own session: it connects, it is closed, and it writes
    a share the way SMB does."""

    protocol = "smb"

    def __init__(self, login: dict, name: str = "") -> None:
        tree, _ = lab_tree()
        super().__init__(tree.shares, tree.dirs, tree.files, unreadable=tree.unreadable)
        self.login = login

    def connect(self) -> None:
        pass

    def close(self) -> None:
        pass

    def root(self, share: str) -> str:
        return "\\\\" + HOST + BS + share


def test_a_run_keeps_files_and_looks_for_names_from_the_command_line(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)  # the CLI creates its default downloads directory here
    monkeypatch.setattr(sc, "make_host", lambda host, login, name="", timeout=sc.TIMEOUT: _OfflineHost(login))
    keep, out = tmp_path / "k", tmp_path / "out"
    names = tmp_path / "users.txt"
    names.write_text("# service accounts\nsvc_sql\nadm\n\nadministrator\n", encoding="utf-8")
    code = sc.main(["--no-progress", "-e", "-m", str(keep), "-l", "100", "--keep-count", "3", "--users", str(names),
                    "-o", str(out), r"smb2+ntlm-password://CORP\jdoe:p@10.0.0.5", "10.0.0.5"])
    assert code == 0
    # the stats line counts what was kept; nothing of the account names or the files is printed
    assert capsys.readouterr().out.endswith(" Kept 3 files\n")
    (manifest,) = list(out.glob("Snaffler_files_*.tsv"))
    raw = manifest.read_bytes()
    assert raw.count(b"\r\n") == 17 and b"\n" not in raw.replace(b"\r\n", b"")
    rows = [row.split("\t") for row in raw.decode("utf-8").split("\r\n") if row]
    assert [row[0] for row in rows].count("KEPT") == 3 and len(rows) == 17 and rows[0][3] == "100"
    assert all(int(row[2]) <= 100 for row in rows if row[0] == "KEPT") and rows[0][5] == "10.0.0.5/scripts/web.config"
    results = (out / manifest.name.replace("_files_", "_")).read_text(encoding="utf-8")
    assert "KeepDomainUserNames" not in results            # no lab file names those accounts
    # the names on the command line's file, found: the lab's own reset.ps1 names CORP\svc_web, and
    # the rule's text is the name it found (no characters asked for around it)
    names.write_text("svc_web\n", encoding="utf-8")
    out2 = tmp_path / "out2"
    sc.main(["--no-progress", "-e", "--users", str(names), "--user-min-len", "4", "-o", str(out2),
             r"smb2+ntlm-password://CORP\jdoe:p@10.0.0.5", "10.0.0.5"])
    (written,) = list(out2.glob("Snaffler_2*.tsv"))
    found = [row.split("\t") for row in written.read_text(encoding="utf-8").splitlines() if "KeepDomainUserNames" in row]
    assert len(found) == 1 and (found[0][2], found[0][8], found[0][9]) == (
        "Red", unc("scripts" + BS + "reset.ps1"), "svc_web")
    assert "KeepDomainUserNames" not in manifest.read_text(encoding="utf-8")   # the first run: nothing names those
    # a names file that is not there, and a name shorter than the minimum: said, or quietly not looked for
    assert sc.main(["--users", str(tmp_path / "nowhere"), r"smb2+ntlm-password://CORP\jdoe:p@10.0.0.5", "10.0.0.5"]) == 1
    assert "the rules could not be read" in capsys.readouterr().err
    parsed = sc.build_parser().parse_args(["-m", "/k", "-l", "49152", "--keep-count", "50", "--users", "/u", "--user-min-len", "5",
                                          r"smb2+ntlm-nt://a:bb@h", "10.0.0.9"])
    assert (parsed.keep, parsed.keep_limit, parsed.keep_count, parsed.users, parsed.user_min_len) == ("/k", 49152, 50, "/u", 5)


# -- a dry run, the listing, and the timeout ------------------------------------------------------------------

import collections  # noqa: E402
import sys  # noqa: E402

BS = chr(92)


def _all(out: queue.Queue) -> list:
    """Everything a walk queued, as (kind, text)."""
    items = []
    while not out.empty():
        items.append(out.get())
    return items


def _walk(host, **options) -> tuple:
    out: queue.Queue = queue.Queue()
    stats = sc.Stats()
    sc.classify_host(host, HOST, sc.RuleSet.load(), sc.Options(**options), out, threading.Semaphore(2), stats)
    return _all(out), stats


def _by_rule(items: list) -> set:
    """(triage, rule, path) of the hit lines, the pointer's name left off where there is one."""
    return {(p[2], p[3], p[8].split("#_as_#")[0]) for kind, text in items if kind == "hit" for p in [text.split("\t")]}


def _rows(items: list) -> list:
    return [text.split("\t") for kind, text in items if kind == "listed"]


def test_a_dry_run_opens_no_file_and_says_only_what_a_name_extension_or_path_does():
    host, _ = lab_tree()
    rules = sc.RuleSet.load()
    full = _by_rule(run_all(host))
    host.read_calls.clear(); host.opened.clear()                    # what the full run did is not the dry run's
    items, stats = _walk(host, dry_run=True)
    dry = _by_rule(items)
    assert host.read_calls == [] and host.opened == []            # nothing was opened, so nothing was read
    assert dry and {line for line in dry if SCCM_SHARE not in line[2]} < full   # part of a full run's lines
    by_name = {rule.name for rule in rules.all.values()
               if rule.scope != "ContentsEnumeration" and rule.action != "CheckForKeys"} | {"ReadableShare"}
    assert {rule for _, rule, _ in dry} <= by_name
    library = SCCM_SHARE + BS
    # outside a content library: exactly the full run's lines that never needed the file's bytes
    assert {line for line in dry if not library in line[2].split("#_as_#")[0]} == {
        line for line in full if line[1] in by_name and not library in line[2].split("#_as_#")[0]}
    # a content library is walked like any directory in a dry run (its pointers are read in none), so
    # its stored files are judged by their stored names: one line, for a file no pointer names
    assert [line for line in dry if library in line[2]] == [
        ("Black", "KeepPassMgrsByExtension", unc(SCCM_SHARE + BS + "FileLib" + BS + "ZZZZ" + BS + "unpointed.kdbx"))]
    assert ("Red", "KeepVMDisksByExtension", unc("public" + BS + "big.vmdk")) in dry
    # no file is opened, so no file is an error; the one error is the directory the lab keeps unlistable
    assert [text for kind, text in items if kind == "error"] == [
        "ERROR	%s	could not list %s: %s" % (HOST, unc("public" + BS + "locked"), "STATUS_ACCESS_DENIED")]
    assert stats.files == 0 and stats.hit > 0 and stats.read_for > 0
    assert stats.said(sc.Options(dry_run=True)) == (
        "Dry run: no file was opened. Files listed: %d. Hit by name or extension: %d. Would have been read for a rule: %d"
        % (stats.seen, stats.hit, stats.read_for))


def test_a_dry_run_reports_a_file_a_full_run_cannot_open_and_writes_no_error():
    # a full run opens a file its rules name first, and reports nothing for one it cannot open; a dry
    # run opens none, so the file is reported like any other on the listing
    locked = "public" + BS + "vault.kdbx"
    host = FakeHost(["public"], {"public": [sc.Entry("vault.kdbx", False, 8)]}, {locked: b"12345678"}, locked={locked})
    hits, errors, _ = run(host)
    assert not [hit for hit in hits if "vault.kdbx" in hit] and len(errors) == 1
    assert host.opened == [("public", "vault.kdbx")]
    host.opened.clear()
    dry, errors, stats = run(host, dry_run=True)
    assert tripped(dry) == [("Black", "KeepPassMgrsByExtension", "[File]", unc(locked))]
    assert errors == [] and host.opened == [] and stats.hit == 1


def test_the_listing_names_every_share_folder_and_file_the_walk_sees():
    host, _ = lab_tree()
    assert not _rows(run_all(host))                              # no listing unless it is asked for
    items, stats = _walk(host, filelist=True)
    rows = _rows(items)
    kinds = dict(collections.Counter(row[0] for row in rows))
    walked = {p[8] for kind, text in items if kind == "hit" for p in [text.split("\t")] if p[3] == "ReadableShare"}
    assert kinds["Share"] == len(walked) and kinds["Dir"] > 0 and kinds["File"] > 0
    # every share walked (one the share rules discard is neither walked nor listed), its comment beside it
    assert {row[1] for row in rows if row[0] == "Share"} == walked
    assert all(len(row) == 5 for row in rows if row[0] == "Share")
    # every file is there, hit or not, with a size and a time; each hit line's file is among them
    files = [row for row in rows if row[0] == "File"]
    assert all(row[2].isdigit() and len(row) == 4 and datetime.datetime.fromisoformat(row[3]) for row in files)
    pointers = [row for row in files if row[1].endswith(".INI")]   # a content library's pointers are its listed files
    assert len(pointers) == 2 and not [row for row in files if "FileLib" in row[1]]
    # (a content library's stored files are reached through pointers, so they are not listed; its
    # pointers are its listed files)
    assert {p[8].split("#_as_#")[0] for kind, text in items if kind == "hit" for p in [text.split("\t")]
            if p[1] == "[File]" and "FileLib" not in p[8]} <= {row[1] for row in files}
    big = [row for row in files if row[1] == unc("public" + BS + "big.vmdk")]
    assert big and big[0][2] == str(10 * 1024 ** 2 + 1)
    assert _by_rule(items) == _by_rule(run_all(host))             # the listing changes no hit line
    assert stats.seen == kinds["File"] and len(rows) == kinds["Share"] + kinds["Dir"] + kinds["File"]
    _, plain = _walk(host)
    said = "Total files downloaded: %d Totaling %s Skipped %s files because of size constraints"
    assert plain.said() == said % (plain.files, sc.human(plain.size), plain.skipped)
    assert stats.said(sc.Options(filelist=True)) == said % (stats.files, sc.human(stats.size), stats.skipped) \
        + " Listed: %d files" % stats.seen


def test_the_listing_has_the_files_no_rule_names_and_the_folders_it_cannot_enter():
    inside = "pub" + BS + "backup"
    host = FakeHost(["pub"], {"pub": [sc.Entry("notes.txt", False, 12), sc.Entry("backup", True)]},
                    {"pub" + BS + "notes.txt": b"nothing here"}, unreadable={inside})
    items, _ = _walk(host, filelist=True)
    assert [tuple(row[:3]) for row in _rows(items)] == [
        ("Share", unc("pub"), ""), ("File", unc("pub" + BS + "notes.txt"), "12"), ("Dir", unc(inside), "")]
    assert not [text for kind, text in items if kind == "hit" and "notes.txt" in text]   # no rule names it
    assert [text for kind, text in items if kind == "error"] == [
        "ERROR\t%s\tcould not list %s: %s" % (HOST, unc(inside), "STATUS_ACCESS_DENIED")]


def test_the_listing_stops_at_its_bound_and_says_so(monkeypatch):
    monkeypatch.setattr(sc, "FILELIST_MAX", 6)
    host, _ = lab_tree()
    rows = _rows(run_all(host, filelist=True))
    assert len(rows) == 7 and [row[0] for row in rows].count("Cut") == 1
    assert rows[-1][0] == "Cut" and rows[-1][1] == "6" and "the most one run writes" in rows[-1][2]


def test_the_timeout_is_each_connections_wait_and_reaches_both_clients(monkeypatch):
    import types

    seen: dict = {}

    def smb(remoteName, remoteHost, sess_port=445, timeout=30):
        seen["timeout"] = timeout
        raise OSError("no host in this test")

    stub = types.ModuleType("impacket.smbconnection")
    stub.SMBConnection = smb
    monkeypatch.setitem(sys.modules, "impacket.smbconnection", stub)
    login = sc.parse_url("smb2+ntlm-password://CORP" + BS + "u:p@10.0.0.5")
    with pytest.raises(OSError):
        sc.ImpacketHost("10.0.0.5", login, timeout=7).connect()
    assert seen["timeout"] == 7
    assert sc.ImpacketHost("10.0.0.5", login).timeout == sc.TIMEOUT == 30
    assert sc.ImpacketHost("10.0.0.5", login, timeout=0).timeout == 1      # never no wait at all
    over_nfs = sc.make_host("10.0.0.5", sc.parse_url("nfs://10.0.0.5/"), timeout=9)
    assert over_nfs.timeout == 9 and over_nfs._rpc_options()["timeout"] == 9
    assert sc.make_host("10.0.0.5", login, timeout=9).timeout == 9
    parsed = sc.build_parser().parse_args(["smb2+ntlm-password://a:b@h", "10.0.0.9"])
    assert (parsed.timeout, parsed.dry_run, parsed.filelist) == (30, False, False)
    parsed = sc.build_parser().parse_args(["--timeout", "120", "--dry-run", "--filelist", "smb2+ntlm-password://a:b@h", "10.0.0.9"])
    assert (parsed.timeout, parsed.dry_run, parsed.filelist) == (120, True, True)


def test_a_dry_run_refuses_what_needs_a_files_bytes_before_any_host_is_asked(tmp_path, monkeypatch, capsys):
    def no_network(*args, **kwargs):
        raise AssertionError("the run reached a host")

    monkeypatch.setattr(sc, "make_host", no_network)
    url = "smb2+ntlm-password://CORP" + BS + "jdoe:p@10.0.0.5"
    assert sc.main(["--dry-run", "-m", str(tmp_path / "k"), "-o", str(tmp_path), url, "10.0.0.5"]) == 2
    assert "--dry-run opens no file, so it can keep none (-m)" in capsys.readouterr().err
    users = tmp_path / "users.txt"
    users.write_text("svc_sql\n", encoding="utf-8")
    assert sc.main(["--dry-run", "--users", str(users), "-o", str(tmp_path), url, "10.0.0.5"]) == 2
    assert "look for no account name in any text (--users)" in capsys.readouterr().err
    assert [p.name for p in tmp_path.iterdir() if p.name != "snaffler_downloads"] == [users.name]   # nothing written


def test_a_dry_run_from_the_command_line_writes_hits_and_the_listing_and_reads_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    made: list = []

    def offline(host, login, name="", timeout=sc.TIMEOUT):
        made.append(timeout)
        return _OfflineHost(login)

    monkeypatch.setattr(sc, "make_host", offline)
    out = tmp_path / "out"
    code = sc.main(["--no-progress", "-e", "--dry-run", "--filelist", "--timeout", "12", "-o", str(out),
                    "smb2+ntlm-password://CORP" + BS + "jdoe:p@10.0.0.5", "10.0.0.5"])
    assert code == 0 and made == [12]
    assert len(list(out.iterdir())) == 3                          # the lines, the errors, the listing
    (written,) = list(out.glob("Snaffler_2*.tsv"))
    (listing,) = list(out.glob("Snaffler_filelist_*.tsv"))
    raw = listing.read_bytes()
    assert raw.count(b"\r\n") > 20 and b"\n" not in raw.replace(b"\r\n", b"")
    rows = [row.split("\t") for row in raw.decode("utf-8").split("\r\n") if row]
    assert {row[0] for row in rows} == {"Share", "Dir", "File"}
    results = written.read_text(encoding="utf-8")
    assert "KeepCmdCredentials" not in results and "RelayCertByExtension" not in results
    assert "KeepVMDisksByExtension" in results
    assert capsys.readouterr().out.startswith("Dry run: no file was opened. Files listed: %d." % [r[0] for r in rows].count("File"))


# -- the operator's own rule files --------------------------------------------------------------------------------

RULE_BS = chr(92)


def _rule(**row) -> str:
    """One rule as Snaffler's rule files hold it. A list is written with TOML literal strings, so a
    pattern's backslash is itself."""
    lines = ["[[ClassifierRules]]"]
    for key, value in row.items():
        if isinstance(value, list):
            lines.append("%s = [%s]" % (key, ", ".join("'%s'" % item for item in value)))
        else:
            lines.append('%s = "%s"' % (key, value))
    return "\n".join(lines) + "\n"


FILE_RULE = dict(EnumerationScope="FileEnumeration", MatchAction="Snaffle", MatchLocation="FileName", WordList=["a"], Triage="Red")
BACKUPS = _rule(EnumerationScope="FileEnumeration", RuleName="KeepBackupsByExtension", MatchAction="Snaffle", Description="an operator's rule",
                MatchLocation="FileExtension", WordListType="Exact", WordList=[RULE_BS + ".bak", RULE_BS + ".old"], Triage="Yellow")
RELAY = _rule(EnumerationScope="FileEnumeration", RuleName="RelayNotesToFileContent", MatchAction="Relay",
              MatchLocation="FileExtension", WordListType="Exact", WordList=[RULE_BS + ".notes"], Triage="Yellow",
              RelayTargets=["FindTotpInNotes"]) + _rule(
    EnumerationScope="ContentsEnumeration", RuleName="FindTotpInNotes", MatchAction="Snaffle",
    MatchLocation="FileContentAsString", WordListType="Regex", WordList=["totp[-_ ]?secret"], Triage="Red")
NO_CERTS = _rule(EnumerationScope="DirectoryEnumeration", RuleName="DiscardCertsFolder", MatchAction="Discard",
                 MatchLocation="FilePath", WordListType="Contains", WordList=["certs"])
UNREACHED = "KeepS3UriPrefixInCode.toml"


def _snafflers_own() -> list:
    import tomllib

    return [(path.name, path.read_text(encoding="utf-8")) for path in sorted(sc.RULES_DIR.rglob("*.toml"))
            if tomllib.loads(path.read_text(encoding="utf-8")).get("ClassifierRules")]


def test_an_operators_rule_files_are_read_by_the_reader_that_reads_a_directory():
    own = _snafflers_own()
    # Snaffler's own rule files pass the strict reading whole, but for one: a content rule that no relay
    # names, which never runs -- not in Snaffler either (its default set at commit 50ed783 carries it)
    with pytest.raises(ValueError, match="KeepS3UriPrefixInCode.toml, rule 1: a ContentsEnumeration rule runs only through a Relay rule"):
        sc.read_rule_files(own)
    read = sc.read_rule_files([(name, text) for name, text in own if name != UNREACHED])
    from_directory = [rule for rule in sc.RuleSet.read(sc.RULES_DIR) if rule.name != "KeepS3UriPrefixInCode"]
    assert [(r.name, r.scope, r.action, r.location, r.triage, [p.pattern for p in r.patterns]) for r in read] == [
        (r.name, r.scope, r.action, r.location, r.triage, [p.pattern for p in r.patterns]) for r in from_directory]
    # a file that holds no rule is a file an operator did not mean to hand over
    empty = next(sc.RULES_DIR.rglob("KeepShellScriptCredentials.toml")).read_text(encoding="utf-8")
    with pytest.raises(ValueError, match="KeepShellScriptCredentials.toml: a rule file holds a"):
        sc.read_rule_files([("KeepShellScriptCredentials.toml", empty)])
    # nothing given: nothing read
    assert sc.read_rule_files([]) == []


def test_an_operators_rule_may_only_say_what_the_classifier_implements():
    import re

    def file_rule(**changes) -> str:
        return _rule(**{**FILE_RULE, "RuleName": "R", **changes})

    refused = {
        "not TOML": ("not toml [", "not TOML a rule file is read from"),
        "no rule": ("[ClassifierRules]\nx = 1", "a rule file holds a"),
        "SendToNextScope": (file_rule(MatchAction="SendToNextScope"), "x.toml, rule 1: MatchAction must be one of Discard, Snaffle, Relay, CheckForKeys, which is what this classifier implements (it is 'SendToNextScope')"),
        "EnterArchive": (file_rule(MatchAction="EnterArchive"), "MatchAction must be one of"),
        "a scope that is not": (file_rule(EnumerationScope="Computers"), "EnumerationScope must be one of ShareEnumeration, DirectoryEnumeration, FileEnumeration, ContentsEnumeration, PostMatch"),
        "FileLength": (file_rule(MatchLocation="FileLength"), "MatchLocation must be one this classifier matches for FileEnumeration: FileName, FileExtension, FilePath (it is 'FileLength')"),
        "FileContentAsBytes on a file rule": (file_rule(MatchLocation="FileContentAsBytes"), "MatchLocation must be one this classifier matches"),
        "MatchMD5": (file_rule(MatchMD5="ab"), "MatchMD5 is not a key this classifier reads"),
        "a share by extension": (file_rule(EnumerationScope="ShareEnumeration", MatchLocation="FileExtension"), "MatchLocation must be one this classifier matches for ShareEnumeration: ShareName"),
        "a folder by name": (file_rule(EnumerationScope="DirectoryEnumeration", MatchLocation="FileName"), "for DirectoryEnumeration: FilePath"),
        "a triage that is not": (file_rule(Triage="Purple"), "Triage must be one of Black, Red, Yellow, Green, Gray (it is 'Purple')"),
        "no location": (_rule(EnumerationScope="FileEnumeration", RuleName="R", MatchAction="Snaffle", WordList=["a"], Triage="Red"), "MatchLocation is missing"),
        "no patterns": (file_rule(WordList=[]), "WordList is a list of patterns, at least one"),
        "a pattern that does not compile": (_rule(EnumerationScope="ContentsEnumeration", RuleName="C", MatchAction="Snaffle", MatchLocation="FileContentAsString",
                                      WordListType="Regex", WordList=["a("], Triage="Red"), "a pattern in WordList does not compile"),
        "a content rule no relay reaches": (_rule(EnumerationScope="ContentsEnumeration", RuleName="C", MatchAction="Snaffle", MatchLocation="FileContentAsString",
                                     WordListType="Regex", WordList=["a"], Triage="Red"), "a ContentsEnumeration rule runs only through a Relay rule that names it"),
        "a relay to nowhere": (file_rule(MatchAction="Relay", RelayTargets=["Nope"]), "RelayTargets names a rule that is nowhere: Nope"),
        "a relay without targets": (file_rule(MatchAction="Relay"), "a Relay rule names in RelayTargets"),
        "relay targets on a plain rule": (file_rule(RelayTargets=["KeepCmdCredentials"]), "RelayTargets go with a Relay rule"),
        "a name with a space and a slash": (file_rule(RuleName="a b/c"), "RuleName is a name of letters, digits, dot, dash or underscore"),
        "CheckForKeys on a share": (file_rule(EnumerationScope="ShareEnumeration", MatchAction="CheckForKeys", MatchLocation="ShareName"), "CheckForKeys is for a FileEnumeration rule"),
        "a list type that is not": (file_rule(WordListType="Glob"), "WordListType must be one of Exact, EndsWith, StartsWith, Regex, Contains"),
        "a rule named twice in a file": (file_rule(RuleName="Twice") + file_rule(RuleName="Twice", WordList=["b"]), "x.toml, rule 1: a rule is named twice among the files (Twice)"),
        "the same rule in two files": ("", "a.toml, rule 1: a rule is named twice among the files (KeepBackupsByExtension)"),
    }
    for label, (text, said) in refused.items():
        files = [("a.toml", BACKUPS), ("b.toml", BACKUPS)] if label == "the same rule in two files" else [("x.toml", text)]
        with pytest.raises(ValueError, match=re.escape(said)):
            sc.read_rule_files(files)
    # Snaffler's vocabulary beyond this engine's, named for what it is: never accepted and silently idle
    assert sc.RULE_ACTIONS == ("Discard", "Snaffle", "Relay", "CheckForKeys")
    assert sc.RULE_LOCATIONS["FileEnumeration"] == ("FileName", "FileExtension", "FilePath")
    assert "FileLength" not in sc.RULE_LOCATIONS["FileEnumeration"] and "FileContentAsBytes" not in sc.RULE_LOCATIONS["ContentsEnumeration"]
    assert "MatchMD5" not in sc.RULE_KEYS


def test_the_operators_rules_are_laid_over_snafflers_or_replace_them():
    base = sc.RuleSet.load()
    assert len(base.all) == 88
    laid = base.with_rules([("mine.toml", BACKUPS), ("relay.toml", RELAY), ("certs.toml", NO_CERTS)], False)
    assert len(laid.all) == 92 and [rule.name for rule in laid.all.values()][:3] == [
        "KeepBackupsByExtension", "RelayNotesToFileContent", "FindTotpInNotes"]
    assert laid.all["KeepVMDisksByExtension"] is base.all["KeepVMDisksByExtension"] and base.all.get("KeepBackupsByExtension") is None
    # a rule with a default's name takes its place, and nothing else moves
    same_name = _rule(EnumerationScope="FileEnumeration", RuleName="KeepVMDisksByExtension", MatchAction="Snaffle", MatchLocation="FileExtension",
                      WordList=[RULE_BS + ".vmdk"], Triage="Yellow")
    over = base.with_rules([("keep.toml", same_name)], False)
    assert len(over.all) == 88 and over.all["KeepVMDisksByExtension"].triage == "Yellow" and base.all["KeepVMDisksByExtension"].triage == "Red"
    # replacing: the operator's rules and nothing else
    only = base.with_rules([("mine.toml", BACKUPS), ("relay.toml", RELAY)], True)
    assert sorted(only.all) == ["FindTotpInNotes", "KeepBackupsByExtension", "RelayNotesToFileContent"] and len(base.all) == 88
    # a relay may name a default rule when the default set stays, and may not when it is replaced
    to_default = _rule(EnumerationScope="FileEnumeration", RuleName="RelayToDefault", MatchAction="Relay", MatchLocation="FileExtension",
                       WordList=["a"], RelayTargets=["KeepCmdCredentials"])
    base.with_rules([("r.toml", to_default)], False)
    with pytest.raises(ValueError, match="RelayTargets names a rule that is nowhere: KeepCmdCredentials"):
        base.with_rules([("r.toml", to_default)], True)
    # a Discard rule needs no triage
    assert [rule.name for rule in sc.read_rule_files([("d.toml", NO_CERTS)])] == ["DiscardCertsFolder"]


def test_the_operators_rules_run_in_the_walk_as_snafflers_do():
    share = "pub" + BS
    host = FakeHost(["pub"], {"pub": [sc.Entry("notes.notes", False, 40), sc.Entry("old.bak", False, 5), sc.Entry("keep.txt", False, 3),
                                       sc.Entry("certs", True), sc.Entry("v.vmdk", False, 9)]},
                    {share + "notes.notes": b"user alice\r\ntotp_secret = JBSWY3DPEHPK3PXP\r\nend",
                     share + "old.bak": b"whatever", share + "keep.txt": b"abc", share + "v.vmdk": b"disk"},
                    comments={"pub": "a public share"})
    host.dirs[share + "certs"] = [sc.Entry("key.pem", False, 10)]
    host.files[share + "certs" + BS + "key.pem"] = b"-----BEGIN PRIVATE KEY-----"
    rules = sc.RuleSet.load().with_rules([("mine.toml", BACKUPS), ("relay.toml", RELAY), ("certs.toml", NO_CERTS)], False)
    hits, errors, _ = run(host, rules=rules)
    # laid over: Snaffler's lines (the disk image; the .bak, which its own rule reports too), the
    # operator's by extension, the relay's content rule with the text around its match, and nothing
    # under the folder it discards
    assert sorted(tripped(hits)) == sorted([
        ("Red", "KeepVMDisksByExtension", "[File]", unc(share + "v.vmdk")),
        ("Yellow", "KeepDatabaseByExtension", "[File]", unc(share + "old.bak")),
        ("Yellow", "KeepBackupsByExtension", "[File]", unc(share + "old.bak")),
        ("Red", "FindTotpInNotes", "[File]", unc(share + "notes.notes"))])
    assert texts(hits)["FindTotpInNotes"] == "totp_secret" and errors == []
    assert "key.pem" not in str(hits) + str(errors) and unc(share + "certs") not in str(hits) + str(errors)
    # replacing: only what the operator's rules say
    only = sc.RuleSet.load().with_rules([("mine.toml", BACKUPS), ("relay.toml", RELAY), ("certs.toml", NO_CERTS)], True)
    hits, errors, _ = run(host, rules=only)
    assert sorted(tripped(hits, every=True)) == sorted([
        ("Yellow", "KeepBackupsByExtension", "[File]", unc(share + "old.bak")),
        ("Red", "FindTotpInNotes", "[File]", unc(share + "notes.notes")),
        ("Green", "ReadableShare", "[Share]", unc("pub"))])
    # a dry run judges by name with the operator's rules too: the content rule gives no line
    dry, _, stats = run(host, rules=rules, dry_run=True)
    assert sorted(tripped(dry)) == sorted([
        ("Red", "KeepVMDisksByExtension", "[File]", unc(share + "v.vmdk")),
        ("Yellow", "KeepDatabaseByExtension", "[File]", unc(share + "old.bak")),
        ("Yellow", "KeepBackupsByExtension", "[File]", unc(share + "old.bak"))])
    assert stats.read_for == 2 and stats.hit == 2       # to be read: the notes and the .bak; by name: the .bak and the disk image
    # from the command line: a directory of the files, read as the run reads it
    parsed = sc.build_parser().parse_args(["--add-rules", "/ws/rules", "smb2+ntlm-password://a:b@h", "10.0.0.9"])
    assert (parsed.add_rules, parsed.rules) == ("/ws/rules", "")
    parsed = sc.build_parser().parse_args(["--rules", "/ws/rules", "smb2+ntlm-password://a:b@h", "10.0.0.9"])
    assert (parsed.add_rules, parsed.rules) == ("", "/ws/rules")


def test_a_kept_file_is_handed_over_a_chunk_at_a_time_over_smb_and_never_held():
    import types

    given = {"pieces": [], "modes": []}

    class Conn:
        def login(self, *args, **kwargs):
            pass          # the stand-in is logged in already
        def getFile(self, share, path, callback, shareAccessMode=0, **_):
            given["modes"].append((share, path, shareAccessMode))
            for piece in (b"a" * 4096, b"b" * 40, b""):
                given["pieces"].append(len(piece))
                callback(piece)

    stub = types.ModuleType("impacket.smbconnection")
    stub.SMBConnection = lambda *args, **kwargs: Conn()
    import sys
    monkey = pytest.MonkeyPatch()
    monkey.setitem(sys.modules, "impacket.smbconnection", stub)
    try:
        session = sc.ImpacketHost("10.0.0.5", sc.parse_url("smb2+ntlm-password://CORP" + BS + "u:p@10.0.0.5"))
        session.connect()
        handed, most = [], 0

        def sink(data):
            nonlocal most
            handed.append(data)
            most = max(most, sum(len(piece) for piece in handed))

        assert session.stream("s", "dir" + BS + "big.vmdk", sink) == 4136
    finally:
        monkey.undo()
    assert b"".join(handed) == b"a" * 4096 + b"b" * 40 and most == 4136      # what the host hands is what the sink gets
    assert given["modes"] == [("s", "dir" + BS + "big.vmdk", 7)]           # read, write and delete shared
    # it is the same read the NFS client's own stream is (nfsv3.Host.stream), to the walk: the pull
    # script and the keeping both call `session.stream` and know no protocol
    assert hasattr(sc.ImpacketHost, "stream") and sc.DISK_RESERVE == 2 * 1024 ** 3


# -- DFS referrals (MS-DFSC) ---------------------------------------------------------------------
#
# The packets are built here as the specification lays them out (MS-DFSC 2.2.4, 2.2.5.1-2.2.5.4):
# a header, then versioned entries with their strings at offsets from each entry's start. No DFS
# server was available to this file.

BS = chr(92)


def _utf16(text: str) -> bytes:
    return text.encode("utf-16-le") + b"\x00\x00"


def _entry_v1(target: str) -> bytes:
    share = _utf16(target)
    return struct.pack("<HHHH", 1, 8 + len(share), 0, 0) + share


def _entry_v2(target: str) -> bytes:
    share = _utf16(target)
    body = bytearray(22)
    struct.pack_into("<HHHHII", body, 0, 2, 22 + len(share), 0, 0, 0, 600)
    struct.pack_into("<HHH", body, 16, 0, 0, 22)
    return bytes(body) + share


def _entry_v3(target: str, version: int = 3, flags: int = 0) -> bytes:
    share = _utf16(target)
    body = bytearray(34)                       # through ServiceSiteGuid
    struct.pack_into("<HHHHI", body, 0, version, 34 + len(share), 0, flags, 600)
    struct.pack_into("<HHH", body, 12, 0, 0, 34)   # no path, no alternate path; the target at 34
    return bytes(body) + share


def _entry_v3_name_list(special: str, expanded: list[str]) -> bytes:
    names = _utf16(special) + b"".join(_utf16(name) for name in expanded)
    special_off = 18
    expanded_off = special_off + len(_utf16(special)) if expanded else 0
    body = bytearray(18)
    struct.pack_into("<HHHHI", body, 0, 3, 18 + len(names), 0, 0x0002, 600)
    struct.pack_into("<HHH", body, 12, special_off, len(expanded), expanded_off)
    return bytes(body) + names


def _response(entries: list[bytes], consumed: int = 0, flags: int = 0) -> bytes:
    return struct.pack("<HHI", consumed, len(entries), flags) + b"".join(entries)


def _parsed(*entries: bytes, **header) -> dict:
    return sc.parse_dfs_response(_response(list(entries), **header))


def test_a_referral_request_is_the_level_and_the_path_as_one_utf16_string():
    request = sc.dfs_request("\\\\corp.example\\dfs\\finance")
    assert request == struct.pack("<H", 4) + "\\corp.example\\dfs\\finance".encode("utf-16-le") + b"\x00\x00"
    assert sc.dfs_request("\\\\corp.example\\dfs", level=2)[:2] == struct.pack("<H", 2)
    with pytest.raises(ValueError):
        sc.dfs_request("corp.example\\dfs\\finance")      # not a UNC namespace path
    with pytest.raises(ValueError):
        sc.dfs_request("\\\\corp.example\\dfs", level=5)


def test_every_referral_version_parses_to_its_target():
    for version, entry in ((1, _entry_v1("\\\\FS01\\data")),
                           (2, _entry_v2("\\\\FS02\\finance")),
                           (3, _entry_v3("\\\\FS03\\hr")),
                           (4, _entry_v3("\\\\FS04\\apps", version=4))):
        parsed = _parsed(entry, consumed=len("\\corp\\dfs"), flags=0x2)
        assert parsed["path_consumed"] == len("\\corp\\dfs") and parsed["flags"] == 0x2
        assert parsed["number_of_referrals"] == 1
        target = parsed["entries"][0]
        assert target["kind"] == sc.DFS_ENTRY_TARGET and target["version"] == version
        assert target["network_address"].startswith("\\\\FS0") and target["ttl"] == (600 if version > 1 else 0)


def test_a_domain_or_dc_referral_is_a_name_list_not_a_share():
    parsed = _parsed(_entry_v3_name_list("corp.example", ["DC01.corp.example", "DC02.corp.example"]))
    entry = parsed["entries"][0]
    assert entry["kind"] == sc.DFS_ENTRY_NAME_LIST and entry["special_name"] == "corp.example"
    assert entry["expanded_names"] == ["DC01.corp.example", "DC02.corp.example"]


def test_a_malformed_referral_response_is_refused_whole():
    with pytest.raises(ValueError, match="shorter than"):
        sc.parse_dfs_response(b"\x00\x00\x01")
    with pytest.raises(ValueError, match="runs past"):
        sc.parse_dfs_response(struct.pack("<HHI", 0, 1, 0) + b"\x03\x00\xff\x00")
    with pytest.raises(ValueError, match="version 9"):
        bad = bytearray(_entry_v3("\\\\FS01\\data"))
        struct.pack_into("<H", bad, 0, 9)
        sc.parse_dfs_response(_response([bytes(bad)]))


class _DfsSession:
    """A DFS root target in memory: one response (or one exception) per namespace path."""

    def __init__(self, responses: dict):
        self.responses, self.asked, self.host = responses, [], "10.213.77.20"

    def dfs_referrals(self, path: str) -> dict:
        self.asked.append(path)
        answer = self.responses[path]
        if isinstance(answer, Exception):
            raise answer
        return sc.parse_dfs_response(answer)


def test_resolve_dfs_maps_targets_onto_the_hosts_the_plan_allowed():
    session = _DfsSession({
        "\\\\corp.example\\dfs\\finance": _response([_entry_v3("\\\\FS02.corp.example\\finance"),
                                                     _entry_v3("\\\\10.213.77.10\\data")]),
    })
    extra, said = sc.resolve_dfs(session, ["\\\\corp.example\\dfs\\finance"],
                                 ["10.213.77.10", "10.213.77.11"],
                                 {"10.213.77.11": "FS02.corp.example"})
    assert extra == {"10.213.77.11": ["finance"], "10.213.77.10": ["data"]}
    assert said == []


def test_resolve_dfs_refuses_a_target_outside_the_plan_before_touching_it():
    session = _DfsSession({
        "\\\\corp.example\\dfs\\elsewhere": _response([_entry_v3("\\\\FS99.corp.example\\finance")]),
    })
    extra, said = sc.resolve_dfs(session, ["\\\\corp.example\\dfs\\elsewhere"],
                                 ["10.213.77.10"], {"10.213.77.10": "FS01.corp.example"})
    assert extra == {}
    assert len(said) == 1 and "not one of the plan's hosts" in said[0] and "FS99" in said[0]


def test_resolve_dfs_dedupes_and_reports_name_lists_and_failures():
    session = _DfsSession({
        "\\\\corp.example\\dfs\\a": _response([_entry_v3("\\\\10.213.77.10\\data"),
                                               _entry_v3("\\\\10.213.77.10\\DATA")]),
        "\\\\corp.example\\dfs\\b": _response([_entry_v3_name_list("corp.example", ["DC01.corp.example"])]),
        "\\\\corp.example\\dfs\\c": ValueError("rpc unavailable"),
    })
    extra, said = sc.resolve_dfs(session, ["\\\\corp.example\\dfs\\a", "\\\\corp.example\\dfs\\b",
                                           "\\\\corp.example\\dfs\\c"], ["10.213.77.10"])
    assert extra == {"10.213.77.10": ["data"]}          # once, whatever its letter case
    assert any("domain/DC referral" in line for line in said)
    assert any("rpc unavailable" in line for line in said)


def test_the_resolved_share_count_is_bounded(monkeypatch):
    monkeypatch.setattr(sc, "DFS_MAX_RESOLVED", 2)
    entries = [_entry_v3("\\\\10.213.77.10\\share%d" % number) for number in range(4)]
    session = _DfsSession({"\\\\corp.example\\dfs": _response(entries)})
    extra, said = sc.resolve_dfs(session, ["\\\\corp.example\\dfs"], ["10.213.77.10"])
    assert extra == {"10.213.77.10": ["share0", "share1"]}
    assert any("more than 2 shares" in line for line in said)


def test_classify_host_walks_the_shares_a_dfs_path_resolved_and_no_others():
    host = FakeHost(shares=["finance", "unasked"], dirs={"finance": [], "unasked": []}, files={})
    out: queue.Queue = queue.Queue()
    opt = sc.Options()
    opt.extra_shares = {HOST: ["finance"]}
    sc.classify_host(host, HOST, sc.RuleSet.load(), opt, out, threading.Semaphore(2), sc.Stats())
    hits = []
    while not out.empty():
        kind, text = out.get()
        if kind == "hit":
            hits.append(text)
    walked = {row[3] for row in tripped(hits, every=True)}
    assert walked == {unc("finance")}
    assert "unasked" not in str(hits)
