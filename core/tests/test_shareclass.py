"""CORVUS's own share classifier (turboharness/shareclass.py): Snaffler's rules read as data, the
decisions they give, and the lines the plan reads.

Nothing here talks to a server: the walk runs on a tree held in memory, behind the three calls a
real host answers (list shares, list a directory, read a file). What is held down:
  * the rule set is Snaffler's at the commit named in core/src/turboharness/rules/snaffler/NOTICE.md,
    all of it compiling, 85 of its 88 rules applied and the three others named;
  * the lines are the ones the plan parses: the two REAL_LINES in tests/test_snaffle.py, which the
    tool this one replaces really wrote, are reproduced field for field;
  * the six files of lab/snaffle/samba.sh give the table in lab/snaffle/EXPECTED.md (one more hit
    than the old tool printed: its embedded rule set predates two of Snaffler's rules);
  * size, discard, relay, reparse points, unreadable directories and locked files behave as the
    module says.
"""

from __future__ import annotations

import datetime
from pathlib import Path
import queue
import threading
import tomllib

import pytest

from turboharness import shareclass as sc
from turboharness.tools import snaffle

from test_snaffle import REAL_LINES

HOST = "172.31.0.2"
POST_MATCH = {"DiscardPostMatchByName", "DiscardPostMatchByPath"}   # PostMatch: not applied
NOT_APPLIED = POST_MATCH | {"RelayCertByExtension"}                 # and the certificate check


def unc(path: str) -> str:
    return "\\\\" + HOST + "\\" + path


class FakeHost:
    """A host in memory: its shares, what each directory holds, what each file says. A file entry
    made without a size is given the size of its content, as a real listing would report it."""

    def __init__(self, shares: list[str], dirs: dict[str, list[sc.Entry]], files: dict[str, bytes], *,
                 unreadable: set[str] = frozenset(), locked: set[str] = frozenset(),
                 no_share_list: bool = False, refused: set[str] = frozenset()) -> None:
        self.shares, self.dirs, self.files = shares, dirs, files
        self.unreadable, self.locked, self.no_share_list = set(unreadable), set(locked), no_share_list
        self.refused = set(refused)
        self.asked: list[str] = []
        self.read_calls: list[tuple[str, str]] = []

    def list_shares(self) -> list[str]:
        if self.no_share_list:
            raise PermissionError("STATUS_ACCESS_DENIED")
        return list(self.shares)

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

    def read(self, share: str, path: str, limit: int) -> bytes:
        self.read_calls.append((share, path))
        if share + "\\" + path in self.locked:
            raise OSError("STATUS_SHARING_VIOLATION")
        data = self.files[share + "\\" + path]
        return data if len(data) <= limit else None


def run(host: FakeHost, rules: sc.RuleSet | None = None, **options) -> tuple[list[str], list[str], sc.Stats]:
    out: queue.Queue = queue.Queue()
    stats = sc.Stats()
    sc.classify_host(host, HOST, rules or sc.RuleSet.load(), sc.Options(**options), out, threading.Semaphore(2), stats)
    hits, errors = [], []
    while not out.empty():
        kind, text = out.get()
        (hits if kind == "hit" else errors).append(text)
    return hits, errors, stats


def tripped(hits: list[str]) -> list[tuple[str, str, str, str]]:
    """(triage, rule, kind, UNC path) of every line; the time, the size and the text are left out."""
    return [(p[2], p[3], p[1], p[8]) for p in (hit.split("\t") for hit in hits)]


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
    assert len(files) == 86 and len(names) == 88 and len(rules.all) == 85
    assert names - set(rules.all) == NOT_APPLIED
    assert (len(rules.shares), len(rules.dirs), len(rules.files)) == (3, 2, 59)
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
    # every one is read, because a rule relayed its name or extension to content rules -- the script
    # too, whose "$pass" line matches nothing (the rule set wants "password"), and the readme,
    # whose .txt is relayed. What they hold is what decides whether a line is written.
    assert sorted(host.read_calls) == sorted((k.split("\\", 1)[0], k.split("\\", 1)[1]) for k in LAB)
    assert stats.files == 6 and stats.skipped == 0 and stats.size == sum(len(v) for v in LAB.values())
    # a content line carries what was matched (with no characters asked for, the match alone); a
    # line about a name or an extension carries none
    config, keystore = hits[0].split("\t"), hits[2].split("\t")
    assert config[4] == "R" and config[5] == "63" and config[6] == "63.0B" and config[7] == "1601-01-01T00:00:00"
    assert config[9] == 'connectionString="Server=dc01;User Id=sa;Passw' and keystore[9] == ""
    assert re_full(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}", config[0]) and config[8] == unc("scripts\\web.config")
    # ... and what a line carries is what the plan keeps
    kept = snaffle.collect(hits, hosts={HOST}, min_triage="yellow", max_hits=300)
    assert [(h["triage"], h["rule"], h["path"]) for h in kept["hits"]] == [
        ("Yellow", "KeepDbConnStringPw", "web.config"), ("Red", "KeepPassOrKeyInCode", "unattend.xml"),
        ("Black", "KeepPassMgrsByExtension", "admin\\vault.kdbx")]     # the path, from the share down
    assert kept["counts"] == {"Black": 1, "Red": 1, "Yellow": 1, "Green": 0, "Gray": 0}
    assert "manual_pull" in kept["records"][2]["tags"] and "Passw" in kept["records"][0]["value"]
    # with context asked for (as the plan asks), the file's line feed after the match is written out
    hits, _, _ = run(lab_host(), before=160, after=160)
    assert hits[0].split("\t")[9] == 'connectionString="Server=dc01;User Id=sa;Password=Sql-Pass-9;"\\n'


def re_full(pattern: str, text: str) -> bool:
    import re
    return bool(re.fullmatch(pattern, text))


# -- sizes, discard, relay, and what goes wrong ------------------------------------------------

def test_a_file_too_large_to_read_is_still_a_hit_and_says_so_and_an_empty_one_is_nothing():
    host = FakeHost(["Users"], {"Users": [sc.Entry("v.vmdk", False, 10 * 1024 ** 2 + 1), sc.Entry("empty.kdbx", False, 0)]},
                    {"Users\\v.vmdk": b"\x00" * 4096, "Users\\empty.kdbx": b""})
    hits, errors, stats = run(host)
    assert tripped(hits) == [("Red", "KeepVMDisksByExtension", "[File]", unc("Users\\v.vmdk"))]
    assert hits[0].split("\t")[9] == sc.SIZE_SKIPPED and hits[0].split("\t")[5] == str(10 * 1024 ** 2 + 1)
    assert host.read_calls == [] and errors == []
    assert stats.said() == "Total files downloaded: 0 Totaling 0.0B Skipped 1 files because of size constraints"
    # a smaller limit: one line per rule the file matched, nothing read
    hits, _, stats = run(lab_host(), maxfile=80)      # 88, 90 and 300 bytes no longer fit
    said = sorted((t[1], t[3].rsplit("\\", 1)[-1]) for t in tripped(hits))
    assert ("KeepPassMgrsByExtension", "vault.kdbx") in said and ("RelayUnattendXml", "unattend.xml") in said
    assert ("RelayPsByExtension", "reset.ps1") in said and not ("KeepPassOrKeyInCode", "unattend.xml") in said
    # the three that still fit are read as usual: a content line for the one that holds something
    assert not any(name.endswith(("web.config", "vnc.ini", "readme.txt")) for _, name in said if name != "web.config")
    assert ("KeepDbConnStringPw", "web.config") in said
    assert all(h.split("\t")[9] == sc.SIZE_SKIPPED for h in hits if h.split("\t")[8].rsplit("\\", 1)[-1] != "web.config")
    assert stats.skipped == 3
    assert stats.files == 3            # the three the limit still allowed were read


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
    host = FakeHost(["IPC$", "print$", "ADMIN$", "C$", "SCCMContentLib$", "public"], {"public": []}, {})
    hits, _, _ = run(host)
    assert tripped(hits) == [("Black", "KeepDollarShares", "[Share]", unc("ADMIN$")), ("Black", "KeepDollarShares", "[Share]", unc("C$")),
                             ("Yellow", "KeepSCCMShares", "[Share]", unc("SCCMContentLib$"))]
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
    assert tripped(hits) == [("Red", "KeepPassOrKeyInCode", "[File]", unc("SYSVOL" + BS + "unattend.xml")),
                             ("Black", "KeepDollarShares", "[Share]", unc("ADMIN$")),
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
            return [{"shi1_netname": "scripts\x00", "shi1_type": 0},
                    {"shi1_netname": "IPC$\x00", "shi1_type": 0x80000003},      # not a disk share
                    {"shi1_netname": "ADMIN$\x00", "shi1_type": 0},
                    {"shi1_netname": "plain", "shi1_type": 0}]

    host = sc.ImpacketHost("10.0.0.5", "u", "p", "CORP", False)
    host.conn = Conn()
    assert host.list_shares() == ["scripts\x00", "ADMIN$\x00", "plain"]    # as the server sent them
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

    host = sc.ImpacketHost("10.0.0.5", "u", "p", "CORP", False)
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
        "ERROR\t%s\tcould not read %s: STATUS_SHARING_VIOLATION" % (HOST, unc("public\\locked.kdbx"))]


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
    assert rules.decide_file("notes.txt.bak", unc("s\\notes.txt.bak")) and rules.decide_file("x", unc("s\\x")) is None


def test_the_login_url_and_the_command_line_the_plan_passes():
    got = sc.parse_url(r"smb2+ntlm-password://CORP\jdoe:P%40ss%3Aw%2Fd@10.0.0.5")
    assert got == {"user": "jdoe", "secret": "P@ss:w/d", "domain": "CORP", "host": "10.0.0.5", "by_hash": False}
    local = sc.parse_url(r"smb2+ntlm-nt://jdoe:aabb@h")
    assert local["by_hash"] is True and local["domain"] == "" and local["secret"] == "aabb"
    for bad in ("smb2+kerberos+password://a:b@h", "smb2+ntlm-password://onlyuser@h", "file:///x"):
        with pytest.raises(ValueError):
            sc.parse_url(bad)
    parsed = sc.build_parser().parse_args([
        "--no-progress", "-e", "-w", "16", "--dl-total", "4", "--dl-per-machine", "2", "--maxfile", "10485760",
        "--chars-before-match", "160", "--chars-after-match", "160", "-b", "/ws/dl", "-o", "/ws/out",
        r"smb2+ntlm-password://a:b@h", "10.0.0.9", "10.0.0.9"])
    assert parsed.targets == ["10.0.0.9", "10.0.0.9"] and parsed.errors and parsed.chars_after_match == 160
    assert parsed.maxfile == 10485760 and parsed.out_file == "/ws/out"


def test_utf16_text_is_not_matched_and_a_file_that_grew_is_a_skip():
    # a UTF-16 file's letters are spaced with NULs: no ASCII rule matches it. (Snaffler itself
    # decodes such a file first; this version does not, and the module says so.)
    host = FakeHost(["s"], {"s": [sc.Entry("a.ps1", False, 60)]}, {"s\\a.ps1": '$password = "Zaq12wsX"\n'.encode("utf-16-le")})
    assert run(host)[0] == []
    grow = FakeHost(["s"], {"s": [sc.Entry("a.ps1", False, 10)]}, {"s\\a.ps1": b"x" * 50})
    grow.read = lambda share, path, limit: None            # it grew between the listing and the read
    hits, _, stats = run(grow)
    assert stats.skipped == 1 and hits and all(sc.SIZE_SKIPPED in hit for hit in hits)


# -- the golden file: the lab server's answer, replayed without a server ---------------------------------

CR, BS = chr(13), chr(92)


def server_host() -> FakeHost:
    """lab/snaffle/samba.sh's server, file for file (EXPECTED.md)."""
    files = {
        "scripts" + BS + "reset.ps1": b'$user = "CORP\\svc_web"\n$pass = "Sm0ke-Pass-2026!"\nInvoke-Something -Credentials $pass\n',
        "scripts" + BS + "web.config": b'connectionString="Server=dc01;User Id=sa;Password=Sql-Pass-9;"\n',
        "scripts" + BS + "crlf.ps1": ('$password = "Crlf-Pass-5"' + CR + "\n" + '$path = "C:' + BS + 'temp"' + CR + "\n").encode(),
        "SYSVOL" + BS + "unattend.xml": b'<?xml version="1.0"?>\n<unattend><Password><Value>Xml-Pass-1</Value></Password></unattend>\n',
        "Users" + BS + "admin" + BS + "vault.kdbx": bytes(range(256)) + bytes(44),
        "Users" + BS + "admin" + BS + "vnc.ini": b"[connection]\npassword = Vnc-Pass-3\n",
        "Users" + BS + "admin" + BS + "utf16.ps1": bytes((255, 254)) + '$password = "U16-Pass-6"'.encode("utf-16-le"),
        "public" + BS + "readme.txt": b"a readme with nothing in it\n",
        "public" + BS + "empty.kdbx": b"",
        "public" + BS + "big.vmdk": b"",
        "public" + BS + "Windows" + BS + "System32" + BS + "x.kdbx": b"k",
        "public" + BS + "locked" + BS + "locked.kdbx": b"k",
        "ADMIN$" + BS + "admin.kdbx": b"k",
        "print$" + BS + "driver.kdbx": b"k",
    }
    users_admin = "Users" + BS + "admin"
    system32 = "public" + BS + "Windows" + BS + "System32"
    dirs = {
        "scripts": [sc.Entry("reset.ps1", False), sc.Entry("web.config", False), sc.Entry("crlf.ps1", False)],
        "SYSVOL": [sc.Entry("unattend.xml", False)],
        "Users": [sc.Entry("admin", True)],
        users_admin: [sc.Entry("vault.kdbx", False), sc.Entry("vnc.ini", False), sc.Entry("utf16.ps1", False)],
        "public": [sc.Entry("readme.txt", False), sc.Entry("empty.kdbx", False), sc.Entry("big.vmdk", False, 10485761),
                   sc.Entry("Windows", True), sc.Entry("locked", True)],
        "public" + BS + "Windows": [sc.Entry("System32", True)],
        system32: [sc.Entry("x.kdbx", False)],
        "ADMIN$": [sc.Entry("admin.kdbx", False)],
        "print$": [sc.Entry("driver.kdbx", False)],
        "public" + BS + "locked": [sc.Entry("locked.kdbx", False)],
    }
    return FakeHost(["scripts", "Users", "SYSVOL", "public", "ADMIN$", "print$"], dirs, files,
                    unreadable={"public" + BS + "locked"})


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
    hits, errors, stats = run(host, before=160, after=160,
                              shares=["scripts", "Users", "SYSVOL", "public", "ADMIN$", "print$"])
    code, said = _compare(monkeypatch, _write(tmp_path / "a.tsv", hits))
    assert code == 0, said
    assert "golden file: 8 lines | written now: 8 lines | the same (triage, rule, kind, path, text): 8" in said
    # what is not written is as much a part of it: the unreadable directory is an error line, and
    # none of the files that give nothing gives a line
    assert len(hits) == 8 and len(errors) == 1 and "public" + BS + "locked" in errors[0]
    assert stats.files == 9 and stats.skipped == 1
    silent = ("empty.kdbx", "utf16.ps1", "readme.txt", "reset.ps1", "vnc.ini", "x.kdbx", "driver.kdbx")
    assert not [name for name in silent if any(name in hit for hit in hits)]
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
