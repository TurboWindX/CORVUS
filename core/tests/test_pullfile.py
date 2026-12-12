"""Pulling files off a share into a job's hold directory (turboharness/pullfile.py): streamed, the
size stated before a byte is taken, the disk asked first, and a broken read leaving nothing behind.

Nothing here talks to a server: the pull runs against a stand-in session with the three calls a
real host answers (say what a file is, hand its bytes over, close), for SMB and for NFS. What is
held down:
  * a file comes out byte for byte, with its size and its SHA-256, at whatever size (the test file
    is a few mebibytes: the point is the road; lab/snaffle/check.sh pulls a large one on a server);
  * nothing larger than a chunk is held in memory: the session hands chunks to a sink, and the
    sink writes each to the disk as it comes;
  * a file is stated first and refused, with the numbers, when the disk cannot take it;
  * a read that breaks, or a disk that fills, leaves no partial file behind, and says why;
  * the manifest never carries the login.
"""

from __future__ import annotations

import errno
import hashlib
import json
import mimetypes
import re
from pathlib import Path

import pytest

from turboharness import nfsv3
from turboharness import pullfile as pf
from turboharness import shareclass as sc

HOST = "172.31.0.9"
BS = chr(92)
MIB = 1024 * 1024
SHARE = "backups"
FILE = SHARE + BS + "db.bak"                 # a target as the plan names it: the share, the file's path under it


class Conn:
    """What impacket's SMBConnection hands the pull: getFile with a callback, chunk after chunk."""

    def __init__(self, session) -> None:
        self.session = session
        self.calls: list = []

    def getFile(self, share, path, callback, shareAccessMode=0, **_):
        self.calls.append((share, path, shareAccessMode))
        data = self.session.files[share + BS + path]
        if self.session.breaks_after is not None:
            data = data[: self.session.breaks_after]
        for at in range(0, len(data), self.session.piece):
            callback(data[at:at + self.session.piece])
        if self.session.breaks_after is not None:
            raise OSError(errno.EIO, "Connection reset by peer")


class Session:
    """A share host in memory, as the pull sees it: entry, and over SMB a conn to read through.
    A file is known by its target (`share`, a backslash, the path under it)."""

    def __init__(self, files: dict, *, protocol: str = "smb", folders=(), locked=(), breaks_after=None,
                 listed: dict | None = None, piece: int = 64 * 1024) -> None:
        self.protocol, self.files, self.name = protocol, files, HOST
        self.folders, self.locked, self.listed = set(folders), set(locked), dict(listed or {})
        self.breaks_after, self.piece = breaks_after, piece
        self.reads: list = []
        self.closed = 0
        self.conn = Conn(self)
        self.nfsd = self                                 # the NFS client's read is given this as its rpc

    def root(self, share: str) -> str:
        return HOST + ":" + share if self.protocol == "nfs" else BS * 2 + HOST + BS + share

    def entry(self, share: str, path: str):
        key = share + BS + path
        if key in self.locked:
            raise PermissionError("STATUS_ACCESS_DENIED")
        if key in self.folders:
            return sc.Entry(path.rsplit(BS, 1)[-1], True)
        if key not in self.files:
            return None
        return sc.Entry(path.rsplit(BS, 1)[-1], False, self.listed.get(key, len(self.files[key])))

    def _file(self, share: str, path: str):
        key = share + BS + path
        if key in self.locked:
            raise PermissionError("NFS3ERR_ACCES")
        if key not in self.files:
            raise FileNotFoundError("NFS3ERR_NOENT")
        return key.encode(), None

    def connect(self) -> None:
        pass                                       # the stand-in is logged in already

    @property
    def stream(self):
        """The NFS client's own stream, on the stand-in, over NFS alone: over SMB the session
        here has none, and the pull reads the older way, through impacket's getFile."""
        return self._stream_nfs if self.protocol == "nfs" else None

    def _stream_nfs(self, share, path, sink):
        handle, _ = self._file(share, path)
        data = self.files[share + BS + path]
        if self.breaks_after is not None:
            data = data[: self.breaks_after]
        offset = 0
        while True:
            piece, at_end = nfs_read(self, handle, offset, pf.CHUNK)
            if piece:
                sink(piece)
            offset += len(piece)
            if at_end or not piece:
                return offset

    def close(self) -> None:
        self.closed += 1


def nfs_read(rpc, handle, offset, count):
    """The NFS client's read, on the stand-in: a chunk at a time, and the end said with the last."""
    data = rpc.files[handle.decode()]
    if rpc.breaks_after is not None:
        data = data[: rpc.breaks_after]
    rpc.reads.append((offset, count))
    piece = data[offset:offset + count]
    at_end = offset + len(piece) >= len(data)
    if rpc.breaks_after is not None and at_end:
        raise OSError(errno.EHOSTDOWN, "NFS server not responding")
    return piece, at_end


BIG = bytes(range(256)) * (3 * MIB // 256) + b"tail"      # 3 MiB and four bytes: not a round number


def test_a_file_is_pulled_byte_for_byte_with_its_size_and_digest_over_smb(tmp_path):
    hold = tmp_path / "hold"
    hold.mkdir()
    session = Session({FILE: BIG, SHARE + BS + "db": b"x" * 1000, SHARE + BS + "readme.txt": b""})
    row = pf.pull(session, HOST, FILE, hold, "f1")
    assert row == {"id": "f1", "status": "pulled", "host": HOST, "share": SHARE, "path": "db.bak", "name": "db.bak",
                   "unc": BS * 2 + HOST + BS + SHARE + BS + "db.bak", "listed": len(BIG), "size": len(BIG),
                   "sha256": hashlib.sha256(BIG).hexdigest(), "mime": mimetypes.guess_type("db.bak")[0] or "",
                   "file": "f1", "why": ""}
    assert (hold / "f1").read_bytes() == BIG and sorted(p.name for p in hold.iterdir()) == ["f1"]
    assert session.conn.calls == [(SHARE, "db.bak", 7)]            # read, write and delete shared
    # an empty file is a file
    empty = pf.pull(session, HOST, SHARE + BS + "readme.txt", hold, "f3")
    assert empty["status"] == "pulled" and empty["size"] == 0 and empty["sha256"] == hashlib.sha256(b"").hexdigest()
    assert (hold / "f3").read_bytes() == b"" and not list(hold.glob("*.part"))
    # a file under a folder, with a type guessed from its name
    typed = pf.pull(Session({"site" + BS + "logs" + BS + "dump.tar.gz": b"1"}), HOST, "site" + BS + "logs" + BS + "dump.tar.gz", hold, "f9")
    assert typed["mime"] == "application/x-tar"                # as Python names it: a guess, said as one
    assert (typed["share"], typed["path"], typed["name"]) == ("site", "logs" + BS + "dump.tar.gz", "dump.tar.gz")
    assert typed["unc"] == BS * 2 + HOST + BS + "site" + BS + "logs" + BS + "dump.tar.gz"


def test_a_file_is_pulled_over_nfs_a_chunk_at_a_time(tmp_path, monkeypatch):
    monkeypatch.setattr(nfsv3, "read", nfs_read)
    hold = tmp_path / "hold"
    hold.mkdir()
    export = "/srv/" + SHARE
    target = export + BS + "db" + BS + "big.bak"
    session = Session({target: BIG}, protocol="nfs")
    row = pf.pull(session, HOST, target, hold, "f1")
    assert row["status"] == "pulled" and row["size"] == len(BIG) and row["sha256"] == hashlib.sha256(BIG).hexdigest()
    assert (row["share"], row["path"], row["name"], row["unc"]) == (
        export, "db" + BS + "big.bak", "big.bak", HOST + ":" + export + BS + "db" + BS + "big.bak")
    assert (hold / "f1").read_bytes() == BIG and session.conn.calls == []
    # asked for a mebibyte at a time, from where the last one ended, until the server said the end
    assert [count for _, count in session.reads] == [pf.CHUNK] * 4
    assert [offset for offset, _ in session.reads] == [0, pf.CHUNK, 2 * pf.CHUNK, 3 * pf.CHUNK]


def test_a_file_is_stated_first_and_refused_with_the_numbers_when_the_disk_cannot_take_it(tmp_path, monkeypatch):
    hold = tmp_path / "hold"
    hold.mkdir()
    session = Session({FILE: b"b" * 5000})
    monkeypatch.setattr(pf, "free_bytes", lambda folder: pf.RESERVE + 4999)
    row = pf.pull(session, HOST, FILE, hold, "f1")
    assert (row["status"], row["size"], row["listed"], row["sha256"], row["file"]) == ("no_room", None, 5000, "", "")
    assert row["why"] == "the disk has %s free and keeps %s in reserve, and the file is %s" % (
        sc.human(pf.RESERVE + 4999), sc.human(pf.RESERVE), sc.human(5000))
    assert session.conn.calls == [] and list(hold.iterdir()) == []       # not a byte was asked for
    # one byte more of room, or less of a reserve, turns it
    monkeypatch.setattr(pf, "free_bytes", lambda folder: pf.RESERVE + 5000)
    assert pf.pull(session, HOST, FILE, hold, "f1")["status"] == "pulled"
    monkeypatch.setattr(pf, "free_bytes", lambda folder: 6000)
    assert pf.pull(session, HOST, FILE, hold, "f2", reserve=1000)["status"] == "pulled"
    assert pf.RESERVE == 2 * 1024 ** 3


def test_what_a_host_will_not_hand_over_is_said_and_nothing_is_written(tmp_path):
    hold = tmp_path / "hold"
    hold.mkdir()
    session = Session({"keep" + BS + "disk.vmdk": b"k"}, folders={SHARE + BS + "old"}, locked={SHARE + BS + "secret.txt"})
    assert pf.pull(session, HOST, SHARE + BS + "nowhere.txt", hold, "f1")["status"] == "missing"
    folder = pf.pull(session, HOST, SHARE + BS + "old", hold, "f2")
    assert (folder["status"], folder["why"]) == ("folder", "it is a folder: name a file")
    locked = pf.pull(session, HOST, SHARE + BS + "secret.txt", hold, "f3")
    assert (locked["status"], locked["why"]) == ("unreadable", "STATUS_ACCESS_DENIED")
    assert list(hold.iterdir()) == [] and session.conn.calls == []


class _SmbSessionError(Exception):
    """Stand-in for impacket's SessionError carrying an NTSTATUS code via getErrorCode()."""
    def __init__(self, code: int, label: str = "") -> None:
        super().__init__(label or f"SMB SessionError: code: {hex(code)}")
        self._code = code

    def getErrorCode(self) -> int:
        return self._code


class _RaisingEntrySession(Session):
    def __init__(self, exc: Exception) -> None:
        super().__init__({})
        self._exc = exc

    def entry(self, share: str, path: str):
        raise self._exc


def test_smb_missing_session_error_is_reported_missing(tmp_path):
    """impacket's SMBConnection raises SessionError with STATUS_NO_SUCH_FILE /
    STATUS_OBJECT_NAME_NOT_FOUND / STATUS_BAD_NETWORK_NAME instead of returning None."""
    hold = tmp_path / "hold"
    hold.mkdir()
    for status_code in (0xC000000F, 0xC0000034, 0xC00000CC):
        row = pf.pull(_RaisingEntrySession(_SmbSessionError(status_code)), HOST, SHARE + BS + "absent.bak", hold, "f1")
        assert (row["status"], row["size"], row["sha256"], row["file"]) == ("missing", None, "", "")
        assert "no file" in row["why"]
    assert list(hold.iterdir()) == []


def test_smb_access_denied_session_error_is_reported_unreadable(tmp_path):
    """Other SMB SessionError codes (e.g. STATUS_ACCESS_DENIED) stay 'unreadable', not 'missing'."""
    hold = tmp_path / "hold"
    hold.mkdir()
    exc = _SmbSessionError(0xC0000022, "SMB SessionError: code: 0xc0000022 - STATUS_ACCESS_DENIED")
    row = pf.pull(_RaisingEntrySession(exc), HOST, SHARE + BS + "secret.bak", hold, "f1")
    assert (row["status"], row["size"], row["sha256"], row["file"]) == ("unreadable", None, "", "")
    assert "STATUS_ACCESS_DENIED" in row["why"]
    assert list(hold.iterdir()) == []


def test_a_read_that_breaks_leaves_nothing_behind(tmp_path):
    hold = tmp_path / "hold"
    hold.mkdir()
    broke = Session({FILE: b"z" * (300 * 1024)}, breaks_after=150 * 1024)
    row = pf.pull(broke, HOST, FILE, hold, "f1")
    assert (row["status"], row["sha256"], row["file"], row["size"], row["listed"]) == ("failed", "", "", None, 300 * 1024)
    assert row["why"] == "[Errno 5] Connection reset by peer after %s" % sc.human(150 * 1024)
    assert list(hold.iterdir()) == []                           # the partial file went with the failure


def test_a_disk_that_fills_leaves_nothing_behind_and_says_after_how_much(tmp_path, monkeypatch):
    hold = tmp_path / "hold"
    hold.mkdir()
    # the pull opens its file through the module's `open`, shadowed here by one whose write refuses
    # past a limit
    real_open = open
    filled_at = 100 * 1024

    def filling_open(path, *args, **kwargs):
        handle = real_open(path, *args, **kwargs)

        class Handle:
            def write(self, data):
                if handle.tell() + len(data) > filled_at:
                    raise OSError(errno.ENOSPC, "No space left on device")
                return handle.write(data)

            def __getattr__(self, name):
                return getattr(handle, name)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return handle.__exit__(*exc)

        return Handle()

    monkeypatch.setattr(pf, "open", filling_open, raising=False)
    row = pf.pull(Session({FILE: b"z" * (300 * 1024)}), HOST, FILE, hold, "f2")
    # the stand-in hands 64 KiB at a time, so the disk filled after the last whole chunk
    assert row["status"] == "failed" and row["why"] == "the disk filled after %s" % sc.human(64 * 1024)
    assert list(hold.iterdir()) == []


def test_a_file_that_changed_size_between_the_listing_and_the_read_says_both(tmp_path):
    hold = tmp_path / "hold"
    hold.mkdir()
    session = Session({FILE: b"g" * 9000}, listed={FILE: 4000})
    row = pf.pull(session, HOST, FILE, hold, "f1")
    assert (row["status"], row["listed"], row["size"]) == ("pulled", 4000, 9000) and (hold / "f1").stat().st_size == 9000


def _offline(session):
    def make_host(host, login, name="", timeout=sc.TIMEOUT):
        return session

    return make_host


def _run(tmp_path, monkeypatch, session, argv):
    monkeypatch.setattr(sc, "make_host", _offline(session))
    out = tmp_path / "out"
    code = pf.main(["--out", str(out), "--hold", str(tmp_path / "hold"), *argv])
    (written,) = list(out.glob("pull_*.json"))
    return code, json.loads(written.read_text(encoding="utf-8"))


URL = "smb2+ntlm-password://CORP" + BS + "jdoe:P%40ss-w0rd-7@" + HOST


def test_a_run_writes_a_manifest_with_a_row_a_file_and_never_the_login(tmp_path, monkeypatch, capsys):
    session = Session({FILE: BIG, SHARE + BS + "empty.txt": b""}, folders={SHARE + BS + "old"})
    code, written = _run(tmp_path, monkeypatch, session, [URL, "--", FILE, SHARE + BS + "gone.txt", SHARE + BS + "old", FILE])
    assert code == 0 and written["pulled"] == 2 and written["bytes"] == 2 * len(BIG) and written["refused"] == 2
    assert [row["id"] for row in written["files"]] == ["f1", "f2", "f3", "f4"]     # over every target, the same file twice included
    assert [row["status"] for row in written["files"]] == ["pulled", "missing", "folder", "pulled"]
    assert [row["sha256"] for row in written["files"]] == [hashlib.sha256(BIG).hexdigest(), "", "", hashlib.sha256(BIG).hexdigest()]
    assert written["error"] == ""
    said = capsys.readouterr()
    assert said.out == "Pulled 2 files Totaling %s Refused 2\n" % sc.human(2 * len(BIG)) and said.err == ""
    hold = sorted(p.name for p in (tmp_path / "hold").iterdir())
    assert hold == ["f1", "f4"]                                   # the files are in the hold, each by its id
    assert "P@ss" not in said.out + json.dumps(written) + str(hold)
    assert session.closed == 1 and len(list(tmp_path.glob("out/pull_*.json"))) == 1


def test_a_refused_login_is_the_manifest_s_error_and_no_file(tmp_path, monkeypatch):
    class Refused(Session):
        def connect(self):
            raise PermissionError("STATUS_LOGON_FAILURE")

    code, written = _run(tmp_path, monkeypatch, Refused({}), [URL, "--", FILE])
    assert code == 0 and written == {"files": [], "pulled": 0, "bytes": 0, "refused": 0,
                                     "error": "could not log in: STATUS_LOGON_FAILURE"}
    assert list((tmp_path / "hold").iterdir()) == []


def test_what_is_refused_before_any_host_is_asked(tmp_path, monkeypatch, capsys):
    def no_network(*args, **kwargs):
        raise AssertionError("the run reached a host")

    monkeypatch.setattr(sc, "make_host", no_network)
    for argv, said in (([URL, "--", "justaname"], "each file is share" + BS + "path"),
                       ([URL], "each file is share" + BS + "path"),
                       ([URL, "--", "a" + BS + "b" + chr(10) + "c"], "each file is share" + BS + "path"),
                       (["nfs://u:p@10.0.0.5/", "--", "/e" + BS + "f"], "carries no login"),
                       (["smb2+kerberos+ccache://CORP" + BS + "u@10.0.0.5", "--", "s" + BS + "f"], "a Kerberos login needs --dc")):
        assert pf.main(["--out", str(tmp_path / "out"), "--hold", str(tmp_path / "hold"), *argv]) == 2, argv
        assert said in capsys.readouterr().err
    # a Kerberos login that names no controller is refused too, in the classifier's words
    assert pf.main(["--out", str(tmp_path / "out"), "--hold", str(tmp_path / "hold"), "--hostnames", "10.0.0.5=fs01.corp.example",
                    "smb2+kerberos+ccache://CORP" + BS + "u@10.0.0.5", "--", "s" + BS + "f"]) == 2
    assert "domain controller" in capsys.readouterr().err
    assert list(tmp_path.glob("out/pull_*.json")) == []         # nothing was written: the run ended at the command line


def test_the_command_line_is_what_the_plan_passes(tmp_path):
    parsed = pf.build_parser().parse_args(["--out", "/ws/out", "--hold", "/ws/hold", "nfs://10.0.0.5/?uid=1000", "--", "/e" + BS + "f"])
    assert (parsed.out, parsed.hold, parsed.reserve, parsed.timeout, parsed.dc, parsed.hostnames) == (
        "/ws/out", "/ws/hold", pf.RESERVE, sc.TIMEOUT, "", "")
    assert parsed.targets == ["/e" + BS + "f"]
    assert pf.login_of("nfs://10.0.0.5/?uid=1000")["nfs"] == {"uid": 1000, "gid": 0, "gids": [], "privport": True}
    login = pf.login_of("smb2+ntlm-password://CORP" + BS + "jdoe:p@10.0.0.5")
    assert (login["host"], login["user"], login["nfs"]) == ("10.0.0.5", "jdoe", None)
    assert pf.STATUSES == ("pulled", "missing", "folder", "unreadable", "no_room", "failed")
    assert pf.plain("a" + chr(9) + "b" + chr(10), 10) == "a b" and pf.plain("x" * 400, 5) == "xxxxx"


# -- the adapter (tools/pullfile.py): what the plan holds, the command line, the manifest read back ---------------

from pydantic import ValidationError

from turboharness.tools import pullfile as tool
from turboharness.tools import snaffle

LOGIN = {"hosts": [HOST, "10.0.0.8"], "username": "jdoe", "domain": "corp.example", "credential_id": "loot-1"}
NFS_LOGIN = {"hosts": [HOST], "protocol": "nfs", "nfs_uid": 1000}
FILE_TWO = SHARE + BS + "dir" + BS + "second.bak"


def test_a_pull_is_the_snaffle_login_and_named_files_and_its_command_line_says_so():
    spec = tool.PullSpec(login=snaffle.SnaffleSpec(**LOGIN), files=[FILE, FILE_TWO], timeout_s=45)
    assert spec.hosts == LOGIN["hosts"] and spec.protocol == "smb" and spec.action_class() == snaffle.ACTION_CLASS
    assert tool.ACTION_CLASS == snaffle.ACTION_CLASS and tool.TOOL == "pullfile.py" and tool.VENV_PY == "/opt/impacket/bin/python"
    request = spec.to_request(password="P@ss:word")
    assert request.login.password == "P@ss:word" and request.files == [FILE, FILE_TWO] and request.targets() == LOGIN["hosts"]
    argv = tool.build_argv(request, out_dir="/ws/out", hold_dir="/hold/abc")
    assert argv[:2] == [tool.VENV_PY, tool.VENV_BIN + "/pullfile.py"]
    assert argv[2:8] == ["--out", "/ws/out", "--hold", "/hold/abc", "--timeout", "45"]
    assert argv[-4:] == ["smb2+ntlm-password://corp.example" + BS + "jdoe:P%40ss%3Aword@" + HOST, "--", FILE, FILE_TWO]
    assert "P@ss" not in " ".join(tool.build_argv(request, out_dir="/ws/out", hold_dir="/h", mask=True))
    assert tool.render_command(request) == (
        "/opt/impacket/bin/python /app/src/turboharness/pullfile.py --out <workspace>/out --hold <hold> --timeout 45 "
        "smb2+ntlm-password://corp.example" + BS + "jdoe:********@" + HOST + " -- " + FILE + " " + FILE_TWO)
    # everything after the `--` is a path: a file cannot be read as an option
    assert argv[argv.index("--") + 1:] == [FILE, FILE_TWO] and tool.MAX_FILES == 50
    # the job's own directories are exempt from the structural check, as the workspace's are
    assert tool.build_argv(request, out_dir="/ws/my out", hold_dir="/hold/a b")[2:6] == ["--out", "/ws/my out", "--hold", "/hold/a b"]
    # Kerberos: the controller and each host's DNS name, as the classifier is given them
    keyed = tool.PullSpec(login=snaffle.SnaffleSpec(hosts=[HOST], username="u", domain="corp.example", credential_id="k",
                                                    domain_controller="10.0.0.1", hostnames={HOST: "fs01.corp.example"}),
                          files=[FILE]).to_request(aes_key="cd" * 32)
    argv = tool.build_argv(keyed, out_dir="/ws/out", hold_dir="/h")
    assert argv[6:13] == [
        "--timeout", "30", "--dc", "10.0.0.1", "--hostnames", HOST + "=fs01.corp.example",
        "smb2+kerberos+aes256://corp.example" + BS + "u:" + "cd" * 32 + "@" + HOST]     # 64 hex: an AES-256 key
    # NFS: no login, what AUTH_SYS asserts on the command line, and a file under an export's path
    over_nfs = tool.PullSpec(login=snaffle.SnaffleSpec(**NFS_LOGIN), files=["/srv/" + SHARE + BS + "db.bak"]).to_request()
    assert tool.render_command(over_nfs).endswith("nfs://" + HOST + "/?privport=1&uid=1000&gid=0 -- /srv/" + SHARE + BS + "db.bak")
    assert over_nfs.action_class() == snaffle.NFS_ACTION_CLASS


def test_what_a_pull_refuses_before_any_host_is_asked():
    def refused(**changes) -> str:
        with pytest.raises(ValidationError) as caught:
            tool.PullSpec(**{"login": {**LOGIN}, "files": [FILE], **changes})
        return str(caught.value)

    assert "each file is the share's name, a backslash, the file's path under it (it is nofile)" in refused(files=["nofile"])
    assert "it is " + SHARE + ")" in refused(files=[SHARE])                       # a share alone is no file
    assert "no empty part and no . or .." in refused(files=[SHARE + BS + ".." + BS + "f", SHARE + BS + "a" + BS + BS + "f"])
    assert "a share's name has no comma" in refused(files=["a,b" + BS + "f"])
    assert "names a file" in refused(files=[SHARE + BS + "dir" + BS])
    assert "no control character" in refused(files=[SHARE + BS + "a" + chr(10) + "b"])
    assert "at least 1 item" in refused(files=[])                # refused by the field itself, before the checker
    assert "each file once" in refused(files=[FILE, FILE.upper()])
    assert "at most 50" in str(_many())
    # the protocol decides the share's form, in the spec and in the request alike
    assert "under an export's path" in str(_nfs_with(FILE))
    assert "under a share's name" in str(_smb_with("/srv" + BS + "f"))
    # and the login is refused as the snaffle plan refuses it
    assert "name exactly one login" in str(_with(login={"hosts": [HOST], "username": "u"}, files=[FILE]))
    assert "timeout_s" in refused(timeout_s=4)
    assert tool.PullSpec(login=snaffle.SnaffleSpec(**LOGIN), files=[FILE]).timeout_s == 30


def _many():
    try:
        tool.PullSpec(login=snaffle.SnaffleSpec(**LOGIN), files=[SHARE + BS + "f%d" % number for number in range(51)])
    except ValidationError as exc:
        return exc
    return "accepted 51 files"


def _nfs_with(target: str):
    try:
        tool.PullSpec(login=snaffle.SnaffleSpec(**NFS_LOGIN), files=[target])
    except ValidationError as exc:
        return exc
    return "accepted"


def _smb_with(target: str):
    try:
        tool.PullSpec(login=snaffle.SnaffleSpec(**LOGIN), files=[target])
    except ValidationError as exc:
        return exc
    return "accepted"


def _with(**body):
    try:
        tool.PullSpec(**body)
    except ValidationError as exc:
        return exc
    return "accepted"


def test_the_manifest_is_read_back_as_rows_with_the_ids_the_runner_may_serve(tmp_path, monkeypatch):
    session = Session({FILE: BIG}, folders={SHARE + BS + "old"})
    monkeypatch.setattr(sc, "make_host", _offline(session))
    out = tmp_path / "out"
    code = pf.main(["--out", str(out), "--hold", str(tmp_path / "hold"), URL, "--", FILE, SHARE + BS + "gone.txt", SHARE + BS + "old"])
    assert code == 0
    found = tool.read_manifest(out)
    assert found["pulled"] == 1 and found["refused"] == 2 and found["bytes"] == len(BIG) and found["error"] == ""
    assert found["served"] == ["f1"] and [row["id"] for row in found["files"]] == ["f1", "f2", "f3"]
    first, gone, folder = found["files"]
    assert (first["status"], first["name"], first["host"], first["share"], first["path"]) == ("pulled", "db.bak", HOST, SHARE, "db.bak")
    assert first["size"] == len(BIG) and first["sha256"] == hashlib.sha256(BIG).hexdigest() and first["listed"] == len(BIG)
    assert list(first) == ["id", "status", "host", "share", "path", "name", "unc", "listed", "size", "sha256", "mime", "why"]
    assert (gone["status"], gone["size"], gone["sha256"]) == ("missing", None, "") and folder["status"] == "folder"
    assert tool.read_manifest(tmp_path / "nowhere") is None       # the tool wrote nothing: nothing is read
    # a manifest with rows that are not shaped as the script writes one: they are left out, and a
    # pulled row without its size or digest is not one the runner may serve
    (out / "pull_20990101_000000.json").write_text(json.dumps({"files": [
        {"id": "f1", "status": "pulled", "size": 5, "sha256": "0" * 64},
        {"id": "f2", "status": "pulled", "size": None, "sha256": "0" * 64},
        {"id": "f3", "status": "pulled", "size": 7, "sha256": "not a digest"},
        {"id": "../x", "status": "pulled", "size": 1, "sha256": "0" * 64},
        {"id": "f5", "status": "made up", "size": 1, "sha256": "0" * 64},
        "not a row", {"id": "f7", "status": "failed", "why": "the disk filled after 1.0KiB" + chr(10) + "more"},
    ], "error": ""}), encoding="utf-8")
    found = tool.read_manifest(out)
    # (f5's status is not one the script writes: the row is left out with the id that is not an id)
    assert found["served"] == ["f1"] and [row["id"] for row in found["files"]] == ["f1", "f2", "f3", "f7"]
    assert found["files"][-1]["why"] == "the disk filled after 1.0KiB more" and found["files"][0]["listed"] is None
    (out / "pull_20990101_000001.json").write_text("{not json", encoding="utf-8")
    assert tool.read_manifest(out) is None


# -- the runner's job, the endpoint and the plan, for the pull ------------------------------------------------------------------

import asyncio

from fastapi.testclient import TestClient

from turboharness import runner as runner_module
from turboharness.playbooks import acting_pullfile
from turboharness.runner import create_runner_app
from test_api import PASSPHRASE, call, client, mcp_session, sign_in
from test_mission import settle
from test_snaffle import _Proc, _h, _ready, _run_in, _within, digest

HOSTS = ["10.213.77.10", "10.213.77.11"]
SECRET_LOGIN = "Admin-P@ss-1"
TARGETS = [SHARE + BS + "db.bak", SHARE + BS + "dir" + BS + "second.bak"]


def _pull(**more) -> tool.PullRequest:
    return tool.PullRequest(**{"login": {"hosts": HOSTS, "username": "jdoe", "domain": "corp.example", "password": SECRET_LOGIN},
                               "files": TARGETS, **more})


def _runner(settings, monkeypatch, answer):
    """The runner app with the pull script replaced by `answer(out_dir) -> _Proc`, which writes what
    the script would have written: its manifest under the directory it was given, and the files
    under the hold the command line names."""
    spawns: list = []

    async def fake_exec(*argv, **kwargs):
        workdir = Path(kwargs["cwd"])
        spawns.append({"argv": list(argv), "cwd": str(workdir)})
        return answer(Path(argv[argv.index("--out") + 1]))

    monkeypatch.setattr(runner_module.asyncio, "create_subprocess_exec", fake_exec)

    async def gate():
        return {"locked": True, "selected": "10.213.77.0/24", "interface": "eth1", "problem": "", "generation": 1}

    async def table():
        return [{"dst": "10.213.77.0/24", "dev": "eth1"}]

    return TestClient(create_runner_app(settings, gate=gate, routes=table)), spawns


def _ran(c, body, status=200):
    with c:
        created = c.post("/pullfile", json=body)
        assert created.status_code == status, created.text
        if status != 200:
            return None
        for _ in range(400):
            state = c.get(f"/jobs/{created.json()['id']}").json()
            if state["status"] != "running":
                return state
    raise AssertionError("the job did not end")


class _Pulled:
    """An answer that writes what the pull script writes: a manifest with a row a file, and the
    files it pulled under the hold, each by its id."""

    def __init__(self, proc=None, error: str = "", refused: bool = False, second_host_refuses: bool = False) -> None:
        self.proc, self.error, self.refused, self.hold = proc, error, refused, None
        self.second_host_refuses, self.runs = second_host_refuses, 0

    def __call__(self, out_dir: Path) -> "_Proc":
        # the job runs the script once a host: the first run is against the first host, and so on
        self.runs += 1
        host = HOSTS[min(self.runs - 1, len(HOSTS) - 1)]
        error = self.error or ("could not log in: STATUS_LOGON_FAILURE" if self.second_host_refuses and self.runs == 2 else "")
        if self.proc is not None and self.proc.returncode != 0 and not error:
            return self.proc                                   # the tool died: it wrote nothing
        self.hold = Path(self.spawns[-1]["argv"][self.spawns[-1]["argv"].index("--hold") + 1])
        out_dir.mkdir(parents=True)
        rows = []
        for number, target in enumerate(TARGETS, 1):
            share, _, path = target.partition(BS)
            row = {"id": "f%d" % number, "host": host, "share": share, "path": path, "name": path.rsplit(BS, 1)[-1],
                   "unc": BS * 2 + host + BS + share + BS + path, "mime": "", "file": ""}
            if number == 2 and self.refused:
                row.update(status="no_room", listed=50, size=None, sha256="",
                           why="the engagement's file quota leaves 1.0GiB for this run, the files before it took 30.0B, and the file is 50.0B")
            else:
                data = ("the bytes of " + host + ": " + target).encode()
                (self.hold / row["id"]).write_bytes(data)
                row.update(status="pulled", listed=len(data), size=len(data), sha256=hashlib.sha256(data).hexdigest(), file=row["id"], why="")
            rows.append(row)
        (out_dir / "pull_20260106_114259.json").write_text(json.dumps({
            "files": rows, "pulled": 1 if self.refused else 2, "bytes": 30, "refused": 1 if self.refused else 0, "error": error}),
            encoding="utf-8")
        return self.proc or _Proc("Pulled 2 files Totaling 60.0B Refused 0\n")


def test_the_pull_job_holds_what_it_pulled_and_serves_it_and_says_job_and_rows(settings, monkeypatch, tmp_path):
    monkeypatch.setattr(runner_module, "FILE_HOLD_DIR", tmp_path / "holds")
    answer = _Pulled()
    answer.spawns = None
    c, spawns = _runner(settings, monkeypatch, answer)
    answer.spawns = spawns
    state = _ran(c, _pull(file_budget_bytes=5 * 1024 ** 3).model_dump(mode="json"))
    assert state["status"] == "done", state.get("stderr")
    result = state["pullfile"]
    # the script runs once a host: the login's URL names that host
    assert len(spawns) == 2 and [re.search(r"@(10[.0-9]+)", " ".join(spawn["argv"])).group(1) for spawn in spawns] == HOSTS
    (first_run, second_run) = spawns
    argv = first_run["argv"]
    # the command: the hold after --hold (not the workspace), the budget the engine sent, the files after the --
    # each host's run has a sub-hold of its own: the script's ids start again at f1 on every host
    assert argv[argv.index("--hold") + 1] == str(tmp_path / "holds" / state["id"] / "h0") and argv[argv.index("--budget") + 1] == str(5 * 1024 ** 3)
    assert second_run["argv"][second_run["argv"].index("--hold") + 1] == str(tmp_path / "holds" / state["id"] / "h1")
    assert argv[argv.index("--") + 1:] == TARGETS and "Admin-P@ss-1" not in " ".join(argv)
    assert Path(second_run["argv"][second_run["argv"].index("--out") + 1]).parent == Path(first_run["cwd"]) / "out"
    # the workspace is shredded with the job; the hold outlives it for the core to take the files
    assert not Path(first_run["cwd"]).exists() and (tmp_path / "holds" / state["id"]).is_dir()
    # what comes back: a row a file, metadata only, and the job's own id
    held = [("the bytes of %s: %s" % (HOSTS[0], target)).encode() for target in TARGETS]
    assert result["job_id"] == state["id"] and result["pulled"] == 4 and result["refused"] == 0 and result["hosts_not_reached"] == 0
    on_second = ("the bytes of " + HOSTS[1] + ": " + TARGETS[0]).encode()      # the second host's first file: its own bytes
    assert result["bytes"] == sum(len(("the bytes of %s: %s" % (host, target)).encode()) for host in HOSTS for target in TARGETS)
    first, second, third, fourth = result["files"]
    # the script's ids start again at f1 on every host: on the result they carry on, so each is unique
    assert [row["id"] for row in result["files"]] == ["f1", "f2", "f3", "f4"]
    assert (first["host"], first["share"], first["path"], first["name"], first["size"], first["sha256"]) == (
        HOSTS[0], SHARE, "db.bak", "db.bak", len(held[0]), digest(held[0]))
    assert (third["id"], third["host"], third["path"], third["size"], third["sha256"]) == (
        "f3", HOSTS[1], "db.bak", len(on_second), digest(on_second))
    assert first["unc"] == BS * 2 + HOSTS[0] + BS + SHARE + BS + "db.bak" and second["id"] == "f2"
    assert "the bytes of" not in str(state) and "b64" not in str(state)
    assert result["stats"] == "Pulled 2 files Totaling 60.0B Refused 0" and result["hosts"] == HOSTS
    # served by its id: the bytes, with the size and the digest the job wrote down
    served = c.get(f"/jobs/{state['id']}/files/f1")
    assert served.status_code == 200 and served.content == held[0]
    assert served.headers["x-th-size"] == str(first["size"]) and served.headers["x-th-sha256"] == first["sha256"]
    assert c.get(f"/jobs/{state['id']}/files/f3").content == on_second   # the second host's file is its own
    assert c.get(f"/jobs/{state['id']}/files/f9").status_code == 404
    assert c.post(f"/jobs/{state['id']}/files/release").json() == {"released": 4}
    # a host that could not be logged into does not fail the others: its files are rows that say why
    later = _Pulled(second_host_refuses=True)
    c, spawns = _runner(settings, monkeypatch, later)
    later.spawns = spawns
    state = _ran(c, _pull().model_dump(mode="json"))
    assert state["status"] == "done", state.get("stderr")
    rows = state["pullfile"]["files"]
    assert [row["status"] for row in rows] == ["pulled", "pulled", "unreadable", "unreadable"]
    assert rows[2]["host"] == HOSTS[1] and rows[2]["path"] == TARGETS[0].partition(BS)[2] and rows[2]["id"] == ""
    assert "STATUS_LOGON_FAILURE" in rows[2]["why"] and "Admin-P@ss-1" not in str(state)
    assert state["pullfile"]["pulled"] == 2 and state["pullfile"]["hosts_not_reached"] == 1
    # when no host at all could be logged into, the job fails with the reason
    none = _Pulled(error="could not log in: STATUS_LOGON_FAILURE for jdoe:Admin-P@ss-1")
    c, spawns = _runner(settings, monkeypatch, none)
    none.spawns = spawns
    state = _ran(c, _pull().model_dump(mode="json"))
    assert state["status"] == "failed" and state["pullfile"] == {} and "Admin-P@ss-1" not in str(state)


def test_a_pull_job_that_could_not_log_in_or_whose_tool_died_fails_and_loses_its_hold(settings, monkeypatch, tmp_path):
    monkeypatch.setattr(runner_module, "FILE_HOLD_DIR", tmp_path / "holds")
    refused = _Pulled(error="could not log in: STATUS_LOGON_FAILURE for corp.example" + BS + "jdoe:Admin-P@ss-1")
    c, spawns = _runner(settings, monkeypatch, refused)
    refused.spawns = spawns
    state = _ran(c, _pull().model_dump(mode="json"))
    assert state["status"] == "failed" and state["pullfile"] == {} and "STATUS_LOGON_FAILURE" in state["stderr"]
    assert "Admin-P@ss-1" not in str(state) and "********" in state["stderr"]
    assert c.get(f"/jobs/{state['id']}/files/f1").status_code == 404          # nothing is served for a job that failed
    died = _Pulled(proc=_Proc("", 1, "Traceback ... URL: smb2+ntlm-password://corp.example" + BS + "jdoe:Admin-P@ss-1@10\n"))
    c, spawns = _runner(settings, monkeypatch, died)
    died.spawns = spawns
    state = _ran(c, _pull().model_dump(mode="json"))
    assert state["status"] == "failed" and "Admin-P@ss-1" not in str(state) and "Traceback" in state["stderr"]
    assert state["pullfile"] == {}
    assert c.get(f"/jobs/{state['id']}/files/f1").status_code == 404
    # the runner app refuses what the models refuse before any job is made
    c, spawns = _runner(settings, monkeypatch, _Pulled())
    asked = _pull().model_dump(mode="json")
    _ran(c, {**asked, "files": [SHARE]}, status=422)              # a share alone is no file
    _ran(c, {**asked, "file_budget_bytes": -1}, status=422)
    assert spawns == []


def test_the_pull_plan_takes_its_files_into_the_depot_and_says_what_became_of_each(settings, runner):
    # HELD OPEN for the plan's life: the engine takes each file on a thread (a real await), and on
    # a client that is not held open the plan would end "cancelled" with nothing else said
    with client(settings, runner) as c:
        credential = _ready(c)
        body = {"hosts": HOSTS, "files": TARGETS, "username": "jdoe", "domain": "corp.example", "credential_id": credential}
        created = c.post("/api/pullfile", json=body, headers=_h(c))
        assert created.status_code == 200, created.text
        plan = created.json()
        assert plan["kind"] == "pullfile" and plan["playbook"] == "pullfile" and plan["action_class"] == "auth_traverse"
        assert plan["status"] == "pending_approval" and plan["title"] == "Pull 2 files off 10.213.77.10, 10.213.77.11"
        assert plan["targets"] == ["10.213.77.10/32", "10.213.77.11/32"]
        # the operator approves the exact paths: they are on the plan, and the command shows them
        assert plan["steps"][0]["acting"]["files"] == TARGETS and plan["steps"][0]["acting"]["login"]["credential_id"] == credential
        shown = plan["steps"][0]["command"]
        assert shown.startswith("/opt/impacket/bin/python /app/src/turboharness/pullfile.py --out <workspace>/out --hold <hold> --timeout 30 ") \
            and shown.endswith("-- " + " ".join(TARGETS)) and SECRET_LOGIN not in shown
        made = [row for row in c.harness.evidence.read() if row["kind"] == "plan_created"][-1]["payload"]
        assert made["files"] == TARGETS and made["hosts"] == HOSTS and made["kerberos"] is False and made["protocol"] == "smb"
        c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
        settle(c, plan["id"])
        done = c.get(f"/api/plans/{plan['id']}").json()
        assert done["status"] == "done", done["steps"][0].get("error")
        asked = runner.pulls[-1]
        assert isinstance(asked, tool.PullRequest) and asked.files == TARGETS and asked.login.hosts == HOSTS
        assert asked.login.password == SECRET_LOGIN                                   # the login was revealed to the job alone
        result = done["steps"][0]["result"]
        first, second = result["rows"][:2]
        assert (result["files"], result["taken"], result["not_taken"], result["bytes"]) == (4, 4, 0, sum(
            len("pulled off %s: %s" % (host, target)) for host in HOSTS for target in TARGETS))
        assert (first["file_kept"], first["name"], first["host"], first["share"], first["path"]) == (True, "db.bak", HOSTS[0], SHARE, "db.bak")
        assert first["loot_id"] and first["file_why"] == "" and second["file_kept"] and second["loot_id"] != first["loot_id"]
        # the depot holds the four files, sealed, found on the host they came off
        sealed = c.harness.loot.items[first["loot_id"]]
        assert sealed.found_on == [HOSTS[0]] and sealed.sources[-1].tool == "pullfile.py"
        assert c.harness.loot.file_usage()["files"] == 4
        entry = [row for row in c.harness.evidence.read() if row["kind"] == "job_files"][-1]["payload"]
        assert entry["tool"] == "pullfile.py" and entry["files"] == 4 and len(entry["taken"]) == 4 and entry["not_taken"] == []
        artifact = json.loads((c.harness.dir / "raw" / done["id"] / "pullfile.json").read_text(encoding="utf-8"))
        assert artifact["taken"] == 4 and artifact["rows"][0]["loot_id"] == first["loot_id"]
        assert "pulled off" not in json.dumps(done)                            # a file's content is nowhere on the plan
        # what is refused when the plan is made, in plain words
        for bad, said in (({"files": ["nofile"]}, "each file is the share's name"),
                          ({"files": ["/srv" + BS + "f"]}, "under a share's name"),
                          ({"protocol": "nfs"}, "NFS takes no login here"),
                          ({"ticket_id": "loot-2"}, "name exactly one login"),
                          ({"timeout_s": 4}, "timeout_s")):
            refused = c.post("/api/pullfile", json={**body, **bad}, headers=_h(c))
            assert refused.status_code == 422, bad
            # the body model's own refusals come as a list of errors, the plan's as one sentence
            assert said in json.dumps(refused.json()["detail"]), refused.json()["detail"]
        # the assistant can ask the same way (the MCP session needs the client's own event loop)
        asked = call(c, mcp_session(c), "pull_files", {"hosts": HOSTS, "files": TARGETS, "username": "jdoe",
                                                        "domain": "corp.example", "credential_id": credential})
        assert asked.get("plan_id"), asked
        made = c.harness.store.plans[asked["plan_id"]]
        assert made.kind == "pullfile" and made.steps[0].acting["files"] == TARGETS
        refused = call(c, mcp_session(c), "pull_files", {"hosts": HOSTS, "files": ["nofile"], "username": "jdoe",
                                                         "domain": "corp.example", "credential_id": credential})
        assert refused.get("error") and "each file is the share's name" in refused["error"]
        # over NFS: no login at all, and what AUTH_SYS asserts is on record
        over = c.post("/api/pullfile", json={"hosts": HOSTS[:1], "files": ["/srv/" + SHARE + BS + "db.bak"], "protocol": "nfs",
                                             "nfs_uid": 1000}, headers=_h(c)).json()
        assert over["status"] == "pending_approval" and over["steps"][0]["acting"]["login"]["protocol"] == "nfs"
        assert "--budget" not in over["steps"][0]["command"]       # a preview, before any run: no budget is known yet
        assert "nfs://10.213.77.10/?privport=1&uid=1000&gid=0 -- /srv/" + SHARE + BS + "db.bak" in over["steps"][0]["command"]


def test_the_engagements_file_budget_is_asked_before_a_byte_and_a_file_past_it_is_never_read(tmp_path, monkeypatch):
    # what the core sends with the request (file_budget_bytes): the script refuses a file that
    # would take the run past it, counting the files before it, and says the numbers
    hold = tmp_path / "hold"
    hold.mkdir()
    session = Session({FILE: b"a" * 1000, SHARE + BS + "b.bak": b"b" * 600, SHARE + BS + "c.bak": b"c" * 600})
    hand_over = pf._stream

    def counting(session_, share, path, sink):
        session.reads.append(path)                       # which files the host was asked to hand over
        return hand_over(session_, share, path, sink)

    monkeypatch.setattr(pf, "_stream", counting)
    monkeypatch.setattr(pf, "free_bytes", lambda folder: 10 * 1024 ** 3)      # the disk is no obstacle here
    first = pf.pull(session, HOST, FILE, hold, "f1", budget=2000, spent=0)
    second = pf.pull(session, HOST, SHARE + BS + "b.bak", hold, "f2", budget=2000, spent=1000)
    third = pf.pull(session, HOST, SHARE + BS + "c.bak", hold, "f3", budget=2000, spent=1600)
    assert (first["status"], second["status"], third["status"]) == ("pulled", "pulled", "no_room")
    assert third["why"] == ("the engagement's file quota leaves %s for this run, the files before it took %s, and the file is %s"
                            % (sc.human(2000), sc.human(1600), sc.human(600)))
    assert session.reads == ["db.bak", "b.bak"]           # the third was never asked for
    # the quota's answer comes before the disk's: a file over both says the quota
    monkeypatch.setattr(pf, "free_bytes", lambda folder: 0)
    over_both = pf.pull(session, HOST, SHARE + BS + "c.bak", hold, "f4", budget=100, spent=0)
    assert "file quota" in over_both["why"]
    monkeypatch.setattr(pf, "free_bytes", lambda folder: 10 * 1024 ** 3)
    # with no budget given, only the disk is asked
    assert pf.pull(session, HOST, SHARE + BS + "c.bak", hold, "f5", budget=None, spent=0)["status"] == "pulled"
    monkeypatch.setattr(sc, "make_host", _offline(session))
    budgeted = _run(tmp_path / "two", monkeypatch, session, ["--budget", "2000", URL, "--", FILE, SHARE + BS + "b.bak", SHARE + BS + "c.bak"])
    code, written = budgeted
    assert code == 0 and [row["status"] for row in written["files"]] == ["pulled", "pulled", "no_room"]
    assert (written["pulled"], written["bytes"], written["refused"]) == (2, 1600, 1)
    assert "the files before it took 1.6KiB, and the file is 600.0B" in written["files"][2]["why"]
    # the budget travels on the request, and the engine sets it just before the run
    def asked(**more) -> tool.PullRequest:
        return tool.PullRequest(login=snaffle.SnaffleRequest(hosts=[HOST], username="u", password="x"), files=[FILE], **more)

    assert asked().file_budget_bytes is None and asked(file_budget_bytes=0).file_budget_bytes == 0
    with pytest.raises(ValidationError):
        asked(file_budget_bytes=-1)
    assert "--budget 1200 " in tool.render_command(asked(file_budget_bytes=1200)) and "--budget" not in tool.render_command(asked())
    with pytest.raises(ValidationError):
        tool.PullSpec(login={"hosts": [HOST], "protocol": "nfs"}, files=[FILE], file_budget_bytes=5)   # the plan does not hold it
    assert tool.file_budget(_Quota(20 * 1024 ** 3, 5 * 1024 ** 3)) == 15 * 1024 ** 3
    assert tool.file_budget(_Quota(1024 ** 3, 4 * 1024 ** 3)) == 0              # over the quota already: nothing left, never below zero


class _Quota:
    def __init__(self, quota: int, stored: int) -> None:
        self.quota, self.stored = quota, stored

    def file_usage(self) -> dict:
        return {"quota_gb": self.quota // 1024 ** 3, "quota_bytes": self.quota, "stored_bytes": self.stored, "files": 1}
