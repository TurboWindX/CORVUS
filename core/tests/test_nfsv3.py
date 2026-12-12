"""CORVUS's own NFSv3 client (turboharness/nfsv3.py), on a server held in memory.

The server here answers the protocol as RFC 5531 and RFC 1813 set it out, record by record. It
parses each call with readers of its own (plain struct.unpack), NOT with the client's Reader, so
that a wrong read on one side cannot be hidden by the same wrong read on the other: the first
version of the client wrote its credential's flavor inside the body's length, left the arguments
off every call, read the listing's entries in READDIR's order, and read every time as three
seconds; a stand-in built on the client's own reader had answered to all four, and it was the
lab's real server (nfs-ganesha) that showed each one. The vectors below hold the byte layout
down, and lab/snaffle/check.sh runs the client against that real server.

No socket is opened: nfsv3.connect_socket is replaced by a stand-in whose "socket" hands each
record to the server in this file.
"""

from __future__ import annotations

import socket
import struct

import pytest

from turboharness import nfsv3 as nfs
from turboharness import shareclass as sc

HOST = "10.0.0.5"
MOUNTD_PORT, NFSD_PORT = 20048, 2049


# -- XDR: the forms, by hand ----------------------------------------------------------------------------


def test_the_xdr_forms_as_the_protocol_writes_them():
    written = nfs.Writer().u32(0x01020304).u64(1).opaque(b"abc").string("hi").bytes()
    assert written == (bytes.fromhex("01020304") + bytes.fromhex("0000000000000001")
                       + bytes.fromhex("00000003") + b"abc\x00" + bytes.fromhex("00000002") + b"hi\x00\x00")
    reader = nfs.Reader(written)
    assert (reader.u32(), reader.u64(), reader.opaque(), reader.string()) == (0x01020304, 1, b"abc", "hi")
    assert reader.at == len(written)                   # nothing read past the end, nothing left
    written = (nfs.Writer().array([7, 8], lambda w, n: w.u32(n)).optional(None, lambda w, v: w.u32(v))
               .optional(9, lambda w, v: w.u32(v)).raw(b"abcd").opaque(b"abcd").bytes())
    assert written == bytes.fromhex("00000002 00000007 00000008 00000000 00000001 00000009"
                                    " 61626364 00000004 61626364")
    reader = nfs.Reader(written)
    assert reader.array(lambda r: r.u32()) == [7, 8]
    assert reader.optional(lambda r: r.u32()) is None and reader.optional(lambda r: r.u32()) == 9
    assert reader._take(4) == b"abcd" and reader.opaque() == b"abcd"   # the fixed four, then the length-prefixed four
    with pytest.raises(nfs.RpcError):
        nfs.Reader(bytes.fromhex("00000010") + b"abc").opaque()      # says 16 bytes, holds 3
    assert nfs.filetime(0) == 11644473600 * 10_000_000  # 1970, as SMB's clock counts it


def test_the_whole_first_call_byte_for_byte():
    """An AUTH_SYS call as RFC 5531 writes it: xid, CALL, RPC version 2, program, version,
    procedure, the credential (its flavor, then its body's length, then its body), the verifier
    (AUTH_NULL, empty), the arguments."""
    rpc = nfs.Rpc(HOST, MOUNTD_PORT, uid=1000, gid=1001, gids=[7, 8], machine="corvus", timeout=5)
    sent: list[bytes] = []

    class Conn:
        def sendall(self, data: bytes) -> None:
            sent.append(data)

        def recv(self, count: int) -> bytes:
            return b""                                   # the server says nothing: the call ends there

        def close(self) -> None:
            pass

    rpc.sock = Conn()
    stamp = 0x6B1D0346

    def clock():
        return stamp

    real_clock, nfs.time.time = nfs.time.time, clock
    try:
        with pytest.raises(nfs.RpcError, match="the server closed the connection"):
            rpc.call(nfs.PROGRAM_MOUNT, 3, nfs.MOUNTPROC3_MNT, nfs.Writer().string("/Users").bytes())
    finally:
        nfs.time.time = real_clock
    record = sent[0]
    assert record[:4] == bytes.fromhex("80000058")     # one record, marked last, 88 bytes
    body = record[4:]
    xid = int.from_bytes(body[:4], "big")                # any number: it is what the reply must carry back
    assert body[4:24] == struct.pack(">5I", 0, 2, 100005, 3, 1)   # CALL, RPC 2, mount, version 3, MNT
    assert 0 < xid < 2 ** 31
    # AUTH_SYS, its body's 36 bytes (stamp, the machine name padded to 8, uid, gid, two gids)
    assert body[24:] == (struct.pack(">I", 1) + struct.pack(">I", 0x24) + struct.pack(">I", stamp)
                         + struct.pack(">I", 6) + b"corvus\x00\x00"
                         + struct.pack(">4I", 1000, 1001, 2, 7) + struct.pack(">I", 8)
                         + struct.pack(">II", 0, 0)               # the verifier: AUTH_NULL, nothing in it
                         + struct.pack(">I", 6) + b"/Users\x00\x00")   # the arguments: the path
    assert len(body) == 88


def test_the_procedure_numbers_are_the_protocols_and_13_is_not_lookup():
    """LOOKUP and RMDIR take the same arguments. Had the client LOOKUP at 13 it would have asked
    every directory it looked for to be removed; it did not reach a lookup on that version."""
    assert (nfs.NFSPROC3_LOOKUP, nfs.NFSPROC3_READ, nfs.NFSPROC3_READDIR, nfs.NFSPROC3_READDIRPLUS) == (3, 6, 16, 17)
    assert 13 not in (nfs.NFSPROC3_LOOKUP, nfs.NFSPROC3_READ, nfs.NFSPROC3_READDIR, nfs.NFSPROC3_READDIRPLUS)
    assert (nfs.PROGRAM_RPCBIND, nfs.PROGRAM_MOUNT, nfs.PROGRAM_NFS, nfs.IPPROTO_TCP) == (100000, 100005, 100003, 6)
    assert (nfs.MOUNTPROC3_MNT, nfs.MOUNTPROC3_UMNT, nfs.MOUNTPROC3_EXPORTS) == (1, 3, 5)
    # rpcbind's procedure 3 under its two names: GETADDR from version 3 on, GETPORT on version 2
    assert (nfs.RPCBPROC_GETADDR, nfs.PMAPPROC_GETPORT, nfs.VERSION_RPCBIND, nfs.VERSION_PMAP) == (3, 3, 3, 2)
    assert nfs.AUTH_SYS == 1 and nfs.AUTH_NULL == 0 and nfs.USUAL_PORTS == {100003: 2049, 100005: 20048}


# -- the server held in memory ---------------------------------------------------------------------------


def u32(data: bytes, at: int) -> tuple[int, int]:
    return struct.unpack(">I", data[at:at + 4])[0], at + 4


def opaque(data: bytes, at: int) -> tuple[bytes, int]:
    size, at = u32(data, at)
    return data[at:at + size], at + size + (-size % 4)


class Server:
    """Exports a tree: path -> [is_dir, data, uid, gid, mode, mtime]. `deny` holds the paths a
    uid may not read; `deny_mount` the exports the mount daemon refuses; `auth_too_weak` a server
    that wants another flavor than AUTH_SYS; `no_mapper` one whose port 111 is closed.

    `mapper` is what answers on 111, as the real ones do (libtirpc's rpcbind is what the lab's
    big-file server runs): "both" takes GETADDR on version 3 and GETPORT on version 2, and refuses
    anything else as garbage arguments; "v2" has version 2 only, and answers a call to version 3
    with the mismatch that says so; "silent" takes no call at all (garbage arguments, whatever the
    shape). The first stand-in here answered version 2's request on version 3, because it was
    written from the client's own misreading of RFC 1833, and so never showed it."""

    def __init__(self, exports=("srv/public", "srv/users"), deny=(), deny_mount=(), auth_too_weak=False,
                 no_mapper=False, no_usual_ports=False, mapper="both"):
        self.tree: dict[str, list] = {}
        self.exports, self.deny, self.deny_mount = list(exports), set(deny), set(deny_mount)
        self.auth_too_weak, self.no_mapper, self.no_usual_ports = auth_too_weak, no_mapper, no_usual_ports
        assert mapper in ("both", "v2", "silent")
        self.mapper = mapper
        self.handles: dict[bytes, str] = {}
        self.mounted: list[str] = []
        self.calls: list[tuple[int, int, dict]] = []

    def add(self, path: str, data: bytes = b"", is_dir: bool = False, uid: int = 0, gid: int = 0,
            mode: int = 0o644, mtime: int = 1_700_000_000) -> "Server":
        self.tree[path] = [is_dir, data, uid, gid, mode, mtime]
        return self

    def children(self, path: str) -> list[str]:
        below = [p for p in self.tree if p.startswith(path + "/")]
        return sorted({p[len(path) + 1:].split("/")[0] for p in below})

    def handle(self, path: str) -> bytes:
        for known, name in self.handles.items():
            if name == path:
                return known
        handle = struct.pack(">I", len(self.handles) + 1) + b"HNDL"
        self.handles[handle] = path
        return handle

    def attrs(self, path: str) -> bytes:
        is_dir, data, uid, gid, mode, mtime = self.tree[path]
        stamp = struct.pack(">II", mtime, 5)
        return struct.pack(">5I", nfs.NF3DIR if is_dir else nfs.NF3REG, 0o40755 if is_dir else mode, 1, uid, gid) \
            + struct.pack(">QQ", len(data), len(data)) + struct.pack(">II", 0, 0) \
            + struct.pack(">QQ", 7, len(path)) + stamp * 3

    def reply(self, port: int, call: bytes) -> bytes:
        xid, at = u32(call, 0)
        kind, at = u32(call, at)
        assert kind == 0
        rpc_version, at = u32(call, at)
        assert rpc_version == 2
        program, at = u32(call, at)
        version, at = u32(call, at)
        procedure, at = u32(call, at)
        flavor, at = u32(call, at)
        body, at = opaque(call, at)
        verf_flavor, at = u32(call, at)
        verf_body, at = opaque(call, at)
        assert verf_flavor == 0 and verf_body == b""
        seen: dict = {"args": call[at:]}
        if flavor == nfs.AUTH_SYS:
            _, b = u32(body, 0)
            machine, b = opaque(body, b)
            uid, b = u32(body, b)
            gid, b = u32(body, b)
            count, b = u32(body, b)
            seen.update(machine=machine.decode(), uid=uid, gid=gid, gids=[u32(body, b + 4 * n)[0] for n in range(count)])
            assert b + 4 * count == len(body)
        self.calls.append((program, procedure, seen))
        if port == 111:                                  # the mapper is asked for a daemon's port
            accepted = struct.pack(">5I", xid, 1, 0, 0, 0)   # xid, a reply, accepted, a verifier with nothing in it
            if program != nfs.PROGRAM_RPCBIND or procedure != nfs.RPCBPROC_GETADDR:
                state = 3                                # no such procedure: what the whitelist keeps the client from asking
            elif self.mapper == "silent":
                state = 4                                # garbage arguments: the mapper will not take the call
            elif self.mapper == "v2" and version == nfs.VERSION_RPCBIND:
                return self.mark(accepted + struct.pack(">3I", 2, 2, 2))   # the mismatch: version 2 only
            elif version not in (nfs.VERSION_RPCBIND, nfs.VERSION_PMAP):
                return self.mark(accepted + struct.pack(">3I", 2, 2, 3))
            else:
                state = 0
            if state:
                return self.mark(accepted + struct.pack(">I", state))
            try:
                results = self.results(program, version, procedure, seen["args"])
            except (struct.error, AssertionError, IndexError):
                # not a request of the shape the mapper reads: refused as garbage arguments, as a
                # real one refuses one (the first version of this stand-in answered it)
                return self.mark(accepted + struct.pack(">I", 4))
            return self.mark(accepted + struct.pack(">I", 0) + results)
        assert port == self.port(program), "a program was called on a port that is not its own"
        if self.auth_too_weak:
            # denied: REPLY, rejected, auth_error, AUTH_TOOWEAK
            return self.mark(struct.pack(">5I", xid, 1, 1, 1, 5))
        # accepted: REPLY, accepted, the verifier (AUTH_NULL, nothing in it), success, then the results
        return self.mark(struct.pack(">6I", xid, 1, 0, 0, 0, 0) + self.results(program, version, procedure, seen["args"]))

    def port(self, program: int) -> int:
        if self.no_usual_ports or program == nfs.PROGRAM_RPCBIND:
            return {nfs.PROGRAM_RPCBIND: 111}.get(program, 0)
        return {nfs.PROGRAM_MOUNT: MOUNTD_PORT, nfs.PROGRAM_NFS: NFSD_PORT}[program]

    def results(self, program: int, version: int, procedure: int, args: bytes) -> bytes:
        if program == nfs.PROGRAM_RPCBIND:
            want, at = u32(args, 0)                       # the program, first on both versions
            vers, at = u32(args, at)
            assert vers == 3
            if version == nfs.VERSION_PMAP:               # GETPORT: a mapping of four numbers, and the port back
                proto, at = u32(args, at)
                assert (proto, u32(args, at)[0], at + 4) == (nfs.IPPROTO_TCP, 0, len(args))
                return struct.pack(">I", self.port(want))
            assert version == nfs.VERSION_RPCBIND        # GETADDR: an rpcb, and a universal address back
            netid, at = opaque(args, at)
            address, at = opaque(args, at)
            owner, at = opaque(args, at)
            assert (netid, at) == (b"tcp", len(args))    # as a real rpcbind reads it: any other shape is garbage
            assert address == b"" and owner == b""
            port = self.port(want)
            universal = ("0.0.0.0.%d.%d" % (port >> 8, port & 255)).encode() if port else b""
            # an XDR string: its length in bytes (the terminator is not counted), then zero padding to four
            return struct.pack(">I", len(universal)) + universal + b"\0" * (-len(universal) % 4)
        assert version == 3
        if program == nfs.PROGRAM_MOUNT:
            return self.mount(procedure, args)
        return self.nfs(procedure, args)

    def mount(self, procedure: int, args: bytes) -> bytes:
        if procedure == nfs.MOUNTPROC3_EXPORTS:
            out = b""
            for name in self.exports:
                out += struct.pack(">I", 1) + struct.pack(">I", len(name) + 1) + b"/" + name.encode()
                out += b"\0" * (-(len(name) + 1) % 4)
                out += struct.pack(">I", 0)             # no groups
            return out + struct.pack(">I", 0)
        directory, _ = opaque(args, 0)
        directory = directory.decode()
        if procedure == nfs.MOUNTPROC3_UMNT:
            self.mounted.remove(directory)
            return b""
        name = directory.lstrip("/")
        if name in self.deny_mount:
            return struct.pack(">I", 13)                # MNT3ERR_ACCES
        if name not in self.exports:
            return struct.pack(">I", 2)                 # MNT3ERR_NOENT
        self.mounted.append(directory)
        handle = self.handle(name)
        return struct.pack(">I", 0) + struct.pack(">I", len(handle)) + handle + struct.pack(">II", 1, 1)

    def nfs(self, procedure: int, args: bytes) -> bytes:
        handle, at = opaque(args, 0)
        path = self.handles[handle]
        if procedure == nfs.NFSPROC3_LOOKUP:
            name, _ = opaque(args, at)
            name = name.decode()
            if name not in self.children(path):
                return struct.pack(">I", 2)             # NFS3ERR_NOENT
            target = self.handle(path + "/" + name)
            return struct.pack(">I", 0) + struct.pack(">I", len(target)) + target \
                + struct.pack(">I", 1) + self.attrs(path + "/" + name) + struct.pack(">I", 0)
        if procedure == nfs.NFSPROC3_READDIRPLUS:
            if path in self.deny:                          # a directory this uid may not list
                return struct.pack(">I", 13)
            at += 8 + 8 + 4 + 4                          # cookie, the fixed verifier, dircount, maxcount
            out = struct.pack(">II", 0, 0) + b"VERF" + bytes(4)   # status, no directory attributes, verifier
            names = self.children(path)
            # entryplus3: fileid, name, cookie, the attributes, no handle, and whether another
            # entry follows -- the list itself behind a flag saying whether there is a first one
            out += struct.pack(">I", int(bool(names))) + b"".join(
                struct.pack(">Q", len(path + name)) + struct.pack(">I", len(name)) + name.encode()
                + b"\0" * (-len(name) % 4) + struct.pack(">Q", 100 + number) + struct.pack(">I", 1)
                + self.attrs(path + "/" + name) + struct.pack(">II", 0, int(number < len(names) - 1))
                for number, name in enumerate(names))
            return out + struct.pack(">I", 1)            # the end of the directory
        assert procedure == nfs.NFSPROC3_READ
        offset = struct.unpack(">Q", args[at:at + 8])[0]
        count = u32(args, at + 8)[0]
        if path in self.deny:
            return struct.pack(">I", 13)                # NFS3ERR_ACCES
        data = self.tree[path][1][offset:offset + count]
        whole = offset + len(data) >= len(self.tree[path][1])
        return struct.pack(">I", 0) + struct.pack(">I", 0) + struct.pack(">II", len(data), int(whole)) \
            + struct.pack(">I", len(data)) + data + b"\0" * (-len(data) % 4)

    @staticmethod
    def mark(body: bytes) -> bytes:
        return b"\x80" + len(body).to_bytes(3, "big") + body


class StandInSocket:
    """What nfsv3.connect_socket returns here: every record sent is answered at once."""

    made: list["StandInSocket"] = []
    may_bind = True

    def __init__(self, server: Server, port: int, privileged: bool) -> None:
        self.server, self.port, self.privileged = server, port, privileged
        self.inbox = b""
        self.source = 1023 - len(StandInSocket.made) if privileged else 40000
        StandInSocket.made.append(self)

    def settimeout(self, seconds: float) -> None:
        pass

    def sendall(self, data: bytes) -> None:
        assert data[0] & 0x80 and len(data) == 4 + int.from_bytes(data[1:4], "big"), "one whole record, marked last"
        try:
            self.inbox += self.server.reply(self.port, data[4:])
        except AssertionError as exc:
            raise ConnectionRefusedError(111, "the stand-in refused the call: %s" % exc) from exc

    def recv(self, count: int) -> bytes:
        piece, self.inbox = self.inbox[:count], self.inbox[count:]
        if not piece:
            raise ConnectionResetError(104, "the stand-in closed the connection")
        return piece

    def close(self) -> None:
        self.inbox = b""


@pytest.fixture
def online(monkeypatch):
    """No socket leaves these tests: every connection nfsv3 makes goes to a server named here."""
    servers: dict[str, Server] = {}

    def connect(host, port, timeout, privileged=False):
        if host not in servers:
            raise AssertionError("a host no test named was asked for a connection")
        if privileged and not StandInSocket.may_bind:
            raise PermissionError(13, "Permission denied")
        if (port == 111 and servers[host].no_mapper) or (port != 111 and servers[host].no_usual_ports):
            raise ConnectionRefusedError(111, "Connection refused")
        return StandInSocket(servers[host], port, privileged)

    monkeypatch.setattr(nfs, "connect_socket", connect)
    monkeypatch.setattr(StandInSocket, "made", [])

    def serve(host: str, server: Server) -> list[StandInSocket]:
        servers[host] = server
        return StandInSocket.made

    return serve


def lab_server(**options) -> Server:
    """A few of the lab's files, under two exports (lab/snaffle/EXPECTED.md)."""
    server = Server(**options)
    server.add("srv/public", is_dir=True)
    server.add("srv/public/readme.txt", b"a readme with nothing in it\n")
    server.add("srv/public/web.config", b'connectionString="Server=dc01;User Id=sa;Password=Sql-Pass-9;"\n')
    server.add("srv/public/vault.kdbx", b"k" * 300)
    server.add("srv/public/big.vmdk", b"\0" * (10 * 1024 * 1024 + 1))
    server.add("srv/users", is_dir=True)
    server.add("srv/users/admin", is_dir=True)
    server.add("srv/users/admin/vnc.ini", b"[connection]\npassword = Vnc-Pass-3\n")
    server.add("srv/users/admin/locked.kdbx", b"k" * 10, uid=1000)
    return server


def session(options=None) -> nfs.Host:
    return nfs.Host(HOST, {"uid": 0, "gid": 0, "gids": [], "privport": False, **(options or {})}, sc.Entry)


# -- the calls ------------------------------------------------------------------------------------------


def test_the_first_calls_are_to_the_port_mapper_and_then_to_each_daemon_on_its_port(online):
    serve = online
    server = lab_server()
    sockets = serve(HOST, server)
    host = session()
    host.connect()
    assert [s.port for s in sockets] == [111, 111, MOUNTD_PORT, NFSD_PORT]
    # the NFS daemon's port, then the mount daemon's: asked of the mapper over the wire
    asked = [struct.unpack(">I", seen["args"][:4])[0] for _, _, seen in server.calls]
    assert asked == [nfs.PROGRAM_NFS, nfs.PROGRAM_MOUNT]
    host.close()
    assert server.mounted == []                            # nothing left mounted


def test_the_exports_what_a_share_that_is_not_there_answers_and_what_a_denied_one_does(online):
    serve = online
    server = lab_server()
    serve(HOST, server)
    host = session()
    host.connect()
    assert host.list_shares() == [("/srv/public", ""), ("/srv/users", "")]
    assert host.root("/srv/public") == HOST + ":/srv/public"
    assert host.share_exists("/srv/public") is True
    assert host.share_exists("/srv/nothing") is False          # MNT3ERR_NOENT
    server.deny_mount.add("srv/users")
    assert host.share_exists("/srv/users") == (
        "cannot be listed: mount error: status 13 "
        "(MNT3ERR_ACCES: the server does not export that to this client)")


def test_a_directory_is_listed_with_sizes_and_times_and_a_file_is_read_within_the_limit(online):
    serve = online
    server = lab_server()
    serve(HOST, server)
    host = session()
    host.connect()
    found = host.list_dir("/srv/public", "")
    assert sorted((e.name, e.is_dir, e.size, e.attributes) for e in found) == [
        ("big.vmdk", False, 10 * 1024 ** 2 + 1, 0), ("readme.txt", False, 28, 0),
        ("vault.kdbx", False, 300, 0), ("web.config", False, 63, 0)]
    assert all(sc.filetime(e.mtime).startswith("2023-11-14") for e in found)     # Unix seconds, as SMB's clock
    assert host.read("/srv/public", "web.config", 1000) == b'connectionString="Server=dc01;User Id=sa;Password=Sql-Pass-9;"\n'
    assert host.read("/srv/public", "web.config", 63) == b'connectionString="Server=dc01;User Id=sa;Password=Sql-Pass-9;"\n'
    assert host.read("/srv/public", "web.config", 62) is None      # one byte past the limit: nothing kept
    assert host.read("/srv/public", "big.vmdk", 10 * 1024 ** 2) is None
    assert host.read("/srv/public", "big.vmdk", 10 * 1024 ** 2 + 1) == b"\0" * (10 * 1024 ** 2 + 1)
    admin = host.list_dir("/srv/users", "admin")
    assert [(e.name, e.size, e.attributes) for e in admin] == [("locked.kdbx", 10, 0), ("vnc.ini", 35, 0)]
    entry = host.entry("/srv/users", "admin" + chr(92) + "vnc.ini")
    assert (entry.name, entry.size, entry.is_dir) == ("vnc.ini", 35, False)
    host.can_read("/srv/users", "admin" + chr(92) + "vnc.ini")      # opened: a byte of it asked for
    with pytest.raises(nfs.RpcError, match="status 2 "):
        host.entry("/srv/users", "admin" + chr(92) + "nowhere.ini")


def test_what_a_server_refuses_is_said_in_the_protocols_own_words(online):
    serve = online
    server = lab_server(deny=("srv/users/admin/locked.kdbx",))
    serve(HOST, server)
    host = session()
    host.connect()
    with pytest.raises(nfs.RpcError, match=r"NFS error: status 2 \(NFS3ERR_NOENT: no such file or directory\)"):
        host.list_dir("/srv/users", "nowhere")
    for call in (lambda: host.read("/srv/users", "admin" + chr(92) + "locked.kdbx", 100),
                 lambda: host.can_read("/srv/users", "admin" + chr(92) + "locked.kdbx")):
        with pytest.raises(nfs.RpcError, match=r"NFS error: status 13 \(NFS3ERR_ACCES: permission denied\)"):
            call()
    host.close()
    # a server that wants another authentication than AUTH_SYS
    plain = {"uid": 0, "gid": 0, "gids": [], "privport": False}
    serve("10.0.0.6", Server(exports=("srv/public",), auth_too_weak=True))
    strict = nfs.Host("10.0.0.6", plain, sc.Entry)
    strict.connect()                                      # the mapper takes AUTH_SYS; the daemons do not
    with pytest.raises(nfs.RpcError, match="RPC auth error: AUTH_TOOWEAK: the server wants a stronger authentication"):
        strict.list_shares()
    # a host whose port mapper is closed: the daemons' usual ports, which is the lab's own case
    serve("10.0.0.7", Server(exports=("srv/public",), no_mapper=True))
    quiet = nfs.Host("10.0.0.7", plain, sc.Entry)
    quiet.connect()
    assert quiet.list_shares() == [("/srv/public", "")]
    # ... and when they are not there either, that is said, and nothing else is tried
    serve("10.0.0.8", Server(exports=("srv/public",), no_mapper=True, no_usual_ports=True))
    with pytest.raises(nfs.Unreachable, match="port 111 did not answer .* and the NFS daemon was not on its usual port 2049"):
        nfs.Host("10.0.0.8", plain, sc.Entry).connect()
    # a program the mapper has registered on no port
    closed = Server(exports=("srv/public",))
    closed.port = lambda program: 0 if program == nfs.PROGRAM_MOUNT else {
        nfs.PROGRAM_RPCBIND: 111, nfs.PROGRAM_NFS: NFSD_PORT}[program]
    serve("10.0.0.10", closed)
    with pytest.raises(nfs.RpcError, match="no mount daemon registered over TCP .program 100005 version 3"):
        nfs.Host("10.0.0.10", plain, sc.Entry).connect()


def test_the_credential_asserted_is_the_one_the_plan_gave_and_the_port_is_a_privileged_one(online):
    serve = online
    server = lab_server()
    sockets = serve(HOST, server)
    host = session({"uid": 1000, "gid": 1001, "gids": [7, 8], "privport": True})
    host.connect()
    host.list_shares()
    asked = [seen for program, _, seen in server.calls if program == nfs.PROGRAM_MOUNT]
    assert asked and all(seen["uid"] == 1000 and seen["gid"] == 1001 and seen["gids"] == [7, 8] for seen in asked)
    assert asked[0]["machine"] == "corvus" and all(s.source < 1024 for s in sockets)
    host.close()


def test_a_privileged_source_port_that_cannot_be_bound_is_said_to_be_that(online, monkeypatch):
    serve = online
    serve(HOST, lab_server())
    class Refusing:
        def __init__(self, *args) -> None:
            pass

        def bind(self, where) -> None:
            raise PermissionError(13, "Permission denied")

        def close(self) -> None:
            pass

    monkeypatch.setattr(nfs.socket, "socket", Refusing)
    with pytest.raises(nfs.RpcError, match="no source port under 1024 could be bound.*CAP_NET_BIND_SERVICE.*nfs_privport"):
        nfs.free_privileged_port()
    # and the port itself: the first one going down from 1023 that binds
    class Counting(Refusing):
        bound = None

        def bind(self, where) -> None:
            if where[1] < 1021:
                raise OSError(98, "Address already in use")
            Counting.bound = where[1]

    monkeypatch.setattr(nfs.socket, "socket", Counting)
    assert nfs.free_privileged_port()[1] == 1023
    Counting.taken = True

    class Lower(Refusing):
        def bind(self, where) -> None:
            if where[1] != 1021:
                raise OSError(98, "Address already in use")

    monkeypatch.setattr(nfs.socket, "socket", Lower)
    assert nfs.free_privileged_port()[1] == 1021


# -- what the client may send ----------------------------------------------------------------------------


WRITE_CLASS = [("NULL", 0), ("SETATTR", 2), ("ACCESS", 4), ("READLINK", 5), ("WRITE", 7), ("CREATE", 8),
               ("MKDIR", 9), ("SYMLINK", 10), ("MKNOD", 11), ("REMOVE", 12), ("RMDIR", 13), ("RENAME", 14),
               ("LINK", 15), ("FSSTAT", 18), ("FSINFO", 19), ("PATHCONF", 20), ("COMMIT", 21)]


def test_the_client_refuses_every_nfs_call_but_the_five_it_makes_before_a_byte_is_written(online):
    serve = online
    serve(HOST, lab_server())
    host = session()
    host.connect()
    rpc = host.nfsd
    sent: list[bytes] = []
    rpc._send = sent.append                      # nothing leaves: what would be sent is only noted
    rpc.connect = lambda: pytest.fail("a socket was opened for a call that should have been refused")
    # every NFSv3 procedure that is not one of the five, named: the write class among them
    allowed = nfs.ALLOWED[nfs.PROGRAM_NFS][3]
    assert {name for name, number in WRITE_CLASS if number in allowed} == set()
    assert allowed == {1, 3, 6, 16, 17}          # GETATTR, LOOKUP, READ, READDIR, READDIRPLUS (RFC 1813, 3.2)
    for name, procedure in WRITE_CLASS:
        with pytest.raises(nfs.Refused, match="it reads, and nothing else"):
            rpc.call(nfs.PROGRAM_NFS, 3, procedure, b"")
    # another version of the NFS program, the lock manager and the status monitor (their own
    # programs): refused the same way
    for program, version, procedure in ((nfs.PROGRAM_NFS, 2, 1), (nfs.PROGRAM_NFS, 4, 1), (nfs.PROGRAM_NFS, 4, 64),
                                        (100021, 4, 1), (100024, 1, 1), (100021, 1, 0)):
        with pytest.raises(nfs.Refused):
            rpc.call(program, version, procedure, b"")
    assert sent == []


def test_the_client_refuses_every_mount_call_but_the_three_it_makes_before_a_byte_is_written(online):
    serve = online
    serve(HOST, lab_server())
    host = session()
    host.connect()
    rpc = host.mountd
    sent: list[bytes] = []
    rpc._send = sent.append
    rpc.connect = lambda: pytest.fail("a socket was opened for a call that should have been refused")
    # mount v3: NULL 0, MNT 1, DUMP 2, UMNT 3, UMNTALL 4, EXPORTS 5, DIRPATH 6
    assert nfs.ALLOWED[nfs.PROGRAM_MOUNT] == {3: {1, 3, 5}}
    for procedure in (0, 2, 4, 6):
        with pytest.raises(nfs.Refused, match="program 100005"):
            rpc.call(nfs.PROGRAM_MOUNT, 3, procedure, b"")
    for version in (1, 2):                       # the older mount protocols
        with pytest.raises(nfs.Refused):
            rpc.call(nfs.PROGRAM_MOUNT, version, 1, b"")
    assert sent == []
    # the list is about which calls exist, keyed by program: the number 1 is MNT on the mount
    # program and GETATTR on the NFS program, and each is refused where it is not in the list
    assert nfs.ALLOWED[nfs.PROGRAM_MOUNT][3] == {1, 3, 5} and nfs.ALLOWED[nfs.PROGRAM_NFS][3] == {1, 3, 6, 16, 17}


def test_the_client_refuses_every_port_mapper_call_but_getport_before_a_byte_is_written(online):
    serve = online
    serve(HOST, lab_server())
    session().connect()
    rpc = nfs.Rpc(HOST, 111)                     # no socket yet: a refused call must not open one
    sent: list[bytes] = []
    rpc._send = sent.append
    rpc.connect = lambda: pytest.fail("a socket was opened for a call that should have been refused")
    # rpcbind v2: NULL 0, SET 1, UNSET 2, GETPORT 3, DUMP 4, CALLIT 5; v3 and v4: NULL 0, SET 1,
    # UNSET 2, GETADDR 3, DUMP 4, CALLIT 5, GETTIME 6, then v4's own
    assert nfs.ALLOWED[nfs.PROGRAM_RPCBIND] == {3: {3}, 2: {3}}
    for version in (2, 3, 4):
        for procedure in (0, 1, 2, 4, 5, 6, 7, 8):
            with pytest.raises(nfs.Refused, match="it reads, and nothing else"):
                rpc.call(nfs.PROGRAM_RPCBIND, version, procedure, b"")
    with pytest.raises(nfs.Refused):
        rpc.call(nfs.PROGRAM_RPCBIND, 4, 3, b"")  # version 4 is not in the list either
    assert sent == [] and rpc.sock is None
    # a program that is none of the three
    with pytest.raises(nfs.Refused):
        rpc.call(100021, 4, 1, b"")
    assert sent == []

def test_the_port_is_asked_of_rpcbind_the_way_a_real_one_is_asked_and_a_port_is_read_from_its_address(online):
    serve = online
    server = lab_server()
    serve(HOST, server)
    session().connect()
    # the first calls: rpcbind version 3, procedure 3 (GETADDR), once for each daemon, with an rpcb
    # -- the program, the version, the netid "tcp", and two strings left empty -- and nothing else
    asked = [seen["args"] for program, _, seen in server.calls if program == nfs.PROGRAM_RPCBIND]
    assert len(asked) == 2
    for args, program in zip(asked, (nfs.PROGRAM_NFS, nfs.PROGRAM_MOUNT)):
        want, at = u32(args, 0)
        version, at = u32(args, at)
        netid, at = opaque(args, at)
        address, at = opaque(args, at)
        owner, at = opaque(args, at)
        assert (want, version, netid, address, owner, at) == (program, 3, b"tcp", b"", b"", len(args))
    # the first version sent version 2's mapping there, and a real rpcbind refuses that as garbage
    # arguments: the stand-in does too now, so it can never pass again
    rpc = nfs.Rpc(HOST, 111)
    rpc.connect()
    mapping = struct.pack(">4I", nfs.PROGRAM_NFS, 3, nfs.IPPROTO_TCP, 0)
    with pytest.raises(nfs.RpcError, match="could not take the call .accept state 4") as refused:
        rpc.call(nfs.PROGRAM_RPCBIND, 3, 3, mapping)
    assert refused.value.accept == 4
    rpc.close()
    # a universal address's port is its last two numbers; a string that names none gives no port
    assert nfs.port_in("0.0.0.0.8.1") == 2049 and nfs.port_in("::1.4.225") == 1249 and nfs.port_in("127.0.0.1.1.2") == 258
    assert nfs.port_in("") == 0 and nfs.port_in("tcp") == 0 and nfs.port_in("1.2.x.y") == 0


def test_a_port_mapper_of_version_2_only_is_asked_its_own_way_and_one_that_will_not_answer_is_stepped_over(online):
    serve = online
    plain = {"uid": 0, "gid": 0, "gids": [], "privport": False}
    # version 2 only: the call to version 3 comes back as a mismatch, and the mapping is asked on version 2
    older = lab_server(mapper="v2")
    sockets = serve("10.0.0.21", older)
    host = nfs.Host("10.0.0.21", plain, sc.Entry)
    host.connect()
    assert host.list_shares() == [("/srv/public", ""), ("/srv/users", "")]
    asked = [(version, seen["args"]) for _, version, seen in older.calls][:4]
    assert [struct.unpack(">I", args[:4])[0] for _, args in asked] == [
        nfs.PROGRAM_NFS, nfs.PROGRAM_NFS, nfs.PROGRAM_MOUNT, nfs.PROGRAM_MOUNT]
    assert [len(args) for _, args in asked] == [24, 16, 24, 16]      # the rpcb (with its three strings), then the mapping of four numbers
    assert [s.port for s in sockets] == [111, 111, MOUNTD_PORT, NFSD_PORT]   # the two lookups, then the two daemons
    host.close()
    # a mapper that will not take the call at all: the daemons' usual ports, as when 111 is closed
    silent = lab_server(mapper="silent")
    sockets = serve("10.0.0.22", silent)                 # the fixture's one list of every socket made
    made = len(sockets)
    host = nfs.Host("10.0.0.22", plain, sc.Entry)
    host.connect()
    assert host.list_shares() == [("/srv/public", ""), ("/srv/users", "")]
    # the mapper was asked, and gave nothing to go on: what was connected to afterwards is only the
    # daemons' usual ports (Host.connect's own probing, tested where that is)
    assert {s.port for s in sockets[made:]} == {111, MOUNTD_PORT, NFSD_PORT}
    host.close()
    # ... and when they are not listening either, that is said with what the mapper answered
    serve("10.0.0.23", lab_server(mapper="silent", no_usual_ports=True))
    with pytest.raises(nfs.Unreachable, match="port 111 answered, but gave no port for the NFS daemon .*accept state 4.*, "
                                             "and it was not on its usual port 2049 either"):
        nfs.Host("10.0.0.23", plain, sc.Entry).connect()
    # a mapper that has the daemon on no TCP port still says that, and nothing else is tried
    empty = lab_server()
    empty.port = lambda program: 0 if program == nfs.PROGRAM_NFS else {
        nfs.PROGRAM_RPCBIND: 111, nfs.PROGRAM_MOUNT: MOUNTD_PORT}[program]
    serve("10.0.0.25", empty)
    with pytest.raises(nfs.RpcError, match="no NFS daemon registered over TCP .program 100003 version 3"):
        nfs.Host("10.0.0.25", plain, sc.Entry).connect()


def test_the_whitelist_is_the_whole_list_and_has_nothing_that_writes_in_it():
    assert nfs.ALLOWED == {
        100000: {3: {3}, 2: {3}},
        100005: {3: {1, 3, 5}},
        100003: {3: {1, 3, 6, 16, 17}},
    }
    everything = {procedure for versions in nfs.ALLOWED.values() for procedures in versions.values()
                  for procedure in procedures}
    # SETATTR 2, WRITE 7, CREATE 8, MKDIR 9, SYMLINK 10, MKNOD 11, REMOVE 12, RMDIR 13, RENAME 14,
    # LINK 15: NFSv3's; and the mount protocol's UMNTALL (4), which unmounts everything
    assert everything == {1, 3, 5, 6, 16, 17}
    assert everything.isdisjoint({2, 4, 7, 8, 9, 10, 11, 12, 13, 14, 15})   # (RMDIR's 13 among them)


def test_a_file_is_handed_to_a_sink_a_chunk_at_a_time_and_its_size_returned(monkeypatch):
    # for a file too large to be held (a pulled file, a kept one): nothing is held here beyond
    # one chunk, and the server's refusal comes out of the first read
    host = nfs.Host("10.0.0.6", {"uid": 0, "gid": 0, "gids": [], "privport": False}, sc.Entry)
    monkeypatch.setattr(host, "_file", lambda share, path: (b"a handle", None))
    body = bytes(range(256)) * (3 * 1024)              # 768 KiB: under one chunk
    asked: list = []

    def read(rpc, handle, offset, count):
        asked.append((offset, count))                # the handle is whatever _file gave: not kept here
        piece = body[offset:offset + count]
        return piece, offset + len(piece) >= len(body)

    monkeypatch.setattr(nfs, "read", read)
    got: list[bytes] = []
    assert host.stream("/srv/x", "f", got.append) == len(body) and b"".join(got) == body
    assert asked == [(0, nfs.READ_CHUNK)] and len(got) == 1
    # over several chunks: each asked for from where the last ended, until the server said the end
    big = bytes(range(256)) * (5 * 1024)               # 1.25 MiB: two chunks, the second short
    asked = []

    def read_big(rpc, handle, offset, count):
        asked.append((offset, count))
        piece = big[offset:offset + count]
        return piece, offset + len(piece) >= len(big)

    monkeypatch.setattr(nfs, "read", read_big)
    got = []
    assert host.stream("/srv/x", "f", got.append) == len(big) and got == [big[:nfs.READ_CHUNK], big[nfs.READ_CHUNK:]]
    assert asked == [(0, nfs.READ_CHUNK), (nfs.READ_CHUNK, nfs.READ_CHUNK)]
    # (the server says the end with the last chunk it has: it is not asked once more beyond it)
    # empty: one read says it is at its end, and the sink is not called
    monkeypatch.setattr(nfs, "read", lambda rpc, handle, offset, count: (b"", True))
    got = []
    assert host.stream("/srv/x", "empty", got.append) == 0 and got == []

    def refused(rpc, handle, offset, count):
        raise nfs.RpcError("nfs", "status 13 (NFS3ERR_ACCES)")

    monkeypatch.setattr(nfs, "read", refused)
    with pytest.raises(nfs.RpcError, match="NFS3ERR_ACCES"):
        host.stream("/srv/x", "locked", got.append)
    assert callable(host.read) and nfs.READ_CHUNK == 1 << 20
