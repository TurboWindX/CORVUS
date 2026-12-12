"""CORVUS's own NFSv3 client: what the share classifier needs of NFS, and nothing more.

WHY IT EXISTS. The share triage used to run pySnaffler, whose NFS support was a library with no
licence file (anfs), so nothing in it permits copying it into an image. This client is CORVUS's
own and was written from the protocols' documents, none of whose text it takes:
  * ONC RPC and XDR: RFC 5531 and, for the vocabulary, RFC 1057;
  * the port mapper (rpcbind): RFC 1833;
  * the mount protocol and NFS version 3: RFC 1813.
No library outside the standard library is used (struct, socket).

WHAT IT DOES, over TCP with record marking:
  * rpcbind GETADDR (version 3; GETPORT on a mapper of version 2 only), for the mount daemon's
    port (program 100005, version 3) and the NFS daemon's (100003, 3); when the port mapper
    cannot be reached, or will not answer, each daemon's usual
    port (2049, and 20048 where the server keeps it there), which is what a firewall that drops
    111 looks like;
  * MOUNT: EXPORTS (what the server exports), MNT (a directory's file handle), UMNT;
  * NFSv3: LOOKUP, READDIRPLUS, READ.
A file is opened for reading by reading one byte of it, as Snaffler opens it (File.OpenRead).
THE CALLS IT CAN MAKE are listed in ALLOWED and enforced where a call goes out: NFS's GETATTR,
LOOKUP, READ, READDIR and READDIRPLUS; the mount protocol's MNT, UMNT and EXPORTS; rpcbind's
GETADDR (version 3) and GETPORT (version 2), each procedure 3. Nothing that writes, creates,
removes or renames exists in this client, and a procedure
number outside that list is refused before a socket is opened.
Authentication is AUTH_SYS only: a stamp, a machine name, a uid, a gid and the further gids,
asserted and not proven (RPCSEC_GSS is not built). The uid and gid come from the plan
(tools/snaffle.py: `nfs_uid`, `nfs_gid`, `nfs_gids`, 0 and 0 by default, the usual case for an
export opened to everyone). The source port is under 1024 by default (`nfs_privport`), as many
servers require; binding one needs the right to (CAP_NET_BIND_SERVICE), and the client says so
when it cannot.

WHAT A SERVER SAYS is kept in the error text: the protocol's own status and its name
(NFS3ERR_ACCES, MNT3ERR_NOENT, an RPC auth_stat), so a refusal is read for what it is.

WHERE IT HAS RUN: against nfs-ganesha 4.3 (Debian's package, NFSv3 over TCP with SecType sys;
lab/snaffle/ganesha.sh) through lab/snaffle/check.sh -- both without a listening port mapper (the
main lab server, falling back to ports 2049 and 20048) and with a live rpcbind listening on TCP
port 111 (the big-file lab server, pulling 3 GiB via rpcbind v3 GETADDR) -- and on a stand-in
server in tests/test_nfsv3.py. Never against a Windows or a Linux kernel NFS server. What the
ganesha lab showed wrong, each now held by a test: the credential's flavor written inside its
body's length; the arguments left off every call; the listing's entries read in READDIR's order
instead of READDIRPLUS's; every time read as seconds, seconds, seconds; ACCESS taken for an answer
about reading; and rpcbind v2's four-int mapping sent to rpcbind v3's procedure 3 (GETADDR), which
a live rpcbind refused with accept state 4 (garbage arguments) until GETADDR with a universal
address reply (and v2 GETPORT fallback on PROG_MISMATCH) was implemented.
"""

from __future__ import annotations

import random
import socket
import struct
import time

PROGRAM_RPCBIND, PROGRAM_MOUNT, PROGRAM_NFS = 100000, 100005, 100003
VERSION_MOUNT, VERSION_NFS = 3, 3
IPPROTO_TCP = 6
AUTH_NULL, AUTH_SYS = 0, 1
# NFSv3 procedures (RFC 1813, 3.2) and the mount protocol's (Appendix I)
# (RFC 1813, 3.2: NULL 0, GETATTR 1, SETATTR 2, LOOKUP 3, ACCESS 4, READLINK 5, READ 6, WRITE 7,
#  CREATE 8, MKDIR 9, SYMLINK 10, MKNOD 11, REMOVE 12, RMDIR 13, RENAME 14, LINK 15, READDIR 16,
#  READDIRPLUS 17, FSSTAT 18, FSINFO 19, PATHCONF 20, COMMIT 21). Written out because the first
# version of this client had LOOKUP as 13 and READDIRPLUS as 16: 13 is RMDIR, whose arguments are
# shaped exactly like LOOKUP's, so every directory it looked up it would have asked to remove
# (2026-12-12; it never reached a lookup against the lab's server, which exports read-write).
NFSPROC3_GETATTR, NFSPROC3_LOOKUP, NFSPROC3_READ = 1, 3, 6
NFSPROC3_READDIR, NFSPROC3_READDIRPLUS = 16, 17
MOUNTPROC3_MNT, MOUNTPROC3_UMNT, MOUNTPROC3_EXPORTS = 1, 3, 5
# rpcbind's procedure 3 on each of its versions, under two names (RFC 1833): from version 3 on it
# is GETADDR, whose argument is an rpcb and whose reply a universal address; on version 2, the port
# mapper's, it is GETPORT, whose argument is a mapping and whose reply the port
RPCBPROC_GETADDR = PMAPPROC_GETPORT = 3
VERSION_RPCBIND, VERSION_PMAP = 3, 2
NETID_TCP = "tcp"
NF3REG, NF3DIR = 1, 2
FILETIME_EPOCH = 11644473600          # seconds between 1601 and 1970
# the status codes whose name an operator will want (RFC 1813, mount: Appendix I)
NFS_ERRORS = {
    1: "NFS3ERR_PERM: not owner", 2: "NFS3ERR_NOENT: no such file or directory",
    5: "NFS3ERR_IO: a hard error on the server", 13: "NFS3ERR_ACCES: permission denied",
    19: "NFS3ERR_NODEV: no such device", 20: "NFS3ERR_NOTDIR: a path component is not a directory",
    21: "NFS3ERR_ISDIR: it is a directory", 22: "NFS3ERR_INVAL: an invalid argument",
    27: "NFS3ERR_FBIG: the file is too large", 28: "NFS3ERR_NOSPC: the server is out of space",
    30: "NFS3ERR_ROFS: a read-only file system", 35: "NFS3ERR_STALE: a stale file handle",
    39: "NFS3ERR_BADHANDLE: a bad file handle", 70: "NFS3ERR_SERVERFAULT: a fault on the server",
    71: "NFS3ERR_BADTYPE: a bad type", 10008: "NFS3ERR_JUKEBOX: the server is retrieving it",
}
MOUNT_ERRORS = {
    1: "MNT3ERR_PERM: not owner", 2: "MNT3ERR_NOENT: no such export",
    5: "MNT3ERR_IO: a hard error on the server",
    13: "MNT3ERR_ACCES: the server does not export that to this client",
    20: "MNT3ERR_NOTDIR: not a directory", 22: "MNT3ERR_INVAL: an invalid argument",
}
# RPC auth_stat (RFC 5531, 8.2): what a server says of AUTH_SYS when it wants another flavor
AUTH_ERRORS = {
    1: "AUTH_BADCRED: the server does not take this credential", 2: "AUTH_REJECTEDCRED",
    3: "AUTH_BADVERF", 4: "AUTH_REJECTEDVERF", 5: "AUTH_TOOWEAK: the server wants a stronger authentication than AUTH_SYS",
    6: "AUTH_INVALIDRESP", 7: "AUTH_FAILED", 8: "AUTH_KERBG generic", 16: "AUTH_KERB_EXPIRED",
    17: "AUTH_TK_EXPIRED: a Kerberos ticket expired", 18: "AUTH_TK_NF: no Kerberos ticket",
    19: "AUTH_TK_BAD", 20: "AUTH_TK_BAD_INTEGR",
}
MAX_GIDS = 16
# where the two daemons listen when the port mapper cannot be asked (Linux's knfsd and nfs-ganesha
# both use 2049 and, when set, 20048): many a firewall passes 2049 and drops 111
USUAL_PORTS = {PROGRAM_NFS: 2049, PROGRAM_MOUNT: 20048}
DAEMON = {PROGRAM_NFS: "NFS daemon", PROGRAM_MOUNT: "mount daemon", PROGRAM_RPCBIND: "port mapper"}
# THE CALLS THIS CLIENT MAKES, and no others: enforced where a call goes out (Rpc.call), so that
# a wrong procedure number can never again be one edit away from reaching a server. NFSv3's
# WRITE is 7, SETATTR 2, CREATE 8, REMOVE 12, RMDIR 13, RENAME 14 (RFC 1813, 3.2); the mount
# protocol's UMNTALL is 4; none of them is here. A procedure not in its program's set raises
# Refused before a socket is opened.
ALLOWED = {
    PROGRAM_RPCBIND: {VERSION_RPCBIND: {RPCBPROC_GETADDR}, VERSION_PMAP: {PMAPPROC_GETPORT}},
    PROGRAM_MOUNT: {3: {MOUNTPROC3_MNT, MOUNTPROC3_UMNT, MOUNTPROC3_EXPORTS}},
    PROGRAM_NFS: {3: {NFSPROC3_GETATTR, NFSPROC3_LOOKUP, NFSPROC3_READ, NFSPROC3_READDIR, NFSPROC3_READDIRPLUS}},
}
MAX_HANDLE_CACHE = 512
READ_CHUNK = 1 << 20


# -- XDR (RFC 5531, section 14; the forms RFC 1813 uses) ----------------------------------------------


class Writer:
    def __init__(self) -> None:
        self.parts: list[bytes] = []

    def u32(self, number: int) -> "Writer":
        self.parts.append(struct.pack(">I", number & 0xFFFFFFFF))
        return self

    def u64(self, number: int) -> "Writer":
        self.parts.append(struct.pack(">Q", number))
        return self

    def opaque(self, data: bytes) -> "Writer":
        self.u32(len(data))
        self.parts.append(data + b"\0" * (-len(data) % 4))
        return self

    def string(self, text: str) -> "Writer":
        return self.opaque(text.encode("utf-8"))

    def raw(self, data: bytes) -> "Writer":
        """Fixed opaque data, as long as it is (a cookie verifier, a file handle of known size)."""
        self.parts.append(data)
        return self

    def array(self, items, each) -> "Writer":
        self.u32(len(items))
        for item in items:
            each(self, item)
        return self

    def optional(self, value, each) -> "Writer":
        if value is None:
            return self.u32(0)
        self.u32(1)
        each(self, value)
        return self

    def bytes(self) -> bytes:
        return b"".join(self.parts)


class Reader:
    def __init__(self, data: bytes, at: int = 0) -> None:
        self.data, self.at = data, at

    def _take(self, count: int) -> bytes:
        if self.at + count > len(self.data):
            raise RpcError("reply", "a reply shorter than its own fields say")
        piece = self.data[self.at:self.at + count]
        self.at += count
        return piece

    def u32(self) -> int:
        return struct.unpack(">I", self._take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self._take(8))[0]

    def opaque(self) -> bytes:
        size = self.u32()
        return self._take(size + (-size % 4))[:size]

    def string(self) -> str:
        return self.opaque().decode("utf-8", "replace")

    def array(self, each) -> list:
        return [each(self) for _ in range(self.u32())]

    def optional(self, each):
        return each(self) if self.u32() else None

    def boolean(self) -> bool:
        return bool(self.u32())


# -- errors -------------------------------------------------------------------------------------------


class RpcError(Exception):
    """What a server answered, in the protocol's own words. `accept` is the reply's accept state
    when the server took the call and would not run it (RFC 5531: 1 no such program, 2 no such
    version, 3 no such procedure, 4 garbage arguments, 5 a system error), else None."""

    def __init__(self, where: str, said: str, accept: int | None = None) -> None:
        self.accept = accept
        super().__init__(said if where in ("reply", "socket", "rpcbind") else "%s error: %s" % (where, said))
        self.where, self.said = where, said


class Unreachable(RpcError):
    """The port mapper could not be reached: the daemon's usual port is to be tried next."""


class Refused(RuntimeError):
    """A call outside ALLOWED: refused by the client itself, and nothing was sent."""


def nfs_error(status: int) -> RpcError:
    return RpcError("NFS", "status %d (%s)" % (status, NFS_ERRORS.get(status, "NFS3ERR_?")))


def mount_error(status: int) -> RpcError:
    return RpcError("mount", "status %d (%s)" % (status, MOUNT_ERRORS.get(status, "MNT3ERR_?")))


# -- the socket ---------------------------------------------------------------------------------------


def free_privileged_port() -> int:
    """A source port under 1024, held open until the connection is made."""
    for port in range(1023, 899, -1):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind(("", port))
            return probe, port
        except OSError:
            probe.close()
    raise RpcError("socket", "no source port under 1024 could be bound: this process lacks the right to "
                            "bind one (CAP_NET_BIND_SERVICE), or every one is taken; nfs_privport false "
                            "does without it")


def connect_socket(host: str, port: int, timeout: float, privileged: bool = False):
    """A TCP connection to host:port, from a source port under 1024 when `privileged`."""
    if privileged:
        sock, bound = free_privileged_port()
        sock.settimeout(timeout)
        sock.connect((host, port))
        return sock
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    return sock


# -- one ONC RPC endpoint -----------------------------------------------------------------------------


class Rpc:
    """Calls to one program on one host, over TCP with record marking (RFC 5531, section 11)."""

    def __init__(self, host: str, port: int, *, uid: int = 0, gid: int = 0, gids=(), privileged: bool = False,
                 machine: str = "corvus", timeout: float = 30.0) -> None:
        self.host, self.port = host, port
        self.uid, self.gid, self.gids = uid, gid, list(gids)[:MAX_GIDS]
        self.privileged, self.machine, self.timeout = privileged, machine[:255], timeout
        self.sock = None

    def connect(self) -> None:
        self.sock = connect_socket(self.host, self.port, self.timeout, self.privileged)

    def close(self) -> None:
        try:
            if self.sock is not None:
                self.sock.close()
        except OSError:
            pass
        self.sock = None

    def _send(self, data: bytes) -> None:
        # record marking: the high bit of the first word says last fragment
        self.sock.sendall(b"\x80" + len(data).to_bytes(3, "big") + data)

    def _receive(self) -> bytes:
        body = b""
        while True:
            head = self._read_exactly(4)
            length = int.from_bytes(head, "big") & 0x7FFFFFFF
            body += self._read_exactly(length)
            if head[0] & 0x80:
                return body

    def _read_exactly(self, count: int) -> bytes:
        pieces, left = [], count
        while left:
            piece = self.sock.recv(min(left, 65536))
            if not piece:
                raise RpcError("socket", "the server closed the connection")
            pieces.append(piece)
            left -= len(piece)
        return b"".join(pieces)

    def call(self, program: int, version: int, procedure: int, args: bytes) -> bytes:
        """One call; returns the procedure's results, or raises what the server answered.
        Only the calls in ALLOWED go out: anything else is refused here, before a socket is
        opened or a byte written."""
        if procedure not in ALLOWED.get(program, {}).get(version, ()):
            raise Refused("this client makes no such call (program %d, version %d, procedure %d): it reads, "
                          "and nothing else" % (program, version, procedure))
        if self.sock is None:
            self.connect()
        xid = random.getrandbits(31)
        credential = (Writer().u32(int(time.time())).string(self.machine).u32(self.uid).u32(self.gid)
                      .array(self.gids, lambda w, g: w.u32(g)).bytes())
        # an opaque_auth is its flavor and then its body as opaque data (RFC 5531, 8.2) -- two
        # fields, not one: the first version wrote the flavor inside the body's length, and the
        # lab's server read that length as the flavor and closed the connection (2026-12-12)
        call = (Writer().u32(xid).u32(0).u32(2).u32(program).u32(version).u32(procedure)
                .u32(AUTH_SYS).opaque(credential)
                .u32(AUTH_NULL).opaque(b"").bytes() + args)
        self._send(call)
        reply = Reader(self._receive())
        if reply.u32() != xid:
            raise RpcError("reply", "a reply to another call")
        if reply.u32() != 1:
            raise RpcError("reply", "not a reply")
        if reply.u32() != 0:                       # denied: rpc_mismatch (0) or auth_error (1)
            if reply.u32() == 1:
                raise RpcError("RPC auth", AUTH_ERRORS.get(reply.u32(), "auth error"))
            raise RpcError("RPC", "the server wants RPC version %d to %d" % (reply.u32(), reply.u32()))
        reply.u32()                                # the verifier's flavor (AUTH_NULL)
        reply.opaque()                             # and its body
        accepted = reply.u32()
        if accepted == 1:
            raise RpcError("RPC", "the host has no program %d version %d" % (program, version), accept=1)
        if accepted == 2:
            raise RpcError("RPC", "the host has program %d only in versions %d to %d, not %d"
                           % (program, reply.u32(), reply.u32(), version), accept=2)
        if accepted != 0:
            raise RpcError("RPC", "the host could not take the call (accept state %d)" % accepted, accept=accepted)
        return reply.data[reply.at:]


def port_in(address: str) -> int:
    """The port in a universal address (RFC 1833: "0.0.0.0.8.1", the port as two numbers), or 0
    when the string names none."""
    numbers = address.split(".")
    if len(numbers) < 2 or not all(part.isdigit() for part in numbers[-2:]):
        return 0
    return (int(numbers[-2]) << 8) | int(numbers[-1])


def port_of(host: str, program: int, version: int, **options) -> int:
    """The port a program's version is registered on over TCP, from the port mapper on 111
    (RFC 1833).

    rpcbind's version 3 and 4 answer procedure 3 as GETADDR: the argument is an rpcb -- the
    program, the version, the netid ("tcp"), and two strings this call leaves empty -- and the
    reply is a universal address whose last two numbers are the port. Version 2, the port
    mapper's, answers it as GETPORT: a mapping (the program, the version, the protocol, a zero)
    and the port as a number. A mapper of version 2 only says so by the reply's accept state 2,
    and is then asked its own way.

    WHAT THE FIRST VERSION GOT WRONG (2026-12-12): it sent the mapping to version 3. The lab's
    main NFS server has no port mapper listening (its port 111 is closed, so the daemons' usual
    ports were used), and the stand-in server in tests/test_nfsv3.py, written from the same
    misreading, answered the mapping on version 3 -- so nothing showed it until a server with a
    real rpcbind refused the call as garbage arguments (accept state 4).

    A port the mapper does not give is not always an error for the walk. When the host has the
    program registered on no TCP port, that is said (RpcError: the daemon is not there to be
    asked). When port 111 does not answer, or the mapper will not or cannot answer the call
    (a version this client does not speak, garbage arguments), Unreachable is raised instead,
    which is what a closed port 111 raises: the caller tries the daemon's usual port next, and
    says what the mapper answered if that fails too."""
    rpc = Rpc(host, 111, **options)
    try:
        rpc.connect()
    except OSError as exc:
        raise Unreachable("rpcbind", "the port mapper's port 111 did not answer (%s), and the %s was not on its usual "
                           "port %d either" % (exc, DAEMON.get(program, "daemon"), USUAL_PORTS.get(program, 0))) from exc
    try:
        try:
            ask = Writer().u32(program).u32(version).string(NETID_TCP).string("").string("").bytes()
            port = port_in(Reader(rpc.call(PROGRAM_RPCBIND, VERSION_RPCBIND, RPCBPROC_GETADDR, ask)).string())
        except RpcError as exc:
            if exc.accept != 2:                # not "another version of the mapper": nothing more to ask here
                raise Unreachable("rpcbind", "the port mapper's port 111 answered, but gave no port for the %s (%s), "
                                   "and it was not on its usual port %d either"
                                   % (DAEMON.get(program, "daemon"), exc, USUAL_PORTS.get(program, 0))) from exc
            ask = Writer().u32(program).u32(version).u32(IPPROTO_TCP).u32(0).bytes()
            port = Reader(rpc.call(PROGRAM_RPCBIND, VERSION_PMAP, PMAPPROC_GETPORT, ask)).u32()
    finally:
        rpc.close()
    if not port:
        raise RpcError("rpcbind", "the port mapper on the host has no %s registered over TCP (program %d version %d)"
                       % (DAEMON.get(program, "daemon"), program, version))
    return port


# -- the mount protocol (RFC 1813, Appendix I) ---------------------------------------------------------


def exports(rpc: Rpc) -> list[str]:
    reply = Reader(rpc.call(PROGRAM_MOUNT, VERSION_MOUNT, MOUNTPROC3_EXPORTS, b""))
    found = []

    def entry(reader: Reader) -> None:
        found.append(reader.string())
        reader.optional(lambda r: r.array(lambda g: g.string()))      # the groups it is exported to
        reader.optional(entry)                                          # and the next one

    reply.optional(entry)
    return found


def mount(rpc: Rpc, directory: str) -> bytes:
    reply = Reader(rpc.call(PROGRAM_MOUNT, VERSION_MOUNT, MOUNTPROC3_MNT, Writer().string(directory).bytes()))
    status = reply.u32()
    if status:
        raise mount_error(status)
    return reply.opaque()


def unmount(rpc: Rpc, directory: str) -> None:
    rpc.call(PROGRAM_MOUNT, VERSION_MOUNT, MOUNTPROC3_UMNT, Writer().string(directory).bytes())


# -- NFSv3 (RFC 1813, section 3.2) --------------------------------------------------------------------


def attributes(reader: Reader) -> dict:
    """fattr3: what a file is. Times are seconds since 1970 (the nanoseconds are left out).
    Each time is its seconds and then its nanoseconds: read as three seconds and then three
    nanoseconds first, every last-write time came out years off (seen on the lab's server)."""
    kind, mode, links, uid, gid = reader.u32(), reader.u32(), reader.u32(), reader.u32(), reader.u32()
    size, used = reader.u64(), reader.u64()
    reader.u32(), reader.u32()                                        # rdev
    filesystem, fileid = reader.u64(), reader.u64()
    times = [(reader.u32(), reader.u32()) for _ in range(3)]          # access, modify, change: seconds, nanoseconds
    return {"type": kind, "mode": mode, "nlink": links, "uid": uid, "gid": gid, "size": size, "used": used,
            "fsid": filesystem, "fileid": fileid,
            "atime": times[0][0], "mtime": times[1][0], "ctime": times[2][0]}


def post_attributes(reader: Reader) -> dict | None:
    return reader.optional(attributes)


def lookup(rpc: Rpc, directory: bytes, name: str) -> tuple[bytes, dict | None]:
    ask = Writer().opaque(directory).string(name).bytes()
    reply = Reader(rpc.call(PROGRAM_NFS, VERSION_NFS, NFSPROC3_LOOKUP, ask))
    status = reply.u32()
    if status:
        raise nfs_error(status)
    return reply.opaque(), post_attributes(reply)


def readdirplus(rpc: Rpc, directory: bytes, cookie: int = 0, verifier: bytes = bytes(8)):
    # the cookie verifier is FIXED opaque of 8 bytes (RFC 1813: cookieverf3), not length-prefixed data
    ask = (Writer().opaque(directory).u64(cookie).raw(verifier[:8].ljust(8, b"\0")).u32(8192).u32(65536).bytes())
    reply = Reader(rpc.call(PROGRAM_NFS, VERSION_NFS, NFSPROC3_READDIRPLUS, ask))
    status = reply.u32()
    if status:
        raise nfs_error(status)
    post_attributes(reply)
    verifier, entries, last = reply._take(8), [], cookie

    def entry(reader: Reader) -> None:
        # entryplus3 (RFC 1813, 3.3.17): fileid, name, cookie, the attributes, a handle, the next
        # one. The first version read cookie, fileid, name and no handle, and ran off the end of
        # the lab's server's second entry (2026-12-12).
        nonlocal last
        fileid, name, place = reader.u64(), reader.string(), reader.u64()
        entries.append((name, post_attributes(reader), fileid))
        reader.optional(lambda r: r.opaque())           # name_handle: not taken, it is looked up by name
        last = place
        reader.optional(entry)

    reply.optional(entry)
    return entries, verifier, reply.boolean(), last


def read(rpc: Rpc, handle: bytes, offset: int, count: int) -> tuple[bytes, bool]:
    reply = Reader(rpc.call(PROGRAM_NFS, VERSION_NFS, NFSPROC3_READ,
                            Writer().opaque(handle).u64(offset).u32(count).bytes()))
    status = reply.u32()
    if status:
        raise nfs_error(status)
    post_attributes(reply)
    size, at_end = reply.u32(), reply.boolean()
    return reply.opaque(), at_end


# -- what the share classifier asks of a host ----------------------------------------------------------

def filetime(seconds: int) -> int:
    """A Unix time as SMB's last-write time (100 ns since 1601): the unit the walk's lines carry."""
    return (seconds + FILETIME_EPOCH) * 10_000_000


class Host:
    """One NFS session to one host, with the calls the walk makes of any host: list the exports,
    list a directory, read a file, open one, find one, ask whether an export is there."""

    protocol = "nfs"

    def __init__(self, host: str, options: dict, make_entry, timeout: float = 30.0) -> None:
        self.host = host
        self.options = options
        self.make_entry = make_entry                # the walk's Entry class
        self.timeout = max(timeout, 1.0)            # seconds a wait on any of its connections may last
        self.handles: dict[tuple[str, str], bytes] = {}
        self.mounted: list[str] = []
        self.mountd = self.nfsd = None

    def _rpc_options(self) -> dict:
        return {"uid": self.options["uid"], "gid": self.options["gid"], "gids": self.options["gids"],
                "privileged": self.options["privport"], "timeout": self.timeout}

    def connect(self) -> None:
        ports = {}
        for program in (PROGRAM_NFS, PROGRAM_MOUNT):
            try:
                ports[program] = port_of(self.host, program, 3, **self._rpc_options())
            except Unreachable as exc:
                # the port mapper cannot be asked: the daemon's usual port, if it answers there
                probe = Rpc(self.host, USUAL_PORTS[program], **self._rpc_options())
                try:
                    probe.connect()
                except OSError:
                    raise exc from None       # neither the port mapper nor the usual port answered
                finally:
                    probe.close()
                ports[program] = USUAL_PORTS[program]
        self.mountd = Rpc(self.host, ports[PROGRAM_MOUNT], **self._rpc_options())
        self.nfsd = Rpc(self.host, ports[PROGRAM_NFS], **self._rpc_options())
        self.mountd.connect()
        self.nfsd.connect()

    def close(self) -> None:
        for directory in self.mounted:
            try:
                unmount(self.mountd, directory)
            except Exception:  # noqa: BLE001 -- a server going away is not ours to report now
                pass
        self.mounted = []
        for rpc in (self.mountd, self.nfsd):
            if rpc is not None:
                rpc.close()

    def root(self, share: str) -> str:
        """How a share is written on a line over NFS: the host, a colon, the export's path."""
        return self.host + ":" + share

    def list_shares(self) -> list[tuple[str, str]]:
        return [(name, "") for name in exports(self.mountd)]

    def share_exists(self, name: str) -> bool | str:
        try:
            self._root(name)
            return True
        except RpcError as exc:
            if exc.where == "mount" and exc.said.startswith("status 2 ("):
                return False
            return "cannot be listed: " + str(exc)

    def _root(self, share: str) -> bytes:
        if (share, "") not in self.handles:
            self.handles[(share, "")] = mount(self.mountd, share)
            self.mounted.append(share)
        return self.handles[(share, "")]

    def _directory(self, share: str, path: str) -> bytes:
        handle = self._root(share)
        walked = ""
        for part in [p for p in path.split("\\") if p]:
            walked = walked + "\\" + part if walked else part
            if (share, walked) not in self.handles:
                if len(self.handles) >= MAX_HANDLE_CACHE:
                    self.handles = {key: value for key, value in self.handles.items() if key[1] == ""}
                self.handles[(share, walked)] = lookup(self.nfsd, handle, part)[0]
            handle = self.handles[(share, walked)]
        return handle

    def _entry(self, name: str, attrs: dict | None) -> object:
        if attrs is None:                           # the server gave no attributes: looked up only
            return self.make_entry(name, False, 0, 0, 0)
        is_dir = attrs["type"] == NF3DIR
        return self.make_entry(name, is_dir, attrs["size"], filetime(attrs["mtime"]), 0x10 if is_dir else 0)

    def list_dir(self, share: str, path: str) -> list:
        directory = self._directory(share, path)
        found, cookie, verifier = [], 0, bytes(8)
        while True:
            entries, verifier, at_end, last = readdirplus(self.nfsd, directory, cookie, verifier)
            found += [self._entry(name, attrs) for name, attrs, _ in entries if name not in (".", "..")]
            if at_end or last == cookie:
                return found
            cookie = last

    def can_read(self, share: str, path: str) -> None:
        """Open a file for reading: one byte of it is asked for. Not NFS's ACCESS, which says what
        the server will allow: the lab's server answered it with the LOOKUP bit alone for every
        file, and then let each of them be read (2026-12-12), and Snaffler opens the file too."""
        handle, _ = self._file(share, path)
        read(self.nfsd, handle, 0, 1)

    def _file(self, share: str, path: str) -> tuple[bytes, dict | None]:
        where, _, name = path.rpartition("\\")
        return lookup(self.nfsd, self._directory(share, where), name)

    def entry(self, share: str, path: str):
        handle, attrs = self._file(share, path)
        return self._entry(path.rpartition("\\")[2], attrs)

    def read(self, share: str, path: str, limit: int) -> bytes | None:
        handle, _ = self._file(share, path)
        held, offset = bytearray(), 0
        while True:
            # one byte past the limit is asked for, so that a larger file is known and never held
            data, at_end = read(self.nfsd, handle, offset, max(1, min(READ_CHUNK, limit + 1 - len(held))))
            held += data
            if len(held) > limit:
                return None                      # larger than the plan reads: nothing kept
            if at_end or not data:
                return bytes(held)
            offset += len(data)

    def stream(self, share: str, path: str, sink) -> int:
        """Hand a file to `sink`, a chunk at a time, and return how many bytes it is: for a file too
        large to be held (a pulled file, a kept one). Nothing is held here beyond one chunk. ACCESS
        is not asked first, as in can_read: the first read is that, and what the server refuses
        it raises."""
        handle, _ = self._file(share, path)
        offset = 0
        while True:
            data, at_end = read(self.nfsd, handle, offset, READ_CHUNK)
            if data:
                sink(data)
            offset += len(data)
            if at_end or not data:
                return offset
