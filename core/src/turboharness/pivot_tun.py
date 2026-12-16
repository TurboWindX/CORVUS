"""An honest TUN-to-SOCKS5 stack: the network side of an `ssh_tun` pivot.

    python -m turboharness pivot-tun --device pivot0 --proxy 127.0.0.1:10800

It reads IPv4 packets the kernel routes into `pivotN`, turns each TCP connection into a SOCKS5
connection (`CONNECT ip:port`) to the OpenSSH client's `-D` listener beside it, and writes the
answers back as packets. TCP over IPv4 only: UDP and ICMP packets are dropped (see the end).

WHY NOT tun2socks. The first version of this transport ran tun2socks (xjasonlyu), the usual tool
for the job. In the pivot lab it passed every promise but one, and that one matters: through it
nmap reported 15 of 15 ports open on a host where the jump host itself got "connection refused"
on 13, and host discovery called a dead address "up". tun2socks completes the TCP handshake
itself (SYN-ACK goes out before anyone asks the proxy), and only then tries the proxy; when the
real connect fails the application has already been told "connected". For an exploit tool that is
a closed connection a moment later. For a scan it is a false positive on every port and every
address, stored as evidence.

So this stack is honest about the handshake, the way ligolo-ng's is:
  * a SYN is answered only once the proxy has connected: SYN-ACK on success;
  * when the proxy says the target refused, the application gets RST ("closed" to nmap);
  * in every other case nothing is said ("filtered"): nothing answers behind the jump host, the
    proxy itself is gone or out of room, its reply is cut short, or this stack is at its limit.

WHAT "REFUSED" IS. A SOCKS5 server that reports why it failed is taken at its word: reply 5
(connection refused) is a refusal, every other failure is silence. OpenSSH's `-D` reports
nothing (read in channels.c, V_10_0_P2): the success reply waits in a buffer until the server
confirms the channel, and when the server answers "open failed" the client closes the socket with
that buffer unsent, whatever the reason was. So through ssh a refusal is the connection closed
before any byte of the reply, and that is the one shape answered with RST -- after the proxy has
answered a new greeting, so that an ssh client that died (which closes every waiting connection
the same way) is not passed on as "closed" on every port being asked about. What ssh cannot tell
apart is left as it is: "no route to host", and a jump host that forbids forwarding, close the
connection the same way a refusal does. `--canary` is for the second: a target that must connect
(the jump host's own SSH port) is asked for before the TUN is read, and the stack ends if it does
not.

HOW (one asyncio loop, one thread; every packet is handled synchronously as it arrives):
  * a flow is keyed by (client address, port, target address, port) -- the application is the
    client, with the TUN's own address as its source;
  * sequence numbers are 32 bits and wrap: every comparison is a signed difference modulo 2**32
    (`seq_diff`), so a flow carries on past 4 GiB in either direction, and an acknowledgement
    from before is not taken for one from after;
  * data from the application is acknowledged at once and queued, with the advertised window
    reduced by what is still queued, and raised again when the proxy socket has taken it: the
    application cannot push more than the window into memory (what exceeds it is not taken);
  * data from the proxy is kept until the application acknowledged it (at most SND_BUFFER, one
    window), sent in segments no longer than the MSS the application offered and only as far as
    the application's window allows, and sent again when no acknowledgement comes (see TIMERS);
  * FIN from either side is passed on as a half-close; RST ends the flow at once;
  * checksums are computed for what is written to the TUN (the kernel checks them); what the
    kernel writes is not checked again (it was checked on the way in).
TUN packets carry no metadata here (IFF_NO_PI), so the gate makes the device without `vnet_hdr`.

TIMERS. The other end of every flow is the kernel of this same namespace, a TUN away: there is no
round trip to measure, and a packet is lost only when a queue is full. So there is no estimator,
and one pass over the flows every TICK_S looks at four deadlines:
  * retransmission: what is in flight and not acknowledged after RTO_INITIAL_S (above the 200 ms
    the kernel may delay an ACK) is sent again, all of it (at most one window), with the wait
    doubled up to RTO_MAX_S; after RETRANSMIT_MAX times, about half a minute, the application is
    not there any more (or its route into the TUN was taken away) and the flow is reset. A
    segment the TUN refused outright is sent again at the next pass, not after the full wait;
  * persist: when the application's window is zero and nothing is in flight, no acknowledgement
    is coming to open it. A window that opens wakes the sender by itself; in case that update
    was lost, the window is asked for again after PERSIST_INITIAL_S, doubled up to PERSIST_MAX_S,
    for as long as it stays shut (an application may stop reading for as long as it likes). The
    probe is the kernel's own: an empty segment one byte behind, which any TCP answers with its
    window, at most every 500 ms (tcp_invalid_ratelimit): so the first wait is a second;
  * half-closed: a flow one side closed is looked at after HALF_CLOSED_IDLE_S without a packet or
    a byte (60 s, the time the kernel itself keeps a closed socket whose peer never closes,
    tcp_fin_timeout). If the proxy's side closed, it is reset: nothing more can come. If the
    application's side closed, the application is asked whether it is still there (the same
    probe): a socket that was only shut for writing answers and the flow stays, a socket that
    was closed is gone by then and the kernel answers RST;
  * closed: a flow both sides closed answers a late FIN for CLOSED_LINGER_S, then is forgotten.

LIMITS. Each connection through the proxy is a channel of the SSH session and a descriptor of the
jump host's sshd, which has 1024 by default; a connection the stack gave up on is one until sshd's
own connect ends (the ssh client does not tell the server to stop). So at most CONNECTING_MAX
connections wait for the proxy and at most FLOWS_MAX exist at all, and past either a SYN is left
unanswered until there is room: the application's own retransmission asks again, and nothing is
said to be open or closed that is not. A flow that is closed and only lingers holds no connection
and does not count.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import os
import secrets
import socket
import struct
import sys
import time
from array import array

IFF_TUN = 0x0001
IFF_NO_PI = 0x1000
TUNSETIFF = 0x400454CA
TUN_PATH = "/dev/net/tun"

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
SEQ_MOD = 1 << 32          # sequence numbers are 32 bits, and wrap
RCV_WINDOW = 60000         # what the application may have in flight toward the proxy. It has to fit
# the window field (16 bits, and this stack offers no scaling): a first value of 1 << 17 truncated
# to 0, and the kernel -- told the other side could take nothing -- sent no data at all.
SND_BUFFER = 65535         # what is read from the proxy and not yet acknowledged: one window, unscaled
OUR_MSS = 65000            # offered to the application: with the TUN's MTU the kernel decides below this
MAX_SEGMENT = 65495 - 20   # the most TCP payload an IPv4 packet can carry
CONNECT_TIMEOUT_S = 240.0  # longer than any application's own timeout: silence must stay "filtered"
PROBE_TIMEOUT_S = 5.0      # how long the proxy has to answer a greeting, to be called alive
CANARY_TIMEOUT_S = 20.0    # how long the proxy has to connect the target that must connect
CLOSED_LINGER_S = 8.0      # how long a closed flow still answers with an ACK instead of RST
HALF_CLOSED_IDLE_S = 60.0  # a flow one side closed, with nothing moving: then it is looked at (see TIMERS)
HALF_CLOSED_PROBE_S = 5.0  # how long the application has to answer "are you still there"
HALF_CLOSED_PROBES = 2     # how many times it is asked before the flow is reset
TICK_S = 0.1               # how often the deadlines are looked at
RTO_INITIAL_S = 0.3        # unacknowledged for this long: sent again (the kernel may delay an ACK 200 ms)
RTO_MAX_S = 5.0
RETRANSMIT_MAX = 8         # 0.3 + 0.6 + 1.2 + 2.4 + 4.8 + 5 + 5 + 5 + 5: reset after about 29 s
PERSIST_INITIAL_S = 1.0    # a shut window is asked for again after this long, then twice as long, ...
PERSIST_MAX_S = 8.0        # ... up to this, for as long as it stays shut
# The most connections that may be waiting for the proxy at once. A port scan of a host nothing
# answers makes one SOCKS5 connection per port, and each is a session in the SSH client until it
# times out: past this number a SYN is left unanswered (nothing is said to be open or closed that
# is not), and the application's own retransmission asks again when a slot has come free.
CONNECTING_MAX = 512
# ... and the most flows that hold a connection through the proxy, waiting or carrying: under the
# 1024 descriptors of the jump host's sshd, with room for what sshd itself has open.
FLOWS_MAX = 896
CAP_SAID_EVERY_S = 10.0    # at a limit, one line this often says how many SYNs were left unanswered


def seq_add(seq: int, count: int) -> int:
    """`count` sequence numbers after `seq` (before it, when negative)."""
    return (seq + count) % SEQ_MOD


def seq_diff(a: int, b: int) -> int:
    """How far `a` is ahead of `b`, from -2**31 to 2**31 - 1: negative when it is behind.

    The only way two sequence numbers are compared here. 5 is 10 ahead of 2**32 - 5."""
    return ((a - b + (SEQ_MOD >> 1)) % SEQ_MOD) - (SEQ_MOD >> 1)


def checksum(data: bytes) -> int:
    """The internet checksum (RFC 1071) of `data`, in its complemented form."""
    length = len(data)
    if length & 1:
        data += b"\x00"
    words = array("H")
    words.frombytes(data)
    if sys.byteorder != "big":
        words.byteswap()
    total = sum(words)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def tcp_checksum(src: bytes, dst: bytes, segment: bytes) -> int:
    return checksum(src + dst + b"\x00\x06" + struct.pack("!H", len(segment)) + segment)


def mss_of(options: bytes) -> int:
    """The maximum segment size a SYN offers, 536 when it says nothing (RFC 879, RFC 1122)."""
    at = 0
    while at < len(options):
        kind = options[at]
        if kind == 0:
            break
        length = options[at + 1] if kind != 1 and at + 1 < len(options) else 1
        if kind != 1 and (length < 2 or at + length > len(options)):
            break
        if kind == 2 and length == 4:
            offered = struct.unpack("!H", options[at + 2:at + 4])[0]
            return max(536, min(offered, MAX_SEGMENT))
        at += length
    return 536


def build(src: bytes, dst: bytes, sport: int, dport: int, seq: int, ack: int, flags: int, window: int,
          payload: bytes = b"", *, mss: int | None = None, identity: int = 0) -> bytes:
    """One IPv4/TCP packet from `src` to `dst`, ready for the TUN."""
    options = b"\x02\x04" + struct.pack("!H", mss) if mss else b""
    options += b"\x00" * ((4 - len(options) % 4) % 4)
    offset = (20 + len(options)) // 4
    header = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, offset << 4, flags,
                         window & 0xFFFF, 0, 0) + options
    segment = header + payload
    total = 20 + len(segment)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, identity & 0xFFFF, 0x4000, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    segment = segment[:16] + struct.pack("!H", tcp_checksum(src, dst, segment)) + segment[18:]
    return ip + segment


class Packet:
    """An IPv4/TCP packet as the kernel wrote it to the TUN."""

    __slots__ = ("src", "dst", "sport", "dport", "seq", "ack", "flags", "window", "options", "payload")

    def __init__(self, raw: bytes) -> None:
        # version/ihl, tos, total length, id, flags+fragment, ttl, protocol, checksum, source, destination
        (version_ihl, _, total, _, frag, _, protocol, _, src, dst) = struct.unpack_from("!BBHHHBBH4s4s", raw)
        if version_ihl >> 4 != 4 or protocol != 6 or frag & 0x1FFF:
            raise ValueError("not a first fragment of TCP over IPv4")
        ihl = (version_ihl & 0x0F) * 4
        if ihl < 20 or ihl > len(raw):
            raise ValueError("bad IPv4 header length")
        end = min(len(raw), total) if total >= ihl + 20 else len(raw)  # the TUN pads short packets
        segment = raw[ihl:end]
        self.sport, self.dport, self.seq, self.ack, offset, self.flags, self.window, _, _ = struct.unpack_from(
            "!HHIIBBHHH", segment)  # source, destination, sequence, acknowledgement, data offset, flags, window, checksum, urgent
        if len(segment) < 20:
            raise ValueError("short TCP header")
        header = (offset >> 4) * 4  # the data offset counts 32-bit words
        if header < 20 or header > len(segment):
            raise ValueError("bad TCP data offset")
        self.src, self.dst = src, dst
        self.options = bytes(segment[20:header])
        self.payload = bytes(segment[header:])


def open_tun(name: str) -> int:
    """Attach to the TUN `name`, which must exist and belong to this uid. Returns its fd."""
    import fcntl  # POSIX only: the rest of this module (parsing, building) imports anywhere, for its tests

    fd = os.open(TUN_PATH, os.O_RDWR)
    try:
        request = struct.pack("16sH", name.encode()[:15], IFF_TUN | IFF_NO_PI)
        fcntl.ioctl(fd, TUNSETIFF, request)
    except OSError:
        os.close(fd)
        raise
    os.set_blocking(fd, False)
    return fd


# -- asking the proxy ------------------------------------------------------------------------------------


class Refused(Exception):
    """The proxy answered, and the answer is that the target refused the connection.

    `sure` when the proxy said so in a SOCKS5 reply (5: connection refused). Not `sure` when it
    closed the connection before any byte of its reply: that is how OpenSSH's `-D` says "the
    channel could not be opened", and also what every waiting connection sees when the ssh client
    dies. The caller asks the proxy whether it is still there before passing that on."""

    def __init__(self, why: str, *, sure: bool) -> None:
        super().__init__(why)
        self.sure = sure


class Unanswered(Exception):
    """Nothing that can be passed on as the target's answer: the application hears nothing."""


async def socks_connect(proxy: tuple[str, int], address: bytes, port: int) -> tuple:
    """A SOCKS5 CONNECT to the IPv4 `address` (4 bytes) and `port`, through `proxy`.

    Returns (reader, writer) with the reply consumed. Raises Refused or Unanswered, and leaves no
    connection open when it does (or when it is cancelled)."""
    try:
        reader, writer = await asyncio.open_connection(proxy[0], proxy[1])
    except OSError as exc:  # no listener there, or no descriptor left here: neither is about the target
        raise Unanswered(f"the proxy is not there ({type(exc).__name__}: {exc})") from exc
    try:
        try:
            writer.write(b"\x05\x01\x00")  # no authentication: the listener is the ssh client's, on loopback
            await writer.drain()
            greeting = await reader.readexactly(2)
        except (OSError, EOFError) as exc:
            raise Unanswered(f"the proxy closed before its greeting ({type(exc).__name__})") from exc
        if greeting != b"\x05\x00":
            raise Unanswered("the proxy refuses \"no authentication\"")
        try:
            # the address the proxy must reach, as SOCKS5's IPv4 request carries it: in binary
            writer.write(b"\x05\x01\x00\x01" + address + struct.pack("!H", port))
            await writer.drain()
            reply = await reader.readexactly(4)
        except asyncio.IncompleteReadError as exc:
            if exc.partial:
                raise Unanswered("the proxy's reply was cut short") from exc
            raise Refused("the proxy closed the connection without a reply", sure=False) from exc
        except OSError as exc:  # a reset: whether a byte of the reply came first cannot be known
            raise Unanswered(f"the connection to the proxy broke ({type(exc).__name__})") from exc
        if reply[0] != 5:
            raise Unanswered("the proxy's reply is not SOCKS5")
        if reply[1] == 5:
            raise Refused("the proxy says the target refused the connection", sure=True)
        if reply[1] != 0:  # unreachable, not allowed, timed out, or "general failure": not a refusal
            raise Unanswered(f"the proxy could not connect (SOCKS5 reply {reply[1]})")
        try:
            # then the address the proxy connected to, which is of no use here and must be consumed
            # entirely: a byte left behind would be read as the first byte of the stream
            if reply[3] == 1:
                await reader.readexactly(6)       # IPv4 address and port
            elif reply[3] == 4:
                await reader.readexactly(18)      # IPv6 address and port
            elif reply[3] == 3:
                await reader.readexactly(2 + (await reader.readexactly(1))[0])  # name and port
            else:
                raise Unanswered("the proxy's reply names no address")
        except (OSError, EOFError) as exc:
            raise Unanswered("the proxy's reply was cut short") from exc
        return reader, writer
    except BaseException:
        with contextlib.suppress(Exception):
            writer.close()
        raise


async def canary(proxy: tuple[str, int], target: str) -> str:
    """Ask the proxy for `target` (address:port), which must connect: '' when it did, or why not.

    For the one failure a connection cannot be told from a refusal: a jump host that forbids
    forwarding closes every channel the way a closed port does, and through it every port of every
    host would read "closed". The jump host's own SSH port is known to be open (the session is on
    it), so when the proxy cannot reach even that, the tunnel carries nothing and must not start."""
    host, _, port = target.rpartition(":")
    try:
        _, writer = await asyncio.wait_for(socks_connect(proxy, socket.inet_aton(host), int(port)), CANARY_TIMEOUT_S)
    except (Refused, Unanswered) as exc:
        return str(exc)
    except asyncio.TimeoutError:
        return f"no answer within {int(CANARY_TIMEOUT_S)} s"
    except (OSError, ValueError) as exc:
        return f"not an IPv4 address and a port: {exc}"
    with contextlib.suppress(Exception):
        writer.close()
    return ""


# -- one connection --------------------------------------------------------------------------------------


class Flow:
    """One TCP connection: the application on one side, its SOCKS5 connection on the other.

    Toward the application, the sequence numbers in use are: `snd_una`, the oldest one not
    acknowledged; then the SYN if it is not acknowledged yet; then `sent` bytes of `out` that are
    in flight; then the FIN if it was sent. `out` holds what the proxy said from `snd_una` on:
    acknowledged bytes leave it, so what is in flight can always be sent again."""

    __slots__ = ("stack", "key", "phase", "irs", "rcv_nxt", "snd_una", "syn_acked", "sent", "out", "peer_win",
                 "mss", "pending", "in_flight", "reader", "writer", "wake", "room", "fin_seen", "eof_sent",
                 "proxy_eof", "fin_sent", "fin_acked", "closed_at", "half_closed_at", "probes", "rto", "rto_at",
                 "tries", "persist", "persist_at", "tasks")

    def __init__(self, stack: "TunStack", key: tuple, irs: int, mss: int) -> None:
        self.stack = stack
        self.key = key
        self.phase = "connecting"   # connecting | joined | lingering | gone (the stack counts each)
        stack.count[self.phase] += 1
        self.irs = irs              # the application's first sequence number: its SYN
        self.rcv_nxt = seq_add(irs, 1)  # the next byte we expect from the application
        self.snd_una = 0            # ours: chosen when the proxy has connected
        self.syn_acked = False      # the application acknowledged our SYN-ACK
        self.sent = 0               # how much of `out` is in flight
        self.out = bytearray()      # from the proxy, not yet acknowledged by the application
        self.peer_win = 0
        self.mss = mss
        self.pending = bytearray()  # from the application, not yet taken by the proxy socket
        self.in_flight = 0          # taken, not yet accepted by the proxy socket
        self.reader = self.writer = None
        self.wake = asyncio.Event()  # set when there is something to send the proxy
        self.room = asyncio.Event()  # set when more may be read from the proxy
        self.fin_seen = False       # the application closed its side
        self.eof_sent = False       # we closed the proxy's side
        self.proxy_eof = False      # the proxy closed its side
        self.fin_sent = False       # ... and we told the application
        self.fin_acked = False      # the application acknowledged our FIN
        self.closed_at: float | None = None       # when the flow may be forgotten: both sides are done
        self.half_closed_at: float | None = None  # when a flow one side closed is looked at (see TIMERS)
        self.probes = 0             # how many times the application was asked whether it is still there
        self.rto = RTO_INITIAL_S
        self.rto_at: float | None = None      # when what is in flight is sent again
        self.tries = 0
        self.persist = PERSIST_INITIAL_S
        self.persist_at: float | None = None  # when a shut window is asked for again
        self.tasks: list[asyncio.Task] = []

    # -- what the stack knows of it ------------------------------------------------------------------------

    @property
    def joined(self) -> bool:
        """The proxy connected and the application was told so (SYN-ACK sent)."""
        return self.phase in ("joined", "lingering")

    @property
    def snd_nxt(self) -> int:
        """The sequence number after everything sent so far."""
        return seq_add(self.snd_una, self.inflight())

    def inflight(self) -> int:
        """How many sequence numbers are sent and not acknowledged: the SYN, data, the FIN."""
        return (0 if self.syn_acked else 1) + self.sent + (1 if self.fin_sent and not self.fin_acked else 0)

    def enter(self, phase: str) -> None:
        self.stack.count[self.phase] -= 1
        self.stack.count[phase] += 1
        self.phase = phase

    def where(self) -> str:
        return f"{socket.inet_ntoa(self.key[1])}:{self.key[3]}"

    def window(self) -> int:
        return max(0, RCV_WINDOW - len(self.pending) - self.in_flight)

    # -- what goes to the application -------------------------------------------------------------------

    def emit(self, seq: int, flags: int, payload: bytes = b"", *, mss: bool = False) -> None:
        client, target, cport, tport = self.key
        wrote = self.stack.write(build(target, client, tport, cport, seq, self.rcv_nxt, flags, self.window(), payload,
                                       mss=OUR_MSS if mss else None))
        if wrote is False and (payload or flags & (SYN | FIN)):
            # the kernel did not take a segment nobody but this stack will send again: at the next
            # pass, not after the whole wait (an ACK that is lost is asked for by the application)
            soon = self.stack.clock() + TICK_S
            self.rto_at = soon if self.rto_at is None else min(self.rto_at, soon)

    def ack(self) -> None:
        self.emit(self.snd_nxt, ACK)

    def probe(self) -> None:
        """An empty segment one byte behind: the kernel answers it with an ACK that carries its
        window (as it answers a keep-alive), or with RST when the socket is gone."""
        self.emit(seq_add(self.snd_nxt, -1), ACK)

    def send_synack(self) -> None:
        self.emit(self.snd_una, SYN | ACK, mss=True)

    def abort(self) -> None:
        """Tell the application the connection is gone.

        For a connection still being set up (the application is in SYN-SENT), the segment has to
        be RST|ACK with the application's own sequence plus one: the kernel ignores a bare RST
        there, and takes no notice of the sequence number. (Found by trying seven shapes at a
        socket held in SYN-SENT: lab/pivot/rst_probe.py.) Until that was known, a closed port read
        "filtered" through this tunnel and a live host with its ping ports closed read "down";
        the pivot lab holds both to the truth."""
        if self.phase == "gone":
            return
        with contextlib.suppress(OSError):
            self.emit(0 if self.phase == "connecting" else self.snd_nxt, RST | ACK)
        self.drop()

    def silence(self, why: str) -> None:
        """Give the connection up and tell the application nothing: what a filtered port does."""
        if self.phase == "gone":
            return
        self.stack.said(f"unanswered {self.where()}: {why}")
        self.drop()

    def drop(self) -> None:
        if self.phase == "gone":
            return
        self.enter("gone")
        self.release()
        self.stack.forget(self)

    def release(self) -> None:
        """End the tasks and the connection to the proxy."""
        for task in self.tasks:
            task.cancel()
        if self.writer is not None:
            with contextlib.suppress(Exception):
                self.writer.close()
        self.writer = self.reader = None
        self.rto_at = self.persist_at = self.half_closed_at = None

    # -- the handshake -----------------------------------------------------------------------------------

    async def connect(self) -> None:
        """Ask the proxy to connect; answer the SYN with what the proxy found."""
        stack = self.stack
        try:
            self.reader, self.writer = await asyncio.wait_for(
                socks_connect(stack.proxy, self.key[1], self.key[3]), CONNECT_TIMEOUT_S)
        except asyncio.CancelledError:
            raise
        except Refused as exc:
            # the target refused: the application is told so (RST), as it would be without us. When
            # it is only the shape of a refusal, the proxy has to be there still to be believed.
            if exc.sure or await stack.proxy_alive():
                stack.said(f"refused {self.where()}: {exc}")
                self.abort()
            else:
                self.silence(f"{exc}, and it does not answer any more")
            return
        except Unanswered as exc:
            self.silence(str(exc))
            return
        except asyncio.TimeoutError:
            self.silence(f"the proxy did not answer within {int(CONNECT_TIMEOUT_S)} s")
            return
        except Exception as exc:  # a defect in this stack: said, and nothing false is told to the application
            self.silence(f"ERROR {type(exc).__name__}: {exc}")
            return
        self.snd_una = stack.isn()
        self.enter("joined")
        stack.said(f"connected {self.where()}")
        self.send_synack()
        self.tasks = [asyncio.create_task(self.feed()), asyncio.create_task(self.pump())]
        self.arm()

    # -- the application -> the proxy ----------------------------------------------------------------------

    async def feed(self) -> None:
        try:
            while self.phase == "joined":
                if self.pending:
                    data = bytes(self.pending)
                    self.in_flight = len(data)
                    del self.pending[:]
                    self.writer.write(data)
                    await self.writer.drain()
                    self.in_flight = 0
                    self.ack()  # the window is whole again
                    continue
                if self.fin_seen:
                    if not self.eof_sent:
                        self.writer.write_eof()
                        self.eof_sent = True
                    self.settle()  # nothing more will come from the application
                    if self.phase != "joined":
                        return
                await self.wake.wait()
                self.wake.clear()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.stack.said(f"flow {self.where()} ended from the application's side: {type(exc).__name__}")
            self.abort()  # the proxy connection is gone: so is this, as far as the application knows

    # -- the proxy -> the application ----------------------------------------------------------------------

    async def pump(self) -> None:
        """Read what the proxy says into `out`, as far as there is room; `output` sends it."""
        try:
            while True:
                space = SND_BUFFER - len(self.out)
                if not self.syn_acked or space <= 0:  # nothing is read before the application has the connection
                    self.room.clear()
                    await self.room.wait()
                    continue
                chunk = await self.reader.read(space)
                if not chunk:
                    self.proxy_eof = True
                    self.touch()
                    self.output()
                    return
                self.out += chunk
                self.touch()
                self.output()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.stack.said(f"flow {self.where()} ended from the proxy's side: {type(exc).__name__}")
            self.abort()

    def output(self) -> None:
        """Send what the application's window lets out, then the FIN when the proxy closed."""
        if self.phase != "joined" or not self.syn_acked:
            return
        while self.sent < len(self.out):
            allowed = self.peer_win - self.sent
            if allowed <= 0:
                break
            size = min(self.mss, allowed, len(self.out) - self.sent)
            last = self.sent + size == len(self.out)
            self.emit(seq_add(self.snd_una, self.sent), ACK | (PSH if last else 0), bytes(self.out[self.sent:self.sent + size]))
            self.sent += size
        # the FIN waits for a window like a byte would: the kernel drops one that arrives while its
        # window is shut, and it would be sent again and again until the flow was given up
        if self.proxy_eof and not self.fin_sent and self.sent == len(self.out) and self.peer_win > self.sent:
            self.emit(seq_add(self.snd_una, self.sent), FIN | ACK)
            self.fin_sent = True
        self.arm()

    def retransmit(self) -> None:
        """Everything in flight, again: at most one window, to a kernel a TUN away."""
        if not self.syn_acked:
            self.send_synack()
            return
        for at in range(0, self.sent, self.mss):
            size = min(self.mss, self.sent - at)
            self.emit(seq_add(self.snd_una, at), ACK | (PSH if at + size == self.sent else 0), bytes(self.out[at:at + size]))
        if self.fin_sent and not self.fin_acked:
            self.emit(seq_add(self.snd_una, self.sent), FIN | ACK)

    def acknowledge(self, count: int, upto: int) -> None:
        """The application acknowledged `count` more sequence numbers, up to `upto`."""
        if not self.syn_acked:
            self.syn_acked = True
            count -= 1
        data = min(count, self.sent)
        if data:
            del self.out[:data]
            self.sent -= data
            count -= data
        if count and self.fin_sent:
            self.fin_acked = True
        self.snd_una = upto
        self.rto, self.rto_at, self.tries = RTO_INITIAL_S, None, 0  # what is left in flight starts its wait again
        self.room.set()

    def arm(self) -> None:
        """Set the one deadline the sending side needs now: for an acknowledgement, or for a window."""
        now = self.stack.clock()
        if self.inflight():
            self.persist, self.persist_at = PERSIST_INITIAL_S, None
            if self.rto_at is None:
                self.rto_at = now + self.rto
            return
        self.rto, self.rto_at, self.tries = RTO_INITIAL_S, None, 0
        held_back = self.sent < len(self.out) or (self.proxy_eof and not self.fin_sent)
        if held_back and self.syn_acked:  # nothing is in flight, so no acknowledgement will open the window
            if self.persist_at is None:
                self.persist_at = now + self.persist
        else:
            self.persist, self.persist_at = PERSIST_INITIAL_S, None

    def touch(self) -> None:
        """Something moved: a flow one side closed is looked at only after it has been still."""
        self.probes = 0
        half_closed = self.fin_seen or self.proxy_eof
        self.half_closed_at = self.stack.clock() + HALF_CLOSED_IDLE_S if half_closed else None

    def settle(self) -> None:
        """Both sides closed and nothing is left to pass on: the connection to the proxy ends now,
        and the flow stays a while only to acknowledge a FIN that is sent again."""
        if self.phase != "joined" or not (self.fin_seen and self.fin_acked) or self.pending or self.in_flight:
            return
        self.enter("lingering")
        self.release()
        self.closed_at = self.stack.clock() + CLOSED_LINGER_S

    # -- what the application sends ------------------------------------------------------------------------

    def receive(self, packet: Packet) -> None:
        """A segment from the application that is not a SYN or an RST."""
        live = self.phase == "joined"
        if live:
            self.touch()
        if packet.flags & ACK:
            count = seq_diff(packet.ack, self.snd_una)
            # an acknowledgement from before (behind snd_una) or of what was never sent is not taken,
            # and neither is the window it carries: it may be older than the one we have
            if 0 <= count <= self.inflight():
                if count:
                    self.acknowledge(count, packet.ack)
                self.peer_win = packet.window
        size = len(packet.payload)
        if live:
            have = seq_diff(self.rcv_nxt, packet.seq)  # how much of this segment was taken before
            if size and 0 <= have < size and not self.fin_seen:
                fresh = packet.payload[have:have + self.window()]  # acknowledged below before the proxy has
                if fresh:                                         # it: the window shrinks by what is waiting,
                    self.pending += fresh                         # and what does not fit it is not taken
                    self.rcv_nxt = seq_add(self.rcv_nxt, len(fresh))
                    self.wake.set()
            # (a segment ahead of what we have, or one sent again: the acknowledgement below covers it)
            if packet.flags & FIN and not self.fin_seen and seq_add(packet.seq, size) == self.rcv_nxt:
                self.fin_seen = True                # every byte before it has been taken
                self.rcv_nxt = seq_add(self.rcv_nxt, 1)
                self.wake.set()
                self.touch()
            self.output()  # an acknowledgement made room, or the window opened: both let more out
            self.settle()
        self.ack()

    # -- the deadlines -------------------------------------------------------------------------------------

    def tick(self, now: float) -> None:
        if self.phase == "lingering":
            if self.closed_at is not None and now > self.closed_at:
                self.drop()
            return
        if self.phase != "joined":
            return  # still asking the proxy: its answer, or CONNECT_TIMEOUT_S, ends that
        if self.rto_at is not None and now >= self.rto_at:
            self.tries += 1
            if self.tries > RETRANSMIT_MAX:
                self.stack.said(f"flow {self.where()} reset: the application acknowledged nothing for {RETRANSMIT_MAX} tries")
                self.abort()
                return
            self.rto = min(self.rto * 2, RTO_MAX_S)
            self.rto_at = now + self.rto
            self.retransmit()
        elif self.persist_at is not None and now >= self.persist_at:
            self.persist = min(self.persist * 2, PERSIST_MAX_S)
            self.persist_at = now + self.persist
            self.probe()
        if self.half_closed_at is not None and now >= self.half_closed_at:
            if self.proxy_eof or self.probes >= HALF_CLOSED_PROBES:
                side = "the proxy" if self.proxy_eof else "the application"
                self.stack.said(f"flow {self.where()} reset: {side} closed its side and nothing moved since")
                self.abort()
            else:  # the application closed its side: is it still reading, or gone?
                self.probes += 1
                self.half_closed_at = now + HALF_CLOSED_PROBE_S
                self.probe()


def _describe(raw: bytes) -> str:
    """A packet in one line, for the trace."""
    try:
        packet = Packet(raw)
        return (f"{socket.inet_ntoa(packet.src)}:{packet.sport} > {socket.inet_ntoa(packet.dst)}:{packet.dport}"
                f" flags {packet.flags:#04x} seq {packet.seq} ack {packet.ack} win {packet.window} len {len(packet.payload)}")
    except (ValueError, struct.error):
        return f"{len(raw)} bytes, not TCP over IPv4: {raw[:24].hex()}"


class _TunReader(asyncio.Protocol):
    def __init__(self, stack: "TunStack") -> None:
        self.stack = stack

    def data_received(self, data: bytes) -> None:
        self.stack.handle(data)


class TunStack:
    def __init__(self, device: str, proxy: tuple[str, int], *, fd: int | None = None, trace: bool = False,
                 clock=time.monotonic) -> None:
        self.device = device
        self.proxy = proxy
        self.fd = fd if fd is not None else open_tun(device)
        self.clock = clock
        self.flows: dict[tuple, Flow] = {}
        # how many flows are in each phase, kept as they change: a SYN is admitted without counting them
        self.count = {"connecting": 0, "joined": 0, "lingering": 0, "gone": 0}
        self.turned_away = 0   # SYNs left unanswered at a limit, since the last line that said so
        self._cap_said = 0.0
        self._alive: asyncio.Future | None = None
        self._ident = 0
        self.errors = 0
        self.dropped = 0       # packets the kernel's queue had no room for
        self.trace = trace  # one line per packet and per decision, for the lab and for a tunnel that misbehaves

    # -- the TUN -----------------------------------------------------------------------------------------

    def write(self, packet: bytes) -> bool:
        """Write one packet to the TUN. False when the kernel did not take it."""
        self._ident = (self._ident + 1) & 0xFFFF
        try:
            os.write(self.fd, packet)
        except BlockingIOError:
            self.dropped += 1
            return False  # the kernel's queue is full: a segment of ours is sent again by its flow, an ACK is asked for again
        except OSError as exc:
            self.errors += 1
            if self.errors <= 5:
                self.said(f"ERROR writing to {self.device}: {exc}")  # the kernel refused the packet
            return False
        if self.trace:
            self.said("out " + _describe(packet))
        return True

    def said(self, line: str) -> None:
        print(f"[pivot-tun] {line}", file=sys.stderr, flush=True)

    def isn(self) -> int:
        """A first sequence number for our side of a connection."""
        return secrets.randbits(32)

    def forget(self, flow: Flow) -> None:
        if self.flows.get(flow.key) is flow:
            del self.flows[flow.key]

    def handle(self, raw: bytes) -> None:
        if self.trace:
            self.said("in  " + _describe(raw))
        try:
            packet = Packet(raw)
        except (ValueError, struct.error):
            return  # not TCP over IPv4: UDP and ICMP are dropped here
        key = (packet.src, packet.dst, packet.sport, packet.dport)
        flow = self.flows.get(key)
        if packet.flags & RST:
            if flow is not None:
                flow.drop()
            return
        if packet.flags & SYN and not packet.flags & ACK:
            self.opening(key, packet, flow)
            return
        if flow is None:
            # a connection we do not have (it ended, or the stack restarted): say so instead of silence
            if packet.flags & ACK:
                ended = packet.seq + len(packet.payload) + (1 if packet.flags & (SYN | FIN) else 0)
                self.write(build(packet.dst, packet.src, packet.dport, packet.sport, packet.ack, ended, RST | ACK, 0,
                                 identity=self._ident))
            return
        if flow.phase == "connecting":
            return  # nothing is said on a connection before the proxy has answered for it
        flow.receive(packet)

    def opening(self, key: tuple, packet: Packet, flow: Flow | None) -> None:
        """A SYN: a new connection, or one we know asking again."""
        if flow is not None:
            if flow.phase == "connecting":
                # the same SYN again while the proxy is still connecting, or the application starting
                # over from the same port: either way the proxy's answer is for the one it sent last
                flow.irs, flow.rcv_nxt, flow.mss = packet.seq, seq_add(packet.seq, 1), mss_of(packet.options)
                return
            if packet.seq == flow.irs:
                if flow.phase == "joined" and not flow.syn_acked:
                    flow.send_synack()  # our first answer was lost (the kernel's queue was full)
                return
            if flow.phase == "joined":
                flow.ack()  # another SYN on a live connection: the kernel resets it if it did start over
                return
            flow.drop()  # that connection is over and only lingered: this is the next one from the same port
        if self.count["connecting"] >= CONNECTING_MAX or self.live() >= FLOWS_MAX:
            self.turned_away += 1
            return  # nothing is said until there is room: "filtered", not a guess
        flow = self.flows[key] = Flow(self, key, packet.seq, mss_of(packet.options))
        flow.tasks = [asyncio.create_task(flow.connect())]

    def connecting(self) -> int:
        """How many connections are waiting for the proxy."""
        return self.count["connecting"]

    def live(self) -> int:
        """How many flows hold a connection through the proxy: waiting for it, or carrying."""
        return self.count["connecting"] + self.count["joined"]

    async def proxy_alive(self) -> bool:
        """Does the proxy answer a greeting now? One exchange serves every flow that asks while it
        runs, and one that was already running when the question came is not an answer to it."""
        before = self._alive
        if before is not None and not before.done():
            await asyncio.wait([before])
        if self._alive is before:  # nobody has started one since the question was asked
            self._alive = asyncio.ensure_future(self._greet())
        return await asyncio.shield(self._alive)

    async def _greet(self) -> bool:
        async def greet() -> bool:
            reader, writer = await asyncio.open_connection(self.proxy[0], self.proxy[1])
            try:
                writer.write(b"\x05\x01\x00")
                await writer.drain()
                return await reader.readexactly(2) == b"\x05\x00"
            finally:
                with contextlib.suppress(Exception):
                    writer.close()

        try:
            return await asyncio.wait_for(greet(), PROBE_TIMEOUT_S)
        except (OSError, EOFError, asyncio.TimeoutError):
            return False

    def tick(self) -> None:
        """Look at every flow's deadlines: what is sent again, asked again, reset, or forgotten."""
        now = self.clock()
        for flow in list(self.flows.values()):
            flow.tick(now)
        if self.turned_away and now - self._cap_said >= CAP_SAID_EVERY_S:
            self.said(f"at the limit ({self.count['connecting']} waiting for the proxy, {self.count['joined']} "
                      f"carrying): {self.turned_away} SYNs left unanswered")
            self.turned_away, self._cap_said = 0, now

    sweep = tick  # its name when all it did was forget the flows that had ended

    # -- the loop ------------------------------------------------------------------------------------------

    async def run(self) -> None:
        loop = asyncio.get_running_loop()
        # one read from the TUN is one packet, so one data_received call is one packet
        transport, _ = await loop.connect_read_pipe(
            lambda: _TunReader(self), os.fdopen(self.fd, "rb", buffering=0, closefd=False))
        try:
            while True:
                await asyncio.sleep(TICK_S)
                self.tick()
        finally:
            for flow in list(self.flows.values()):
                flow.abort()
            transport.close()
            with contextlib.suppress(OSError):
                os.close(self.fd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pivot-tun", description="an honest TUN-to-SOCKS5 stack (TCP over IPv4)")
    parser.add_argument("--device", required=True, help="the TUN the gate made (pivot0, ...)")
    parser.add_argument("--proxy", default="127.0.0.1:10800", help="the SOCKS5 listener of the ssh client")
    parser.add_argument("--canary", default="", metavar="ADDRESS:PORT",
                        help="a target the proxy must connect before the TUN is read (the jump host's own SSH port)")
    parser.add_argument("--trace", action="store_true", help="say every packet and every decision on stderr")
    options = parser.parse_args(argv)
    host, _, port = options.proxy.rpartition(":")
    proxy = (host or "127.0.0.1", int(port))

    async def serve() -> int:
        if options.canary:
            problem = await canary(proxy, options.canary)
            if problem:
                print(f"pivot-tun: the proxy does not connect {options.canary} ({problem}): is forwarding allowed "
                      "on the jump host? Nothing is carried.", file=sys.stderr)
                return 3
        try:
            stack = TunStack(options.device, proxy, trace=options.trace)
        except OSError as exc:
            print(f"pivot-tun: could not attach to {options.device}: {exc}", file=sys.stderr)
            return 1
        await stack.run()
        return 0

    return asyncio.run(serve())


if __name__ == "__main__":
    sys.exit(main())
