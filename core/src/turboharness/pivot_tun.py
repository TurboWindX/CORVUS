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
  * when the proxy reports a refusal, the application gets RST ("closed" to nmap);
  * when nothing answers behind the jump host, nothing answers here either ("filtered").

What a connection is told is thus what the jump host saw.

HOW (one asyncio loop, one thread; every packet is handled synchronously as it arrives):
  * a flow is keyed by (client address, port, target address, port) -- the application is the
    client, with the TUN's own address as its source;
  * data from the application is acknowledged at once and queued, with the advertised window
    reduced by what is still queued, and raised again when the proxy socket has taken it: the
    application cannot push more than the window into memory;
  * data from the proxy is sent in segments no longer than the MSS the application offered,
    and only as far as the application's window allows;
  * FIN from either side is passed on as a half-close; RST ends the flow at once;
  * checksums are computed for what is written to the TUN (the kernel checks them); what the
    kernel writes is not checked again (it was checked on the way in).
TUN packets carry no metadata here (IFF_NO_PI), so the gate makes the device without `vnet_hdr`.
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
RCV_WINDOW = 60000         # what the application may have in flight toward the proxy. It has to fit
# the window field (16 bits, and this stack offers no scaling): a first value of 1 << 17 truncated
# to 0, and the kernel -- told the other side could take nothing -- sent no data at all.
OUR_MSS = 65000            # offered to the application: with the TUN's MTU the kernel decides below this
MAX_SEGMENT = 65495 - 20   # the most TCP payload an IPv4 packet can carry
CONNECT_TIMEOUT_S = 240.0  # longer than any application's own timeout: silence must stay "filtered"
CLOSED_LINGER_S = 8.0      # how long a closed flow still answers with an ACK instead of RST
HALF_OPEN_MAX_S = 600.0    # a flow whose one side closed and the other never did
# The most connections that may be waiting for the proxy at once. A port scan of a host nothing
# answers makes one SOCKS5 connection per port, and each is a session in the SSH client until it
# times out: past this number a SYN is left unanswered (nothing is said to be open or closed that
# is not), and the application's own retransmission asks again when a slot has come free.
CONNECTING_MAX = 512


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
        length = options[at + 1] if kind != 1 else 1
        if length < 2 or at + length > len(options):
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


class Flow:
    """One TCP connection: the application on one side, its SOCKS5 connection on the other."""

    __slots__ = ("stack", "key", "rcv_nxt", "snd_nxt", "snd_una", "peer_win", "mss", "pending", "in_flight",
                 "reader", "writer", "acknowledged", "wake", "fin_seen", "fin_acked", "fin_sent", "eof_sent", "joined",
                 "closed_at", "half_closed_at", "tasks")

    def __init__(self, stack: "TunStack", key: tuple, initial: int, mss: int) -> None:
        self.stack = stack
        self.key = key
        self.rcv_nxt = initial      # the next byte we expect from the application
        self.snd_nxt = self.snd_una = secrets.randbits(31) << 1  # ours
        self.peer_win = 0
        self.mss = mss
        self.pending = bytearray()  # from the application, not yet taken by the proxy socket
        self.in_flight = 0          # taken, not yet accepted by the proxy socket
        self.reader = self.writer = None
        self.acknowledged = asyncio.Event()  # set when the application acknowledges our data
        self.wake = asyncio.Event()          # set when there is something to send the proxy
        self.joined = False         # the proxy connected and the application was told so (SYN-ACK sent)
        self.fin_seen = False       # the application closed its side
        self.eof_sent = False       # we closed the proxy's side
        self.fin_sent = False       # the proxy closed its side, and we told the application
        self.fin_acked = False      # the application acknowledged our FIN
        self.closed_at: float | None = None       # when the flow may be forgotten: both sides are done
        self.half_closed_at: float | None = None  # the application closed, and the proxy has not
        self.tasks: list[asyncio.Task] = []

    # -- what goes to the application -------------------------------------------------------------------

    def where(self) -> str:
        return f"{socket.inet_ntoa(self.key[1])}:{self.key[3]}"

    def window(self) -> int:
        return max(0, RCV_WINDOW - len(self.pending) - self.in_flight)

    def send(self, flags: int, payload: bytes = b"", *, mss: bool = False, seq: int | None = None) -> None:
        (_, _, cport, sport) = self.key
        self.stack.write(build(self.key[1], self.key[0], sport, cport, self.snd_nxt if seq is None else seq,
                               self.rcv_nxt, flags, self.window(), payload, mss=OUR_MSS if mss else None))
        self.snd_nxt += len(payload) + (1 if flags & (SYN | FIN) else 0)

    def abort(self) -> None:
        """Tell the application the connection is gone.

        For a connection still being set up (the application is in SYN-SENT), the segment has to
        be RST|ACK with the application's own sequence plus one: the kernel ignores a bare RST
        there, and takes no notice of the sequence number. (Found by trying seven shapes at a
        socket held in SYN-SENT: lab/pivot/rst_probe.py.) Until that was known, a closed port read
        "filtered" through this tunnel and a live host with its ping ports closed read "down";
        the pivot lab holds both to the truth."""
        with contextlib.suppress(OSError):
            self.send(RST | ACK, mss=False, seq=0 if not self.joined else None)
        self.drop()

    def drop(self) -> None:
        for task in self.tasks:
            task.cancel()
        if self.writer is not None:
            with contextlib.suppress(Exception):
                self.writer.close()
        self.writer = self.reader = None
        self.stack.forget(self.key)

    # -- the handshake -----------------------------------------------------------------------------------

    async def connect(self) -> None:
        """Ask the proxy to connect; answer the SYN with what the proxy found."""
        try:
            self.reader, self.writer = await asyncio.wait_for(
                asyncio.open_connection(self.stack.proxy[0], self.stack.proxy[1]), CONNECT_TIMEOUT_S)
            self.writer.write(b"\x05\x01\x00")  # no authentication: the listener is the ssh client's, on loopback
            await self.writer.drain()
            if await asyncio.wait_for(self.reader.readexactly(2), CONNECT_TIMEOUT_S) != b"\x05\x00":
                raise ConnectionError("the proxy refuses \"no authentication\"")
            # the address the proxy must reach: text, as SOCKS5's IPv4 request carries it in binary
            self.writer.write(b"\x05\x01\x00\x01" + self.key[1] + struct.pack("!H", self.key[3]))
            await self.writer.drain()
            reply = await asyncio.wait_for(self.reader.readexactly(4), CONNECT_TIMEOUT_S)
            if reply[0] != 5 or reply[1] != 0:
                raise ConnectionRefusedError(f"the proxy could not connect (reply {reply[1]})")
            # then the address the proxy connected to, which is of no use here and must be consumed
            # entirely: a byte left behind would be read as the first byte of the stream
            if reply[3] == 1:
                await self.reader.readexactly(6)       # IPv4 address and port
            elif reply[3] == 4:
                await self.reader.readexactly(18)      # IPv6 address and port
            elif reply[3] == 3:
                await self.reader.readexactly(2 + (await self.reader.readexactly(1))[0])  # name and port
            else:
                raise ConnectionError("bad reply from the proxy")
        except asyncio.CancelledError:
            raise
        except (asyncio.TimeoutError, OSError, EOFError, asyncio.IncompleteReadError, ConnectionError) as exc:
            # the proxy could not connect: the application is told so (RST), as it would be without us
            self.stack.said(f"refused {self.where()}: {type(exc).__name__} {exc}")
            self.abort()
            return
        except Exception as exc:  # a defect in this stack: said, and the application is not left waiting
            self.stack.said(f"ERROR connecting {self.where()}: {type(exc).__name__}: {exc}")
            self.abort()
            return
        self.snd_nxt = self.snd_una = secrets.randbits(31) << 1
        self.stack.said(f"connected {self.where()}")
        self.send(SYN | ACK, mss=True)
        self.joined = True
        self.tasks = [asyncio.create_task(self.feed()), asyncio.create_task(self.pump())]

    # -- the application -> the proxy ----------------------------------------------------------------------

    async def feed(self) -> None:
        try:
            while True:
                if self.pending:
                    data = bytes(self.pending)
                    self.in_flight = len(data)
                    del self.pending[:]
                    self.writer.write(data)
                    await self.writer.drain()
                    self.in_flight = 0
                    self.send(ACK)  # the window is whole again
                elif self.fin_seen:
                    if not self.eof_sent:
                        self.writer.write_eof()
                        self.eof_sent = True
                    await self.acknowledged.wait()  # nothing more will come from the application
                    self.acknowledged.clear()
                else:
                    await self.wake.wait()
                    self.wake.clear()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.stack.said(f"flow {self.where()} ended from the application's side: {type(exc).__name__}")
            self.abort()  # the proxy connection is gone: so is this, as far as the application knows

    # -- the proxy -> the application ----------------------------------------------------------------------

    async def pump(self) -> None:
        try:
            while True:
                allowed = self.peer_win - (self.snd_nxt - self.snd_una)
                if allowed <= 0:
                    self.acknowledged.clear()
                    await self.acknowledged.wait()
                    continue
                chunk = await self.reader.read(min(allowed, MAX_SEGMENT))
                if not chunk:
                    self.send(FIN | ACK)
                    self.fin_sent = True
                    if self.fin_seen:
                        self.closed_at = time.monotonic() + CLOSED_LINGER_S
                    else:
                        self.half_closed_at = time.monotonic() + HALF_OPEN_MAX_S  # the application may never close
                    return
                for at in range(0, len(chunk), self.mss):
                    piece = chunk[at:at + self.mss]
                    self.send(ACK | (PSH if at + len(piece) == len(chunk) else 0), piece)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.stack.said(f"flow {self.where()} ended from the proxy's side: {type(exc).__name__}")
            self.abort()

    # -- what the application sends ------------------------------------------------------------------------

    def receive(self, packet: Packet) -> None:
        """A segment from the application that is not a SYN or an RST."""
        if packet.ack > self.snd_una:
            self.snd_una = packet.ack
            self.acknowledged.set()
        self.peer_win = max(0, packet.window)
        size = len(packet.payload)
        if size and packet.seq == self.rcv_nxt:
            self.pending += packet.payload      # acknowledged below before the proxy has it: the window
            self.rcv_nxt += size                # shrinks by what is waiting, so nothing piles up
            self.wake.set()
        # (a segment outside the window, or a retransmission: the acknowledgement below covers it)
        if packet.flags & FIN and not self.fin_seen and packet.seq + size == self.rcv_nxt:
            self.fin_seen = True                # every byte before it has been taken
            self.rcv_nxt += 1
            self.wake.set()
            self.half_closed_at = time.monotonic() + HALF_OPEN_MAX_S
        if self.fin_sent and not self.fin_acked and packet.ack >= self.snd_nxt:
            self.fin_acked = True               # the application took our FIN
            if self.fin_seen:
                self.closed_at = time.monotonic() + CLOSED_LINGER_S
        self.send(ACK)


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
    def __init__(self, device: str, proxy: tuple[str, int], *, fd: int | None = None, trace: bool = False) -> None:
        self.device = device
        self.proxy = proxy
        self.fd = fd if fd is not None else open_tun(device)
        self.flows: dict[tuple, Flow] = {}
        self._ident = 0
        self.errors = 0
        self.trace = trace  # one line per packet and per decision, for the lab and for a tunnel that misbehaves

    # -- the TUN -----------------------------------------------------------------------------------------

    def write(self, packet: bytes) -> None:
        self._ident = (self._ident + 1) & 0xFFFF
        try:
            os.write(self.fd, packet)
            if self.trace:
                self.said("out " + _describe(packet))
        except BlockingIOError:
            pass  # the kernel's queue is full: the application's TCP will retransmit
        except OSError as exc:
            self.errors += 1
            if self.errors <= 5:
                self.said(f"ERROR writing to {self.device}: {exc}")  # the kernel refused the packet

    def said(self, line: str) -> None:
        print(f"[pivot-tun] {line}", file=sys.stderr, flush=True)

    def forget(self, key: tuple) -> None:
        self.flows.pop(key, None)

    def handle(self, raw: bytes) -> None:
        if self.trace:
            self.said("in  " + _describe(raw))
        try:
            packet = Packet(raw)
        except (ValueError, struct.error):
            return  # not TCP over IPv4: UDP and ICMP are dropped here
        key = (packet.src, packet.dst, packet.sport, packet.dport)
        flow = self.flows.get(key)
        if packet.flags & SYN and not packet.flags & ACK and flow is not None and flow.joined:
            flow.send(SYN | ACK, mss=True)  # our first answer was lost (the kernel's queue was full)
            return
        if packet.flags & RST:
            if flow is not None:
                flow.drop()
            return
        if packet.flags & SYN and not packet.flags & ACK:
            if flow is not None:
                return  # a retransmitted SYN while the proxy is still connecting
            if self.connecting() >= CONNECTING_MAX:
                return  # nothing is said until a slot is free: "filtered", not a guess
            self.flows[key] = Flow(self, key, packet.seq + 1, mss_of(packet.options))
            self.flows[key].tasks = [asyncio.create_task(self.flows[key].connect())]
            return
        if flow is None or flow.reader is None:
            # a connection we do not have (it ended, or the stack restarted): say so instead of silence
            if packet.flags & ACK:
                ended = packet.seq + len(packet.payload) + (1 if packet.flags & (SYN | FIN) else 0)
                self.write(build(packet.dst, packet.src, packet.dport, packet.sport, packet.ack, ended, RST | ACK, 0,
                                 identity=self._ident))
            return
        flow.receive(packet)

    def connecting(self) -> int:
        return sum(1 for flow in self.flows.values() if not flow.joined)

    def sweep(self) -> None:
        """Forget the flows whose connection ended on both sides and have been acknowledged."""
        now = time.monotonic()
        for key, flow in list(self.flows.items()):
            if flow.closed_at is not None and now > flow.closed_at:
                flow.drop()
            elif flow.half_closed_at is not None and now > flow.half_closed_at:
                flow.abort()  # the application closed, and the proxy's side never did

    # -- the loop ------------------------------------------------------------------------------------------

    async def run(self) -> None:
        loop = asyncio.get_running_loop()
        # one read from the TUN is one packet, so one data_received call is one packet
        transport, _ = await loop.connect_read_pipe(
            lambda: _TunReader(self), os.fdopen(self.fd, "rb", buffering=0))
        try:
            while True:
                await asyncio.sleep(1.0)
                self.sweep()
        finally:
            for flow in list(self.flows.values()):
                flow.abort()
            transport.close()
            os.close(self.fd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pivot-tun", description="an honest TUN-to-SOCKS5 stack (TCP over IPv4)")
    parser.add_argument("--device", required=True, help="the TUN the gate made (pivot0, ...)")
    parser.add_argument("--proxy", default="127.0.0.1:10800", help="the SOCKS5 listener of the ssh client")
    parser.add_argument("--trace", action="store_true", help="say every packet and every decision on stderr")
    options = parser.parse_args(argv)
    host, _, port = options.proxy.rpartition(":")
    try:
        stack = TunStack(options.device, (host or "127.0.0.1", int(port)), trace=options.trace)
    except OSError as exc:
        print(f"pivot-tun: could not attach to {options.device}: {exc}", file=sys.stderr)
        return 1
    asyncio.run(stack.run())
    return 0


if __name__ == "__main__":
    sys.exit(main())
