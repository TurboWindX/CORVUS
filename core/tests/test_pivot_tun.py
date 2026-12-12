"""pivot_tun.py, the TUN side of an `ssh` pivot, against the three ways it could be broken or made
to lie: sequence numbers that wrap, a sender that waits for good, and a proxy that fails in a way
that is not the target's answer.

No TUN and no kernel here. The application's side of a connection is `App`, which writes packets
into `stack.handle` as the kernel would and reads what the stack wrote; the ssh client's `-D`
listener is `Proxy`, a SOCKS5 server on loopback; time is a clock the test moves, and the
deadlines are looked at when the test says so (`stack.tick()`). What only a kernel can show is
for lab/pivot/selftest.py.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
import time
from collections import Counter

import pytest

from turboharness import pivot_tun as pt
from turboharness.pivot_tun import ACK, FIN, PSH, RST, SYN, seq_add, seq_diff

CLIENT = socket.inet_aton("198.18.0.1")   # the gate's address on an SSH pivot's TUN
TARGET = socket.inet_aton("10.220.2.10")
BOUND = b"\x7f\x00\x00\x01\x00\x00"       # the address and port a SOCKS5 reply ends with


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class Wire:
    """What the stack wrote to the TUN. `lose` packets are refused first, as a full queue does."""

    def __init__(self) -> None:
        self.packets: list[bytes] = []
        self.lose = 0

    def write(self, packet: bytes) -> bool:
        if self.lose:
            self.lose -= 1
            return False
        self.packets.append(packet)
        return True


class Conn:
    """One connection the proxy made for the stack: what came through it, and its other end."""

    def __init__(self, reader, writer) -> None:
        self.reader, self.writer = reader, writer
        self.received = bytearray()
        self.eof = False

    async def read(self) -> None:
        with contextlib.suppress(ConnectionError):
            while chunk := await self.reader.read(65536):
                self.received += chunk
        self.eof = True

    def send(self, data: bytes) -> None:
        self.writer.write(data)

    def close(self) -> None:
        self.writer.close()


class Proxy:
    """A SOCKS5 server on loopback. `answer` is what it does with a CONNECT: "connect", a SOCKS5
    failure code, "close" (no reply: what ssh -D does when the channel cannot be opened), "die"
    (the same, and the listener is gone: an ssh client that ended), "partial", "no-auth", "mute".
    While `hold` is set, a request waits for `release()`."""

    def __init__(self, answer="connect") -> None:
        self.answer = answer
        self.accepted = 0
        self.requests: list[bytes] = []
        self.conns: list[Conn] = []
        self.gate = asyncio.Event()
        self.gate.set()
        self.server = None
        self.port = 0

    async def start(self) -> "Proxy":
        self.server = await asyncio.start_server(self.serve, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    def hold(self) -> None:
        self.gate.clear()

    def release(self) -> None:
        self.gate.set()

    async def serve(self, reader, writer) -> None:
        self.accepted += 1
        try:
            await reader.readexactly(3)
            writer.write(b"\x05\xff" if self.answer == "no-auth" else b"\x05\x00")
            request = await reader.readexactly(10)  # a greeting alone (the stack asking "are you there") ends here
            self.requests.append(request)
            await self.gate.wait()
            answer = self.answer
            if answer == "mute":
                await asyncio.sleep(3600)
            elif answer == "die":
                self.server.close()
            elif answer == "partial":
                writer.write(b"\x05\x00")
            elif isinstance(answer, int):
                writer.write(bytes([5, answer, 0, 1]) + BOUND)
            elif answer == "connect":
                writer.write(b"\x05\x00\x00\x01" + BOUND)
                conn = Conn(reader, writer)
                self.conns.append(conn)
                await conn.read()
                return
            await writer.drain()
            writer.close()
        except (asyncio.IncompleteReadError, ConnectionError):
            with contextlib.suppress(Exception):
                writer.close()

    async def stop(self) -> None:
        self.server.close()
        for conn in self.conns:
            conn.close()


class App:
    """The application's end of one connection, spoken as its kernel would."""

    def __init__(self, stack, wire: Wire, *, port: int = 445, sport: int = 40000, isn: int = 1000,
                 window: int = 65535, mss: int = 1460) -> None:
        self.stack, self.wire = stack, wire
        self.port, self.sport, self.isn, self.window, self.mss = port, sport, isn, window, mss
        self.key = (CLIENT, TARGET, sport, port)
        self.snd_nxt = isn
        self.rcv_nxt = 0
        self.got = bytearray()   # what the stack delivered, in order
        self.fin = False         # the stack closed its side
        self.resets = 0
        self.synacks: list[pt.Packet] = []
        self.seen = 0

    @property
    def flow(self):
        return self.stack.flows.get(self.key)

    def raw(self, flags: int, payload: bytes = b"", *, seq: int | None = None, ack: int | None = None,
            window: int | None = None) -> None:
        self.stack.handle(pt.build(
            CLIENT, TARGET, self.sport, self.port, self.snd_nxt if seq is None else seq,
            self.rcv_nxt if ack is None else ack, flags, self.window if window is None else window, payload,
            mss=self.mss if flags & SYN else None))

    def syn(self) -> None:
        self.raw(SYN, seq=self.isn, ack=0)
        self.snd_nxt = seq_add(self.isn, 1)

    def ack(self, window: int | None = None) -> None:
        if window is not None:
            self.window = window
        self.raw(ACK)

    def send(self, data: bytes) -> None:
        self.raw(ACK | PSH, data)
        self.snd_nxt = seq_add(self.snd_nxt, len(data))

    def close(self) -> None:
        self.raw(FIN | ACK)
        self.snd_nxt = seq_add(self.snd_nxt, 1)

    def read(self) -> list[pt.Packet]:
        """Take what the stack wrote for this connection since the last read, as a kernel would:
        data in order is kept, the rest is only returned."""
        new = []
        while self.seen < len(self.wire.packets):
            packet = pt.Packet(self.wire.packets[self.seen])
            self.seen += 1
            if (packet.dport, packet.sport) != (self.sport, self.port):
                continue
            new.append(packet)
            if packet.flags & RST:
                self.resets += 1
            elif packet.flags & SYN:
                self.synacks.append(packet)
                self.rcv_nxt = seq_add(packet.seq, 1)
            else:
                if packet.payload and packet.seq == self.rcv_nxt:
                    self.got += packet.payload
                    self.rcv_nxt = seq_add(self.rcv_nxt, len(packet.payload))
                if packet.flags & FIN and seq_add(packet.seq, len(packet.payload)) == self.rcv_nxt:
                    self.fin = True
                    self.rcv_nxt = seq_add(self.rcv_nxt, 1)
        return new

    def take(self) -> bool:
        """Read, and acknowledge when something came. True when something did."""
        new = self.read()
        if any(packet.payload or packet.flags & FIN for packet in new):
            self.ack()
        return bool(new)


async def until(condition, seconds: float = 5.0) -> None:
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "it did not happen in time"
        await asyncio.sleep(0.003)


async def quiet(seconds: float = 0.05) -> None:
    """Long enough for anything that was going to happen on loopback to have happened."""
    await asyncio.sleep(seconds)


class Rig:
    def __init__(self, answer="connect", *, isn: int | None = None) -> None:
        self.answer, self.isn = answer, isn

    async def __aenter__(self) -> "Rig":
        self.proxy = await Proxy(self.answer).start()
        self.clock, self.wire = Clock(), Wire()
        self.stack = pt.TunStack("pivot0", ("127.0.0.1", self.proxy.port), fd=-1, clock=self.clock)
        self.stack.write = self.wire.write
        self.stack.said = lambda line: None
        if self.isn is not None:
            self.stack.isn = lambda: self.isn
        return self

    async def __aexit__(self, *exc) -> None:
        for flow in list(self.stack.flows.values()):
            flow.drop()
        await self.proxy.stop()
        await asyncio.sleep(0)

    def app(self, **how) -> App:
        return App(self.stack, self.wire, **how)

    async def established(self, **how) -> App:
        """A connection with the handshake done: SYN, the proxy connects, SYN-ACK, ACK."""
        app = self.app(**how)
        app.syn()
        await until(lambda: app.read() or app.synacks)
        app.ack()
        app.read()   # the stack acknowledges every segment, this one too
        return app

    def counts_hold(self) -> None:
        """The counters the limits are read from say what the table holds."""
        held = Counter(flow.phase for flow in self.stack.flows.values())
        for phase in ("connecting", "joined", "lingering"):
            assert self.stack.count[phase] == held[phase], (phase, self.stack.count, held)
        assert self.stack.connecting() == held["connecting"]


def run(scenario) -> None:
    asyncio.run(scenario())


# -- 1. sequence numbers ---------------------------------------------------------------------------------


def test_sequence_numbers_are_compared_modulo_2_to_the_32():
    top = pt.SEQ_MOD
    assert seq_add(top - 1, 1) == 0 and seq_add(0, -1) == top - 1 and seq_add(top - 5, 15) == 10
    assert seq_diff(5, top - 5) == 10 and seq_diff(top - 5, 5) == -10   # across the wrap, both ways
    assert seq_diff(7, 7) == 0 and seq_diff(100, 40) == 60 and seq_diff(40, 100) == -60
    assert seq_diff(1 << 31, 0) == -(1 << 31) and seq_diff((1 << 31) - 1, 0) == (1 << 31) - 1


def test_a_packet_built_is_the_packet_parsed_and_its_checksums_hold():
    raw = pt.build(CLIENT, TARGET, 40000, 445, pt.SEQ_MOD - 1, 77, ACK | PSH, 60000, b"payload", mss=None)
    packet = pt.Packet(raw)
    assert (packet.src, packet.dst, packet.sport, packet.dport) == (CLIENT, TARGET, 40000, 445)
    assert (packet.seq, packet.ack, packet.flags, packet.window, packet.payload) == (pt.SEQ_MOD - 1, 77, 0x18, 60000, b"payload")
    assert pt.checksum(raw[:20]) == 0 and pt.tcp_checksum(CLIENT, TARGET, raw[20:]) == 0
    syn = pt.Packet(pt.build(CLIENT, TARGET, 1, 2, 0, 0, SYN, 1, mss=1460))
    assert pt.mss_of(syn.options) == 1460
    assert pt.mss_of(b"") == 536 and pt.mss_of(b"\x01\x01\x02\x04\x05\xb4") == 1460  # past two NOPs
    assert pt.mss_of(b"\x02") == 536 and pt.mss_of(b"\x02\x04\x05") == 536           # cut short: no crash


def test_a_flow_carries_data_past_the_wrap_in_both_directions():
    """Both first sequence numbers are a few hundred bytes under 2**32, and 200 KiB goes each way.
    Before, the counters ran past 2**32 while the wire did not, and the flow stopped for good."""
    async def scenario():
        async with Rig(isn=pt.SEQ_MOD - 500) as rig:
            app = await rig.established(isn=pt.SEQ_MOD - 1000)
            flow = app.flow
            await until(lambda: rig.proxy.conns)
            conn = rig.proxy.conns[0]
            assert app.synacks[0].seq == pt.SEQ_MOD - 500 and app.synacks[0].ack == pt.SEQ_MOD - 999
            down = bytes(range(256)) * 800   # 204800 bytes: several windows, across our wrap
            conn.send(down)
            await until(lambda: app.take() and len(app.got) == len(down))
            assert bytes(app.got) == down
            assert flow.snd_una == seq_add(pt.SEQ_MOD - 499, len(down)) < 300000  # it wrapped, and is small
            assert not flow.out and flow.sent == 0
            up = bytes(reversed(range(256))) * 800
            for at in range(0, len(up), 1460):
                app.send(up[at:at + 1460])
                if at % (20 * 1460) == 0:  # stay inside the window the stack advertises
                    await until(lambda: len(conn.received) >= at)
            await until(lambda: len(conn.received) == len(up))
            assert bytes(conn.received) == up
            assert flow.rcv_nxt == seq_add(pt.SEQ_MOD - 999, len(up)) < 300000
            seqs = [pt.Packet(raw).seq for raw in rig.wire.packets]
            assert max(seqs) > pt.SEQ_MOD - 600 and min(seqs) < 2000  # the wire really crossed zero
            rig.counts_hold()

    run(scenario)


def test_an_acknowledgement_from_before_is_not_taken_as_new_and_neither_is_one_from_the_future():
    async def scenario():
        async with Rig(isn=pt.SEQ_MOD - 2000) as rig:
            app = await rig.established()
            await until(lambda: rig.proxy.conns)
            conn = rig.proxy.conns[0]
            conn.send(b"a" * 4000)   # crosses the wrap: snd_una ends up small once acknowledged
            await until(lambda: app.take() and len(app.got) == 4000)
            flow = app.flow
            conn.send(b"b" * 5000)
            await until(lambda: flow.sent == 5000)
            una, window = flow.snd_una, flow.peer_win
            assert una == 2001  # 2**32 - 1999 + 4000, wrapped: a number every old acknowledgement is "above"
            # an acknowledgement from before the wrap: numerically far above snd_una, and not new
            app.raw(ACK, ack=seq_add(una, -100), window=0)
            assert (flow.snd_una, flow.sent, len(flow.out), flow.peer_win) == (una, 5000, 5000, window)
            # ... and one of bytes that were never sent
            app.raw(ACK, ack=seq_add(flow.snd_nxt, 10), window=0)
            assert (flow.snd_una, flow.sent, len(flow.out), flow.peer_win) == (una, 5000, 5000, window)
            # a real one takes exactly what it names
            app.raw(ACK, ack=seq_add(una, 1000))
            assert (flow.snd_una, flow.sent, len(flow.out)) == (una + 1000, 4000, 4000)

    run(scenario)


# -- 2. the sender does not wait for good ----------------------------------------------------------------


def test_a_window_that_opens_wakes_the_sender_without_a_new_acknowledgement():
    """The application's window is shut, everything sent is acknowledged, and then the window
    opens: an ACK with the same number and a larger window. Before, only a larger number woke the
    sender, and the flow waited for ever."""
    async def scenario():
        async with Rig() as rig:
            app = rig.app(window=0)
            app.syn()
            await until(lambda: app.read() or app.synacks)
            app.ack()   # the handshake, with a window of nothing
            await until(lambda: rig.proxy.conns)
            rig.proxy.conns[0].send(b"hello, application")
            await until(lambda: len(app.flow.out) == 18)
            await quiet()
            assert not [p for p in app.read() if p.payload]   # nothing goes into a shut window
            assert app.flow.persist_at is not None and app.flow.rto_at is None
            app.ack(window=1000)   # the same acknowledgement number: only the window moved
            assert b"".join(p.payload for p in app.read()) == b"hello, application"
            assert app.flow.persist_at is None and app.flow.rto_at is not None

    run(scenario)


def test_a_shut_window_is_asked_for_again_and_the_wait_doubles_to_its_limit():
    async def scenario():
        async with Rig() as rig:
            app = rig.app(window=0)
            app.syn()
            await until(lambda: app.read() or app.synacks)
            app.ack()
            await until(lambda: rig.proxy.conns)
            rig.proxy.conns[0].send(b"x" * 100)
            flow = app.flow
            await until(lambda: len(flow.out) == 100)
            app.read()
            waits = []
            for _ in range(6):
                wait = flow.persist_at - rig.clock.now
                waits.append(round(wait, 3))
                rig.clock.advance(wait - 0.01)
                rig.stack.tick()
                assert app.read() == []   # not before its time
                rig.clock.advance(0.02)
                rig.stack.tick()
                (probe,) = app.read()
                # an empty segment one byte behind: what the kernel answers with its window
                assert probe.flags == ACK and not probe.payload and probe.seq == seq_add(flow.snd_nxt, -1)
            assert waits == [1.0, 2.0, 4.0, 8.0, 8.0, 8.0]
            assert flow.phase == "joined"   # a shut window is never a reason to give the flow up
            app.ack(window=50)   # the answer to a probe: the window, open a little
            assert b"".join(p.payload for p in app.read()) == b"x" * 50

    run(scenario)


def test_what_is_not_acknowledged_is_sent_again_and_the_flow_is_reset_when_nobody_answers():
    async def scenario():
        async with Rig() as rig:
            app = await rig.established()
            await until(lambda: rig.proxy.conns)
            conn = rig.proxy.conns[0]
            conn.send(b"z" * 3000)
            flow = app.flow
            await until(lambda: flow.sent == 3000)
            first = [(p.seq, p.payload) for p in app.read() if p.payload]
            assert len(first) == 3 and sum(len(payload) for _, payload in first) == 3000
            rig.clock.advance(pt.RTO_INITIAL_S - 0.01)
            rig.stack.tick()
            assert app.read() == []
            waits = []
            for attempt in range(pt.RETRANSMIT_MAX):
                due = flow.rto_at - rig.clock.now
                waits.append(round(due, 2))
                rig.clock.advance(due + 0.001)
                rig.stack.tick()
                again = [(p.seq, p.payload) for p in app.read()]
                assert again == first, attempt   # the same bytes at the same sequence numbers
            assert waits[1:] == [0.6, 1.2, 2.4, 4.8, 5.0, 5.0, 5.0] and flow.phase == "joined"
            rig.clock.advance(pt.RTO_MAX_S + 0.001)
            rig.stack.tick()   # and after the last try: reset, forgotten, the proxy's connection closed
            (reset,) = app.read()
            assert reset.flags == RST | ACK and reset.seq == flow.snd_nxt
            assert rig.stack.flows == {} and flow.phase == "gone"
            await until(lambda: conn.eof)
            rig.counts_hold()

    run(scenario)


def test_an_acknowledgement_ends_the_retransmission_and_starts_the_wait_again():
    async def scenario():
        async with Rig() as rig:
            app = await rig.established()
            await until(lambda: rig.proxy.conns)
            rig.proxy.conns[0].send(b"q" * 2000)
            flow = app.flow
            await until(lambda: flow.sent == 2000)
            app.read()
            for _ in range(3):
                rig.clock.advance(flow.rto_at - rig.clock.now + 0.001)
                rig.stack.tick()
            assert flow.tries == 3 and flow.rto == 2.4
            app.read()
            app.raw(ACK, ack=seq_add(flow.snd_una, 1460))   # the first segment arrived after all
            assert (flow.tries, flow.rto, flow.sent) == (0, pt.RTO_INITIAL_S, 540)
            assert flow.rto_at == rig.clock.now + pt.RTO_INITIAL_S   # 540 bytes are still in flight
            app.raw(ACK, ack=flow.snd_nxt)
            assert flow.rto_at is None and flow.sent == 0 and not flow.out
            app.read()
            rig.clock.advance(60)
            rig.stack.tick()
            assert app.read() == [] and flow.phase == "joined"   # nothing in flight: nothing to send again

    run(scenario)


def test_a_segment_the_tun_refused_is_sent_again_at_the_next_pass():
    async def scenario():
        async with Rig() as rig:
            app = await rig.established()
            await until(lambda: rig.proxy.conns)
            rig.wire.lose = 1   # the kernel's queue is full for one packet
            rig.proxy.conns[0].send(b"once")
            flow = app.flow
            await until(lambda: flow.sent == 4)
            assert app.read() == [] and flow.rto_at == rig.clock.now + pt.TICK_S
            rig.clock.advance(pt.TICK_S)
            rig.stack.tick()
            (again,) = app.read()
            assert again.payload == b"once" and again.seq == flow.snd_una

    run(scenario)


def test_a_lost_syn_ack_is_sent_again_by_the_timer_and_by_the_application_asking():
    async def scenario():
        async with Rig(isn=5000) as rig:
            app = rig.app()
            rig.wire.lose = 1
            app.syn()
            await until(lambda: app.flow is not None and app.flow.joined)
            assert rig.wire.packets == []   # our answer did not reach the TUN
            rig.clock.advance(pt.TICK_S)
            rig.stack.tick()
            (synack,) = app.read()
            assert synack.flags == SYN | ACK and synack.seq == 5000 and synack.ack == 1001
            app.raw(SYN, seq=app.isn, ack=0)   # the application asks again: the same answer, not a new number
            (again,) = app.read()
            assert (again.flags, again.seq, again.ack) == (SYN | ACK, 5000, 1001)
            app.ack()
            assert app.flow.syn_acked and app.flow.rto_at is None
            app.raw(SYN, seq=app.isn, ack=0)   # an old copy of the SYN, after the handshake: not answered with a SYN-ACK
            assert not [p for p in app.read() if p.flags & SYN]
            assert rig.proxy.accepted == 1

    run(scenario)


def test_the_real_write_reports_a_packet_the_kernel_did_not_take(monkeypatch):
    stack = pt.TunStack("pivot0", ("127.0.0.1", 1), fd=-1)
    stack.said = lambda line: None

    def full(fd, data):
        raise BlockingIOError(11, "Resource temporarily unavailable")

    def broken(fd, data):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(pt.os, "write", full)
    assert stack.write(b"packet") is False and stack.dropped == 1
    monkeypatch.setattr(pt.os, "write", broken)
    assert stack.write(b"packet") is False and stack.errors == 1
    monkeypatch.setattr(pt.os, "write", lambda fd, data: len(data))
    assert stack.write(b"packet") is True


def test_the_fin_waits_for_a_window_like_a_byte_would():
    async def scenario():
        async with Rig() as rig:
            app = rig.app(window=0)
            app.syn()
            await until(lambda: app.read() or app.synacks)
            app.ack()
            await until(lambda: rig.proxy.conns)
            rig.proxy.conns[0].close()   # the target closes at once
            flow = app.flow
            await until(lambda: flow.proxy_eof)
            assert not [p for p in app.read() if p.flags & FIN]
            assert not flow.fin_sent and flow.persist_at is not None and app.read() == []
            app.ack(window=100)
            (fin,) = [p for p in app.read() if p.flags & FIN]   # (the other packet acknowledges the window update)
            assert fin.flags == FIN | ACK and flow.fin_sent and app.fin

    run(scenario)


# -- 3. what the application is told about a connection that failed --------------------------------------


def test_a_syn_is_answered_only_after_the_proxy_connected():
    async def scenario():
        async with Rig() as rig:
            rig.proxy.hold()
            app = rig.app()
            app.syn()
            await until(lambda: rig.proxy.requests)
            await quiet()
            assert rig.wire.packets == [] and rig.stack.connecting() == 1
            assert rig.proxy.requests == [b"\x05\x01\x00\x01" + TARGET + b"\x01\xbd"]
            app.raw(ACK | PSH, b"early")   # nothing is said on a connection the proxy has not answered for
            assert rig.wire.packets == []
            rig.proxy.release()
            await until(lambda: app.read())
            assert app.synacks[0].flags == SYN | ACK and app.synacks[0].ack == 1001
            rig.counts_hold()

    run(scenario)


def test_a_refusal_the_proxy_states_is_passed_on_as_rst():
    async def scenario():
        async with Rig(5) as rig:   # SOCKS5 reply 5: connection refused
            app = rig.app()
            app.syn()
            await until(lambda: app.read())
            (reset,) = rig.wire.packets
            reset = pt.Packet(reset)
            assert reset.flags == RST | ACK and reset.seq == 0 and reset.ack == 1001
            assert rig.stack.flows == {} and rig.proxy.accepted == 1   # stated: the proxy is not asked twice
            rig.counts_hold()

    run(scenario)


def test_a_connection_closed_before_any_reply_is_a_refusal_when_the_proxy_is_still_there():
    """How OpenSSH's -D says "the channel could not be opened": no reply, the socket closed."""
    async def scenario():
        async with Rig("close") as rig:
            apps = [rig.app(port=1000 + n, sport=40000 + n) for n in range(20)]
            for app in apps:
                app.syn()
            await until(lambda: all(app.read() or app.resets for app in apps))
            assert [app.resets for app in apps] == [1] * 20 and rig.stack.flows == {}
            # the proxy was asked whether it is still there: more greetings than connections, and
            # one greeting served several refusals that came together
            assert 20 < rig.proxy.accepted < 40 and len(rig.proxy.requests) == 20
            rig.counts_hold()

    run(scenario)


def test_the_same_shape_is_silence_when_the_proxy_is_gone(monkeypatch):
    """An ssh client that died closes every waiting connection the way a refusal does. Passed on,
    that is "closed" for every port being asked about at that moment."""
    monkeypatch.setattr(pt, "PROBE_TIMEOUT_S", 0.3)

    async def scenario():
        async with Rig("die") as rig:
            app = rig.app()
            app.syn()
            await until(lambda: rig.stack.flows == {})
            assert rig.wire.packets == [] and app.resets == 0
            rig.counts_hold()

    run(scenario)


@pytest.mark.parametrize("answer", [1, 2, 3, 4, 6, 8, "partial", "no-auth"])
def test_any_other_failure_of_the_proxy_is_silence(answer):
    """General failure, not allowed, network or host unreachable, timed out, a reply cut short, a
    proxy that wants a login: none is the target refusing, so none is "closed"."""
    async def scenario():
        async with Rig(answer) as rig:
            app = rig.app()
            app.syn()
            await until(lambda: rig.stack.flows == {})
            await quiet(0.02)
            assert rig.wire.packets == []
            rig.counts_hold()

    run(scenario)


def test_a_proxy_that_is_not_there_or_never_answers_is_silence(monkeypatch):
    monkeypatch.setattr(pt, "CONNECT_TIMEOUT_S", 0.3)

    async def scenario():
        async with Rig("mute") as rig:
            app = rig.app()
            app.syn()
            await until(lambda: rig.proxy.requests)
            await until(lambda: rig.stack.flows == {})   # the time ran out: given up, and nothing said
            assert rig.wire.packets == []
            # ... and no listener at all (a descriptor that could not be had ends the same way)
            rig.stack.proxy = ("127.0.0.1", free_port())
            other = rig.app(port=22)
            other.syn()
            await until(lambda: rig.stack.flows == {})
            assert rig.wire.packets == []
            rig.counts_hold()

    run(scenario)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_the_canary_says_whether_the_proxy_opens_connections_at_all():
    async def scenario():
        proxy = await Proxy().start()
        assert await pt.canary(("127.0.0.1", proxy.port), "10.213.77.20:22") == ""
        assert proxy.requests == [b"\x05\x01\x00\x01" + socket.inet_aton("10.213.77.20") + b"\x00\x16"]
        proxy.answer = "close"   # a jump host that forbids forwarding closes every channel like this
        assert "without a reply" in await pt.canary(("127.0.0.1", proxy.port), "10.213.77.20:22")
        proxy.answer = 4
        assert "SOCKS5 reply 4" in await pt.canary(("127.0.0.1", proxy.port), "10.213.77.20:22")
        assert "not an IPv4 address" in await pt.canary(("127.0.0.1", proxy.port), "jump.example:22")
        await proxy.stop()

    run(scenario)


# -- 4. limits, and flows that end ------------------------------------------------------------------------


def test_at_most_so_many_connections_wait_for_the_proxy_and_the_rest_hear_nothing(monkeypatch):
    monkeypatch.setattr(pt, "CONNECTING_MAX", 3)

    async def scenario():
        async with Rig() as rig:
            rig.proxy.hold()
            apps = [rig.app(port=5000 + n, sport=41000 + n) for n in range(5)]
            for app in apps:
                app.syn()
            await until(lambda: len(rig.proxy.requests) == 3)
            await quiet()
            assert rig.stack.connecting() == 3 and len(rig.stack.flows) == 3 and rig.proxy.accepted == 3
            assert rig.wire.packets == [] and rig.stack.turned_away == 2
            rig.counts_hold()
            rig.proxy.release()
            await until(lambda: rig.stack.connecting() == 0)
            apps[3].syn()   # the application's own retransmission: there is room now
            await until(lambda: apps[3].read() and apps[3].synacks)
            assert rig.stack.count["joined"] == 4 and apps[4].read() == []
            rig.clock.advance(pt.CAP_SAID_EVERY_S + 1)
            said = []
            rig.stack.said = said.append
            rig.stack.tick()
            assert len(said) == 1 and "2 SYNs left unanswered" in said[0] and rig.stack.turned_away == 0
            rig.counts_hold()

    run(scenario)


def test_at_most_so_many_flows_hold_a_connection_and_a_closed_one_is_not_one_of_them(monkeypatch):
    monkeypatch.setattr(pt, "FLOWS_MAX", 2)

    async def scenario():
        async with Rig() as rig:
            first = await rig.established(port=1, sport=42001)
            await rig.established(port=2, sport=42002)
            third = rig.app(port=3, sport=42003)
            third.syn()
            await quiet()
            assert rig.proxy.accepted == 2 and third.read() == [] and rig.stack.live() == 2
            # the first closes on both sides: it lingers to answer a late FIN, and holds nothing
            await until(lambda: len(rig.proxy.conns) == 2)
            first.close()
            await until(lambda: any(c.eof for c in rig.proxy.conns))
            conn = next(c for c in rig.proxy.conns if c.eof)
            conn.close()
            await until(lambda: first.take() and first.fin)
            assert first.flow.phase == "lingering" and first.flow.closed_at == rig.clock.now + pt.CLOSED_LINGER_S
            assert rig.stack.live() == 1 and len(rig.stack.flows) == 2
            third.syn()
            await until(lambda: third.read() and third.synacks)
            rig.counts_hold()
            # a FIN sent again is acknowledged while the flow lingers, and then the flow is forgotten
            first.read()
            first.raw(FIN | ACK, seq=seq_add(first.snd_nxt, -1))
            (late,) = first.read()
            assert late.flags == ACK
            rig.clock.advance(pt.CLOSED_LINGER_S + 0.1)
            rig.stack.tick()
            assert first.flow is None and len(rig.stack.flows) == 2
            rig.counts_hold()

    run(scenario)


def test_a_flow_the_application_closed_is_asked_whether_it_is_still_there():
    """The application sent FIN and the target says nothing. A socket only shut for writing is
    still reading and answers: the flow stays. A socket that was closed is gone from the kernel
    after tcp_fin_timeout and nothing answers (the kernel would send RST, which ends the flow at
    once): the flow is reset and its connection through the proxy is given back."""
    async def scenario():
        async with Rig() as rig:
            app = await rig.established()
            await until(lambda: rig.proxy.conns)
            conn = rig.proxy.conns[0]
            app.send(b"request")
            app.close()
            await until(lambda: conn.eof and bytes(conn.received) == b"request")
            flow = app.flow
            assert flow.fin_seen and flow.half_closed_at == rig.clock.now + pt.HALF_CLOSED_IDLE_S
            app.read()
            rig.clock.advance(pt.HALF_CLOSED_IDLE_S - 1)
            rig.stack.tick()
            assert app.read() == []
            rig.clock.advance(1.1)
            rig.stack.tick()
            (probe,) = app.read()
            assert probe.flags == ACK and probe.seq == seq_add(flow.snd_nxt, -1) and flow.probes == 1
            app.ack()   # it is still there: another minute
            assert flow.probes == 0 and flow.half_closed_at == rig.clock.now + pt.HALF_CLOSED_IDLE_S
            app.read()
            conn.send(b"late answer")   # ... and what the target says in the end still arrives
            await until(lambda: app.take() and bytes(app.got) == b"late answer")
            # now nobody answers: asked twice, then reset
            app.read()
            rig.clock.advance(pt.HALF_CLOSED_IDLE_S + 0.1)
            rig.stack.tick()
            rig.clock.advance(pt.HALF_CLOSED_PROBE_S + 0.1)
            rig.stack.tick()
            assert [p.flags for p in app.read()] == [ACK, ACK] and flow.phase == "joined"
            rig.clock.advance(pt.HALF_CLOSED_PROBE_S + 0.1)
            rig.stack.tick()
            (reset,) = app.read()
            assert reset.flags == RST | ACK and rig.stack.flows == {}
            await until(lambda: rig.stack.count["joined"] == 0)
            rig.counts_hold()

    run(scenario)


def test_a_flow_the_target_closed_is_reset_when_the_application_never_closes():
    async def scenario():
        async with Rig() as rig:
            app = await rig.established()
            await until(lambda: rig.proxy.conns)
            rig.proxy.conns[0].close()
            await until(lambda: app.take() and app.fin)
            flow = app.flow
            assert flow.fin_acked and flow.phase == "joined" and flow.closed_at is None
            rig.clock.advance(pt.HALF_CLOSED_IDLE_S - 1)
            rig.stack.tick()
            assert flow.phase == "joined"
            app.read()
            rig.clock.advance(1.1)
            rig.stack.tick()   # a minute, not ten: nothing more can come from that side
            (reset,) = app.read()
            assert reset.flags == RST | ACK and rig.stack.flows == {}
            rig.counts_hold()

    run(scenario)


def test_a_reset_from_the_application_ends_the_flow_and_its_connection_through_the_proxy():
    async def scenario():
        async with Rig() as rig:
            app = await rig.established()
            await until(lambda: rig.proxy.conns)
            app.read()
            app.raw(RST)
            assert rig.stack.flows == {} and app.read() == []
            await until(lambda: rig.proxy.conns[0].eof)
            rig.counts_hold()

    run(scenario)


def test_a_new_syn_from_the_same_port_starts_over_where_that_is_what_it_means():
    async def scenario():
        async with Rig() as rig:
            # while the proxy is still connecting: the answer is for the SYN sent last
            rig.proxy.hold()
            app = rig.app(isn=1000)
            app.syn()
            await until(lambda: rig.proxy.requests)
            app.raw(SYN, seq=7000, ack=0)
            rig.proxy.release()
            await until(lambda: app.read())
            assert app.synacks[0].ack == 7001 and rig.proxy.accepted == 1
            # on a flow that is closed and only lingers: the next connection, with its own proxy connection
            app.snd_nxt = 7001
            app.ack()
            await until(lambda: rig.proxy.conns)
            app.close()
            await until(lambda: rig.proxy.conns[0].eof)
            rig.proxy.conns[0].close()
            await until(lambda: app.take() and app.fin)
            old = app.flow
            assert old.phase == "lingering"
            app.raw(SYN, seq=90000, ack=0)
            assert app.flow is not old and old.phase == "gone" and app.flow.phase == "connecting"
            await until(lambda: rig.proxy.accepted == 2)
            rig.counts_hold()

    run(scenario)


# -- 5. what the application sends -----------------------------------------------------------------------


def test_a_segment_sent_again_gives_only_its_new_bytes_and_one_ahead_is_not_taken():
    async def scenario():
        async with Rig() as rig:
            app = await rig.established()
            await until(lambda: rig.proxy.conns)
            conn = rig.proxy.conns[0]
            start = app.snd_nxt
            app.send(b"abcdef")
            app.read()
            app.raw(ACK | PSH, b"abcdefghi", seq=start)   # the kernel sends it again, with more at the end
            (answer,) = app.read()
            assert answer.ack == start + 9 and app.flow.rcv_nxt == start + 9
            app.raw(ACK | PSH, b"zzz", seq=start + 50)    # ahead of what we have: not taken, and said so
            (answer,) = app.read()
            assert answer.ack == start + 9
            app.raw(ACK | PSH, b"abc", seq=start)         # wholly old
            (answer,) = app.read()
            assert answer.ack == start + 9
            await until(lambda: bytes(conn.received) == b"abcdefghi")

    run(scenario)


def test_what_does_not_fit_the_window_is_not_taken():
    """The window is what bounds the memory a flow can hold: a sender that ignores it (a tool
    writing its own packets) gets no further than a kernel would."""
    async def scenario():
        async with Rig() as rig:
            app = await rig.established(mss=65000)
            flow = app.flow
            start = app.snd_nxt
            app.raw(ACK, b"a" * 40000, seq=start)
            app.raw(ACK, b"b" * 40000, seq=start + 40000)   # 20000 of these fit
            assert flow.rcv_nxt == start + pt.RCV_WINDOW and len(flow.pending) == pt.RCV_WINDOW
            answers = app.read()
            assert answers[-1].ack == start + pt.RCV_WINDOW and answers[-1].window == 0
            app.raw(ACK, b"c" * 100, seq=start + pt.RCV_WINDOW)   # nothing fits now
            assert len(flow.pending) == pt.RCV_WINDOW
            await until(lambda: rig.proxy.conns and len(rig.proxy.conns[0].received) == pt.RCV_WINDOW)
            await until(lambda: app.read() and flow.window() == pt.RCV_WINDOW)   # taken by the proxy: whole again

    run(scenario)
