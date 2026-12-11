"""Which reset the kernel honours on a socket that is still in SYN-SENT. Read-only as far as the
lab goes: it keeps a connect() waiting (to an address nothing answers), reads the SYN's initial
sequence off the TUN, and injects resets of seven shapes from a raw socket.

    docker run --rm -i --network container:th-pivotlab-gate-1 --cap-add NET_RAW --cap-add NET_ADMIN \
        -v "<repo>:/repo:ro" --entrypoint python th-pivotlab-tools - < lab/pivot/rst_probe.py

What it showed (2026-12-12, kernel 6.6): a bare RST is ignored in SYN-SENT, whatever its sequence
number; RST|ACK with the application's sequence plus one resets the socket, whatever the sequence
number. core/src/turboharness/pivot_tun.py sends the second shape, and until it did a closed port
read "filtered" through the SSH pivot and a live host with its ping ports closed read "down".
"""
import socket, struct, subprocess, sys, threading, time
sys.path.insert(0, "/repo/core/src")
from turboharness.pivot_tun import checksum, tcp_checksum
CLIENT, PEER, DPORT = "198.18.0.1", "10.215.120.99", 9999

def ip4(src, dst, tcp):
    total = 20 + len(tcp)
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 7, 0x4000, 64, 6, 0, socket.inet_aton(src), socket.inet_aton(dst))
    head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
    return head + tcp

def seg(sport, dport, seq, ack, flags, win):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, win, 0, 0)
    c = tcp_checksum(socket.inet_aton(PEER), socket.inet_aton(CLIENT), tcp)
    return ip4(PEER, CLIENT, tcp[:16] + struct.pack("!H", c) + tcp[18:])

def connect_and_time(label, make, delay):
    s = socket.socket(); s.settimeout(20); s.bind((CLIENT, 0))
    port = s.getsockname()[1]
    out = []
    def run():
        t = time.time()
        try: s.connect((PEER, DPORT)); out.append("ACCEPTED")
        except OSError as e: out.append(f"{type(e).__name__} after {time.time() - t:.2f}s")
    threading.Thread(target=run, daemon=True).start()
    time.sleep(delay)
    # the client's ISS: from the kernel's own SYN, read off its first retransmission interval is unknown,
    # so learn it from the SYN on the wire with a packet socket
    sniffer = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
    sniffer.settimeout(3)
    iss = None
    end = time.time() + 3
    while time.time() < end:
        try: raw = sniffer.recv(65535)
        except OSError: break
        # on a TUN the buffer starts at the IP header: protocol at 9, then TCP: sport 20, dport 22, seq 24, flags 33
        if len(raw) >= 40 and raw[9] == 6 and struct.unpack_from("!H", raw, 22)[0] == DPORT and struct.unpack_from("!H", raw, 20)[0] == port and raw[33] & 0x02:
            iss = struct.unpack_from("!I", raw, 24)[0]; break
    sniffer.close()
    if iss is None:
        out.append("could not read the SYN"); print(label, out); s.close(); return
    injector = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    for packet in make(iss, port):
        injector.sendto(packet, (CLIENT, 0))
    time.sleep(2.5)
    print(f"{label:34} -> {out[0] if out else 'still connecting'}", flush=True)
    s.close()

subprocess.run(["ip", "route", "replace", f"{PEER}/32", "dev", "pivot0"], capture_output=True)
variants = [
    ("RST seq=0 ack=ISS+1 (ours)",       lambda iss, p: [seg(DPORT, p, 0, iss + 1, 0x04, 0)]),
    ("RST|ACK seq=0 ack=ISS+1",          lambda iss, p: [seg(DPORT, p, 0, iss + 1, 0x14, 0)]),
    ("RST seq=ISS+1 ack=0",              lambda iss, p: [seg(DPORT, p, iss + 1, 0, 0x04, 0)]),
    ("RST|ACK seq=ISS+1 ack=ISS+1",      lambda iss, p: [seg(DPORT, p, iss + 1, iss + 1, 0x14, 0)]),
    ("RST|ACK seq=ISS ack=ISS+1",        lambda iss, p: [seg(DPORT, p, iss, iss + 1, 0x14, 0)]),
    ("RST|ACK seq=random ack=ISS+1",     lambda iss, p: [seg(DPORT, p, 0xdeadbeef, iss + 1, 0x14, 0)]),
    ("no RST (control)",                 lambda iss, p: []),
]
for label, make in variants:
    connect_and_time(label, make, 0.3)
