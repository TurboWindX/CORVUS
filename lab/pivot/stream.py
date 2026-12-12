#!/usr/bin/env python3
"""A byte stream over one TCP connection, long enough to wrap a sequence number.

  stream.py serve [port]              on the host behind the pivot: answers on port 8100
  stream.py get  <addr> [bytes]       through the tunnel: reads `bytes`, prints their sha256
  stream.py put  <addr> [bytes]       through the tunnel: sends `bytes`, prints the server's sha256
  stream.py late <addr> [bytes] [s]   through the tunnel: asks for `bytes`, reads nothing for `s`
                                      seconds, then reads it all and prints the sha256

One request, one TCP connection, so the bytes all cross the same flow: 4 GiB on one connection is
where a sequence number that does not wrap showed (the stack compared unbounded integers against
32-bit ones, and the flow stopped for good). The content is a fixed pattern generated at both ends,
so neither side holds the whole of it and there is no file to trust.

Protocol, plain lines: `GET <n>\\n` then n bytes and EOF; `PUT <n>\\n`, n bytes, EOF, then the
server's `sha256 of what it read`. Std-lib only, as the rest of the lab."""
from __future__ import annotations

import hashlib
import socket
import sys
import time

BLOCK = bytes(range(256)) * 64  # 16 KiB, the same at both ends


def chunks(total: int):
    done = 0
    while done < total:
        part = BLOCK[: min(len(BLOCK), total - done)]
        done += len(part)
        yield part


def serve(port: int) -> None:
    with socket.socket() as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("0.0.0.0", port))
        server.listen(8)
        while True:
            conn, _ = server.accept()
            with conn:
                conn.settimeout(600)
                head = b""
                while not head.endswith(b"\n"):
                    more = conn.recv(64)
                    if not more:
                        break
                    head += more
                kind, _, number = head.decode(errors="replace").strip().partition(" ")
                if kind == "GET" and number.isdigit():
                    for part in chunks(int(number)):
                        conn.sendall(part)
                elif kind == "PUT" and number.isdigit():
                    left, digest = int(number), hashlib.sha256()
                    while left:
                        data = conn.recv(min(1 << 16, left))
                        if not data:
                            break
                        left -= len(data)
                        digest.update(data)
                    conn.sendall((digest.hexdigest() if not left else f"short by {left}").encode() + b"\n")


def _dial(addr: str):
    host, _, port = addr.rpartition(":")
    sock = socket.create_connection((host, int(port or 8100)), timeout=600)
    return sock


def get(addr: str, total: int) -> str:
    digest = hashlib.sha256()
    with _dial(addr) as sock:
        sock.sendall(f"GET {total}\n".encode())
        left = total
        while left:
            data = sock.recv(min(1 << 16, left))
            if not data:
                break
            left -= len(data)
            digest.update(data)
    return digest.hexdigest() if not left else f"short by {left}"


def put(addr: str, total: int) -> str:
    with _dial(addr) as sock:
        sock.sendall(f"PUT {total}\n".encode())
        for part in chunks(total):
            sock.sendall(part)
        sock.shutdown(socket.SHUT_WR)
        return sock.recv(200).decode().strip()


def late(addr: str, total: int, seconds: float) -> str:
    """Ask for the bytes and read nothing for a while: the window closes, and has to open again."""
    with _dial(addr) as sock:
        sock.sendall(f"GET {total}\n".encode())
        time.sleep(seconds)
        digest, left = hashlib.sha256(), total
        while left:
            data = sock.recv(min(1 << 16, left))
            if not data:
                break
            left -= len(data)
            digest.update(data)
    return digest.hexdigest() if not left else f"short by {left}"


def expected(total: int) -> str:
    digest = hashlib.sha256()
    for part in chunks(total):
        digest.update(part)
    return digest.hexdigest()


def main() -> int:
    what, *rest = sys.argv[1:]
    if what == "serve":
        serve(int(rest[0]) if rest else 8100)
    elif what == "get":
        print(get(rest[0], int(rest[1])))
    elif what == "put":
        print(put(rest[0], int(rest[1])))
    elif what == "late":
        print(late(rest[0], int(rest[1]), float(rest[2])))
    elif what == "expect":
        print(expected(int(rest[0])))
    else:
        sys.exit(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main())
