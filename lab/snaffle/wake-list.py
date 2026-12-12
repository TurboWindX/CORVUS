"""Get the lab's Samba to answer its share list, for lab/snaffle/check.sh. Lab only.

    /opt/impacket/bin/python wake-list.py <lab ip> [password] [rounds]

The lab's Samba starts its RPC worker (samba-dcerpcd) on demand, and the worker fails to bind
the srvsvc pipe's socket ("Interrupted system call") on nearly every start, after which the host
answers STATUS_OBJECT_NAME_NOT_FOUND. Once, on 2026-12-12, twelve requests from twelve separate
containers at once got one worker that bound it (1 of 12), and that worker then served the share
list until it idled out, about seven minutes later. So this asks for the share list from twelve
processes at a time, up to `rounds` rounds, and exits 0 as soon as one answer came.

It is a coin flip with long odds, and it has only ever taken from SEPARATE containers: twice in
eight bursts of twelve `docker run` at once (1 of 12 each time; lab/snaffle/wake.sh does that).
From inside one container it never took, in seventeen rounds of twelve -- threads or processes,
with and without CPU load in the server's container. When it does not take, the check says the
listing case is not shown and ends with exit 2.

    python wake-list.py 172.30.0.2 P@ss-w0rd-7 4
"""

from __future__ import annotations

import multiprocessing
import sys

from impacket.smbconnection import SMBConnection

AT_ONCE = 12


def ask(host: str, password: str) -> int:
    conn = SMBConnection(host, host, sess_port=445, timeout=20)
    try:
        conn.login("jdoe", password, "")
        return len(conn.listShares())
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001 -- closing a refused session is best effort
            pass


def main() -> int:
    host = sys.argv[1]
    password = sys.argv[2] if len(sys.argv) > 2 else "P@ss-w0rd-7"
    rounds = int(sys.argv[3]) if len(sys.argv) > 3 else 4
    got = False
    for number in range(1, rounds + 1):
        with multiprocessing.get_context("fork").Pool(AT_ONCE) as pool:
            answers = pool.map(_quiet, [(host, password)] * AT_ONCE)
        served = [n for n in answers if n is not None]
        print("round %d: %d of %d requests were answered with a share list%s" % (
            number, len(served), AT_ONCE, " (%d shares)" % served[0] if served else ""))
        if served:
            got = True
            break
    if not got:
        print("the share list was not served in %d rounds: the host will be seen as refusing to list" % rounds)
    return 0 if got else 1


def _quiet(args: tuple[str, str]) -> int | None:
    try:
        return ask(*args)
    except Exception:  # noqa: BLE001 -- a refused request is the usual case here
        return None


if __name__ == "__main__":
    sys.exit(main())
