"""Run inside the lab's runner: what the lock allows right now, and the nmap jobs through a pivot.

    probe.py wait                       until the primary egress lock is up
    probe.py status                     the gate's view, pivots included
    probe.py tcp HOST:PORT...           what the runner can connect to
    probe.py fetch URL                  sha256 of what the URL returns, its size, and how long it took
    probe.py job MODE TARGET... [--ports 80,443] [--all-protocols]
                                        one nmap job; prints its argv and what it found
"""

from __future__ import annotations

import hashlib
import json
import socket
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

GATE = "http://127.0.0.1:8791/status"
JOBS = "http://10.215.250.3:8790/jobs"


def get(url: str, data: dict | None = None) -> tuple[int, object]:
    body = json.dumps(data).encode() if data is not None else None
    request = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=10) as reply:
            return reply.status, json.load(reply)
    except urllib.error.HTTPError as exc:
        return exc.code, json.load(exc)


def status() -> dict:
    return get(GATE)[1]


def tcp(where: str) -> str:
    host, port = where.rsplit(":", 1)
    try:
        with socket.create_connection((host, int(port)), timeout=4):
            return "CONNECTED"
    except OSError as exc:
        return f"no ({type(exc).__name__}{': ' + str(exc.errno) + ' ' + exc.strerror if exc.errno and type(exc) is OSError else ''})"


def fetch(url: str) -> str:
    started, digest, size = time.time(), hashlib.sha256(), 0
    with urllib.request.urlopen(url, timeout=120) as reply:
        while chunk := reply.read(1 << 16):
            digest.update(chunk)
            size += len(chunk)
    return f"{digest.hexdigest()} {size} bytes in {time.time() - started:.2f}s"


def job(mode: str, targets: list[str], ports: list[int] | None) -> dict:
    request: dict = {"mode": mode, "targets": targets, "profile": "fast"}
    if ports:
        request["ports"] = ports
    code, started = get(JOBS, request)
    if code != 200:
        return {"refused": started.get("detail"), "code": code}
    job_id = started["id"]  # type: ignore[index]
    while True:
        _, state = get(f"{JOBS}/{job_id}")
        if state["status"] != "running":  # type: ignore[index]
            break
        time.sleep(1)
    return {"argv": " ".join(started["argv"]), "state": state}  # type: ignore[index]


def found(state: dict) -> str:
    """What the nmap run reported: hosts up, and open ports per host."""
    try:
        root = ET.fromstring(state.get("stdout") or "")
    except ET.ParseError:
        return f"no XML to read ({(state.get('stderr') or '')[-200:]})"
    bits = []
    for host in root.findall("host"):
        address = next((a.get("addr") for a in host.findall("address") if a.get("addrtype") == "ipv4"), "?")
        up = host.find("status")
        opened = [p.get("portid") for p in host.findall("ports/port") if p.find("state") is not None and p.find("state").get("state") == "open"]
        bits.append(f"{address} {'up' if up is not None and up.get('state') == 'up' else 'down'} open={','.join(opened)}")
    return "; ".join(bits)


def main() -> None:
    what, rest = sys.argv[1], sys.argv[2:]
    if what == "wait":
        state = {}
        for _ in range(90):
            try:
                state = status()
            except (OSError, ValueError):
                state = {}
            if state.get("interface") and not state.get("problem"):
                break
            time.sleep(1)
        print(json.dumps({"interface": state.get("interface"), "problem": state.get("problem")}))
    elif what == "status":
        state = status()
        print(json.dumps({
            "interface": state.get("interface"), "problem": state.get("problem"),
            "blocked_packets": state.get("blocked_packets"),
            "pivots": [{**{k: p.get(k) for k in ("id", "interface", "state", "problem", "cidrs", "fingerprint", "hop", "via_pivot", "carrier", "transport")},
                      "agent_info": p.get("agent_info"), "log": [l for l in (p.get("log") or []) if l.strip()]}
                     for p in state.get("pivots") or []],
        }, indent=1))
    elif what == "tcp":
        for where in rest:
            print(f"{where:24} {tcp(where)}")
    elif what == "fetch":
        for where in rest:
            print(f"{where:44} {fetch(where)}")
    elif what == "job":
        ports = None
        if "--ports" in rest:
            at = rest.index("--ports")
            ports = [int(p) for p in rest[at + 1].split(",")]
            rest = rest[:at] + rest[at + 2 :]
        out = job(rest[0], rest[1:], ports)
        if "refused" in out:
            print(out["code"], out["refused"])
            return
        state = out["state"]
        print(out["argv"])
        print("  ->", state["status"], "|", found(state), "|", (state.get("stderr") or "")[-300:])
    else:
        sys.exit(__doc__)


main()
