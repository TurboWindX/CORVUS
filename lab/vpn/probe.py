"""Run inside the lab runner: what the lock allows right now.

    probe.py status | wait | tcp HOST:PORT... | job TARGET
"""

from __future__ import annotations

import json
import socket
import sys
import time
import urllib.error
import urllib.request


def get(url: str, data: dict | None = None) -> tuple[int, dict]:
    body = json.dumps(data).encode() if data is not None else None
    request = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=10) as reply:
            return reply.status, json.load(reply)
    except urllib.error.HTTPError as exc:
        return exc.code, json.load(exc)


def status() -> dict:
    return get("http://127.0.0.1:8791/status")[1]


def short(state: dict) -> dict:
    return {
        "interface": state.get("interface"),
        "problem": state.get("problem"),
        "blocked_packets": state.get("blocked_packets"),
        "chain": [f"{hop['name']} {hop['adapter']} {hop['state']} {hop['addresses']}" for hop in state.get("chain", [])],
    }


def tcp(where: str) -> str:
    host, port = where.rsplit(":", 1)
    try:
        with socket.create_connection((host, int(port)), timeout=3):
            return "CONNECTED"
    except OSError as exc:
        return f"no ({type(exc).__name__})"


def main() -> None:
    what, rest = sys.argv[1], sys.argv[2:]
    if what == "status":
        print(json.dumps(status() if "full" in rest else short(status()), indent=1))
    elif what == "wait":  # until the whole chain is up
        for _ in range(60):
            state = status()
            if state.get("interface") and not state.get("problem"):
                break
            time.sleep(1)
        print(json.dumps(short(state), indent=1))
    elif what == "tcp":
        for where in rest:
            print(f"{where:22} {tcp(where)}")
    elif what == "job":
        code, job = get("http://10.214.250.3:8790/jobs", {"mode": "port_scan", "targets": rest, "profile": "fast"})
        if code != 200:
            print(code, job.get("detail"))
            return
        print(code, " ".join(job["argv"]))
        while True:
            _, state = get(f"http://10.214.250.3:8790/jobs/{job['id']}")
            if state["status"] != "running":
                break
            time.sleep(1)
        print("  ->", state["status"], "| open ports:", state["stdout"].count('<state state="open"'), "|", state["stderr"][-300:])


main()
