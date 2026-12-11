"""The governed pivot lab's self-test: brings the lab up, runs a real ligolo-ng agent from the
jump host, and checks each promise of Phase 1 against the live containers. Standard library only.

    python lab/pivot/selftest.py            build if needed, run, tear down
    python lab/pivot/selftest.py --keep     leave the lab up afterwards (GUI: 127.0.0.1:8798)
    python lab/pivot/selftest.py --no-build skip the image builds

It fails at the first broken promise and prints what it saw. lab/pivot/compose.yaml says what
stands for what.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).parent
COMPOSE = ["docker", "compose", "-f", str(HERE / "compose.yaml")]
CORE = "http://127.0.0.1:8798"
PROXY = "10.215.77.2:11601"
JUMP, DECOY = "10.215.77.20", "10.215.77.21"
SLICE = "10.215.120.0/24"  # asked for; the scope cuts it to 10.215.120.0/25
SCOPE = HERE / "engagement" / "scope.yaml"
PASSPHRASE = "pivot-lab-passphrase"


def sh(*argv: str, check: bool = True, capture: bool = True, timeout: int = 1800) -> str:
    done = subprocess.run(argv, capture_output=capture, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    if check and done.returncode != 0:
        raise SystemExit(f"{' '.join(argv)} failed ({done.returncode}):\n{done.stdout}\n{done.stderr}")
    return (done.stdout or "") + (done.stderr or "")


def compose(*args: str, check: bool = True) -> str:
    return sh(*COMPOSE, *args, check=check)


def inside(service: str, *argv: str, check: bool = True) -> str:
    return compose("exec", "-T", service, *argv, check=check)


def api(method: str, path: str, body: dict | None = None, token: str | None = None) -> tuple[int, object]:
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(CORE + path, data=data, method=method)
    request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("X-Operator-Token", token)
    try:
        with urllib.request.urlopen(request, timeout=20) as reply:
            return reply.status, json.load(reply)
    except urllib.error.HTTPError as exc:
        return exc.code, json.load(exc)


def wait_for(what: str, probe, want, seconds: int):
    """Call `probe` once a second until `want(result)` holds; returns the result. Says what it saw."""
    last = None
    for _ in range(seconds):
        try:
            last = probe()
        except Exception as exc:  # the service may be restarting
            last = f"{type(exc).__name__}: {exc}"
        if want(last):
            return last
        time.sleep(1)
    raise SystemExit(f"FAIL {what}: not within {seconds} s; last saw: {last!r}")


def check(what: str, ok: bool, seen: str = "") -> None:
    print(f"{'ok  ' if ok else 'FAIL'} {what}" + (f"\n       {seen}" if seen else ""))
    if not ok:
        raise SystemExit(1)


def runner_job(mode: str, *targets: str, ports: list[int] | None = None) -> tuple[str, dict | None]:
    """(the refusal, or '') and the finished job's state."""
    argv = ["python", "/lab/probe.py", "job", mode, *targets]
    if ports:
        argv += ["--ports", ",".join(str(p) for p in ports)]
    out = inside("runner", *argv, check=False)
    first, _, rest = out.partition("\n")
    if "->" in rest:
        return "", {"line": rest.strip(), "argv": first}
    return first.strip(), None


def proxy_identity() -> str:
    """uid, capabilities and no-new-privileges of the proxy process inside the gate."""
    script = (
        'for d in /proc/[0-9]*; do if tr "\\0" " " < "$d/cmdline" 2>/dev/null | grep -q "^/usr/local/bin/ligolo-proxy"; then'
        ' grep -E "^(Uid|Gid|CapInh|CapPrm|CapEff|CapBnd|NoNewPrivs)" "$d/status"; break; fi; done'
    )
    return inside("gate", "sh", "-c", script).strip()


def agents_on(service: str) -> str:
    return inside(service, "sh", "-c", 'for d in /proc/[0-9]*; do tr "\\0" " " < "$d/cmdline" 2>/dev/null | grep -q "[l]igolo-agent" && echo running; done; true').strip()


def build() -> None:
    print("== building the images (the tools stage takes minutes the first time)")
    compose("build", "gate", "core")
    sh("docker", "build", "-q", "-f", str(HERE / "Dockerfile"), "-t", "th-pivotlab-jump", str(HERE.parent.parent))


def main() -> int:
    keep, do_build = "--keep" in sys.argv, "--no-build" not in sys.argv
    original_scope = SCOPE.read_text(encoding="utf-8")
    try:
        if do_build:
            build()
        print("== up")
        compose("down", "-v", check=False)  # a former run's pivot must not be there to answer for this one
        compose("up", "-d", "--no-build", "--wait")
        seen = wait_for("the primary egress lock", lambda: inside("runner", "python", "/lab/probe.py", "wait", check=False), lambda s: '"problem": ""' in s, 120)
        print("    ", seen.strip())

        # -- sign in to the core
        wait_for("the core", lambda: api("GET", "/api/health")[0], lambda code: code == 200, 60)
        code, _ = api("POST", "/api/setup", {"setup_token": token_from_logs(), "passphrase": PASSPHRASE})
        check("core: the operator passphrase is set", code in (200, 409), f"status {code}")
        code, login = api("POST", "/api/login", {"passphrase": PASSPHRASE})
        check("core: the operator signs in", code == 200, f"status {code}")
        token = login["token"]  # type: ignore[index]
        api("POST", "/api/killswitch", {"engaged": False}, token)  # a former run may have engaged it

        # -- 1. the private control channel
        on_runner = inside("runner", "sh", "-c", "test -e /run/corvus-gate/ctl.sock && echo PRESENT || echo absent").strip()
        on_core = inside("core", "sh", "-c", "test -S /run/corvus-gate/ctl.sock && echo present || echo ABSENT").strip()
        check("1. the gate control socket is on core and not on runner", on_runner == "absent" and on_core == "present", f"runner: {on_runner}, core: {on_core}")
        inside("runner", "python", "/lab/probe.py", "tcp", PROXY)

        # -- 2. the first adapter works before any pivot
        refusal, state = runner_job("port_scan", "10.215.77.10", ports=[80])
        check("2. before any pivot: a scan on the primary segment works", state is not None and "open=80" in state["line"], refusal or (state or {}).get("line", ""))
        refusal, state = runner_job("port_scan", "10.215.120.10", ports=[80])
        check("   and the isolated segment is unreachable (no route)", state is None and "no route" in refusal, refusal)

        # -- 3. the route collisions the gate refuses
        code, body = api("POST", "/api/pivots", {"agent_addr": JUMP, "cidrs": ["10.215.250.0/29"]}, token)
        check("3. a pivot may be proposed into the control network (it is in this lab's scope)", code == 200, str(body)[:200])
        code, body = api("POST", f"/api/pivots/{body['id']}/approve", {}, token)  # type: ignore[index]
        check("   and the gate refuses it: the control network", code == 409 and "control network" in str(body), f"{code} {str(body)[:200]}")
        code, body = api("POST", "/api/pivots", {"agent_addr": JUMP, "cidrs": ["10.215.77.0/24"]}, token)
        code, body = api("POST", f"/api/pivots/{body['id']}/approve", {}, token)  # type: ignore[index]
        check("   and refuses a pivot over the gate's own network", code == 409 and "namespace-local" in str(body), f"{code} {str(body)[:200]}")

        # -- 4. propose and approve the real pivot
        code, body = api("POST", "/api/pivots", {"agent_addr": JUMP, "cidrs": [SLICE], "agent_path": "C:\\\\Windows\\\\Temp\\\\agent.exe"}, token)
        check("4. a pivot is proposed, and waits for the operator", code == 200 and body["status"] == "pending_approval", f"{code} {str(body)[:200]}")
        check("   the excluded half of the segment is cut out and recorded", body["targets"] == ["10.215.120.0/25"] and body["excluded_cidrs"] == ["10.215.120.128/25"], f"targets {body.get('targets')} excluded {body.get('excluded_cidrs')}")
        check("   the card already carries the agent command and the fingerprint", len(body["fingerprint"]) == 64 and f"-connect {PROXY} -accept-fingerprint {body['fingerprint']}" in body["agent_commands"]["windows"], str(body.get("agent_commands"))[:200])
        pivot = body["id"]  # type: ignore[index]
        code, body = api("POST", f"/api/pivots/{pivot}/approve", {}, token)
        check("   the operator approves it; the proxy waits for the agent", code == 200 and body["status"] == "waiting_agent" and body["interface"] == "pivot0", f"{code} {str(body)[:200]}")
        fingerprint = body["fingerprint"]  # type: ignore[index]

        # -- 5. what the proxy is, and what it does not listen on
        identity = wait_for("the proxy process", proxy_identity, lambda s: "Uid:" in s, 20)
        check("5. the proxy runs as an unprivileged uid with no effective, permitted or inheritable capability", "Uid:\t65534" in identity and "CapInh:\t0000000000000000" in identity and "CapPrm:\t0000000000000000" in identity and "CapEff:\t0000000000000000" in identity and "NoNewPrivs:\t1" in identity, identity.replace("\n", " | "))
        # its bounding set still holds the gate's three capabilities; that is a way back only through
        # a binary with file capabilities, so the image must hold none
        file_caps = inside("gate", "python", "-c", "import os\nfound=[]\nfor root in ('/usr','/opt','/bin','/sbin','/etc','/app'):\n    for d,_,f in os.walk(root):\n        for n in f:\n            p=os.path.join(d,n)\n            try:\n                if 'security.capability' in os.listxattr(p): found.append(p)\n            except OSError: pass\nprint(' '.join(found))").strip()
        check("   and no binary in the gate's image carries file capabilities", file_caps == "", file_caps)
        rules = inside("gate", "nft", "list", "table", "inet", "th_egress")
        check("   the rules admit one source on the proxy port and drop the rest", f"ip saddr {JUMP} tcp dport 11601 accept" in rules and "tcp dport 11601 drop" in rules, rules)
        check("   the tunnel carries only the approved CIDR", 'oifname "pivot0" ip daddr 10.215.120.0/25 accept' in rules)
        routes = inside("gate", "ip", "route")
        check("   with the route to match", "10.215.120.0/25 dev pivot0" in routes and "10.215.120.128" not in routes, routes)
        reachable = inside("runner", "python", "/lab/probe.py", "tcp", PROXY, "127.0.0.1:11601", "127.0.0.1:8080")
        check("   nothing in the runner reaches the proxy port, nor a web/API port on loopback", reachable.count("CONNECTED") == 0, reachable.strip())

        # -- 6. the decoy
        compose("exec", "-d", "decoy", "sh", "/lab/agent.sh", "start", PROXY, fingerprint)
        time.sleep(8)
        state = json.loads(inside("runner", "python", "/lab/probe.py", "status"))
        live = state["pivots"][0]
        check("6. an agent from an address that was not approved is dropped", live["state"] == "waiting_agent" and "remote" not in live["agent_info"], json.dumps(live["agent_info"]))
        check("   and it never reaches the proxy", DECOY not in inside("decoy", "sh", "-c", "tail -c 2000 /tmp/agent.log"))
        inside("decoy", "sh", "/lab/agent.sh", "stop")

        # -- 7. the real agent
        from_jump = inside("jump", "python", "-c", "import urllib.request; print(urllib.request.urlopen('http://10.215.120.200', timeout=5).status)", check=False).strip()
        check("7. the witness IS reachable from the jump host (so the lock is what stops it)", from_jump == "200", from_jump[-200:])
        compose("exec", "-d", "jump", "sh", "/lab/agent.sh", "start", PROXY, fingerprint)
        wait_for("the tunnel", lambda: api("GET", "/api/pivots", token=token)[1]["pivots"][0]["status"], lambda s: s == "active", 60)  # type: ignore[index,union-attr]
        check("   the approved agent connects; the tunnel is active", True)
        check("   the agent process is running on the jump host", agents_on("jump") == "running")

        # -- 8. through the tunnel
        refusal, state = runner_job("port_scan", "10.215.120.10", ports=[80, 443])
        check("8. a port scan through the pivot finds the target", state is not None and "open=80" in state["line"], refusal or (state or {}).get("line", ""))
        check("   with nmap --unprivileged (connect scan), no raw packets", state is not None and "--unprivileged" in state["argv"] and "-sT" in state["argv"] and "-sS" not in state["argv"] and "-e" not in state["argv"].split(), (state or {}).get("argv", ""))
        refusal, state = runner_job("service_detection", "10.215.120.10", ports=[80])
        check("   and service detection", state is not None and "open=80" in state["line"], refusal or (state or {}).get("line", ""))
        refusal, state = runner_job("host_discovery", "10.215.120.10", "10.215.120.11", "10.215.120.12", "10.215.120.13")
        line = (state or {}).get("line", "")
        # nmap's list names the hosts that are up and nothing else: the two dead addresses must not appear
        check("   host discovery reports the two live hosts and neither dead one", "10.215.120.10 up" in line and "10.215.120.11 up" in line and "10.215.120.12" not in line and "10.215.120.13" not in line, refusal or line)

        # -- 9. the witness
        refusal, state = runner_job("port_scan", "10.215.120.200", ports=[80])
        check("9. a job on the witness is refused with its reason", state is None and "10.215.120.200" in refusal and ("no route" in refusal or "excluded" in refusal), refusal)
        reachable = inside("runner", "python", "/lab/probe.py", "tcp", "10.215.120.200:80")
        check("   and the runner cannot reach it by any other way", "CONNECTED" not in reachable, reachable.strip())

        # -- 10. the scope tightens while the tunnel is up
        SCOPE.write_text(original_scope.replace("    - 10.215.120.128/25\n", "    - 10.215.120.128/25\n    - 10.215.120.0/26\n"), encoding="utf-8")
        shrunk = wait_for("the gate to drop the newly excluded quarter", lambda: json.loads(inside("runner", "python", "/lab/probe.py", "status"))["pivots"][0]["cidrs"], lambda c: c == ["10.215.120.64/26"], 15)
        check("10. a CIDR that becomes excluded loses its route and its rule together", True, f"cidrs now {shrunk}")
        routes, rules = inside("gate", "ip", "route"), inside("gate", "nft", "list", "table", "inet", "th_egress")
        check("   gone from the routing table and from nftables", "10.215.120.0/26" not in routes and "10.215.120.0/26" not in rules, routes + rules)
        refusal, state = runner_job("port_scan", "10.215.120.10", ports=[80])
        check("   so a job there is refused, with the reason, not left to time out", state is None and "10.215.120.10" in refusal and ("excluded" in refusal or "no route" in refusal), refusal)
        refusal, state = runner_job("port_scan", "10.215.120.70", ports=[80])
        check("   while the part still in scope keeps working (the job runs)", state is not None, refusal or (state or {}).get("line", ""))
        SCOPE.write_text(original_scope, encoding="utf-8")
        wait_for("the scope to be restored", lambda: json.loads(inside("runner", "python", "/lab/probe.py", "status"))["pivots"][0]["cidrs"], lambda c: c == ["10.215.120.0/25"], 15)
        refusal, state = runner_job("port_scan", "10.215.120.10", ports=[80])
        check("   and comes back when the exclusion is lifted", state is not None and "open=80" in state["line"], refusal or (state or {}).get("line", ""))

        # -- 11. the kill switch
        api("POST", "/api/killswitch", {"engaged": True}, token)
        gone = wait_for("the gate to tear the pivot down", lambda: json.loads(inside("runner", "python", "/lab/probe.py", "status"))["pivots"], lambda p: p == [], 20)
        check("11. the kill switch tears the pivot down on the gate", gone == [])
        left = inside("gate", "sh", "-c", "ip link show pivot0 2>&1; nft list table inet th_egress | grep -c 'chain input'; ip route | grep -c pivot0; true")
        check("   proxy, TUN, routes and rules are gone", "does not exist" in left and left.strip().endswith("0\n0"), left.strip())
        check("   the agent on the jump host exits at once (no reconnect)", wait_for("the agent to exit", lambda: agents_on("jump"), lambda s: s == "", 20) == "")
        pivots = api("GET", "/api/pivots", token=token)[1]["pivots"]  # type: ignore[index]
        check("   and the session says it was stopped", pivots and pivots[0]["status"] == "stopped", str(pivots[:1])[:200])
        refusal, state = runner_job("port_scan", "10.215.120.10", ports=[80])
        check("   so a job there is refused again", state is None and ("no route" in refusal or "not up" in refusal), refusal)
        api("POST", "/api/killswitch", {"engaged": False}, token)

        # -- 12. the gate restarts
        code, body = api("POST", "/api/pivots", {"agent_addr": JUMP, "cidrs": [SLICE]}, token)
        code, body = api("POST", f"/api/pivots/{body['id']}/approve", {}, token)  # type: ignore[index]
        pivot = body["id"]  # type: ignore[index]
        compose("exec", "-d", "jump", "sh", "/lab/agent.sh", "start", PROXY, body["fingerprint"])  # type: ignore[index]
        wait_for("the second tunnel", lambda: api("GET", "/api/pivots", token=token)[1]["pivots"][0]["status"], lambda s: s == "active", 60)  # type: ignore[index,union-attr]
        compose("restart", "gate")
        compose("restart", "runner")
        wait_for("the runner after the restart", lambda: inside("runner", "python", "/lab/probe.py", "wait", check=False), lambda s: '"problem": ""' in s, 120)
        wait_for("the agent to exit", lambda: agents_on("jump"), lambda s: s == "", 30)
        pivots = api("GET", "/api/pivots", token=token)[1]["pivots"]  # type: ignore[index]
        this = next((p for p in pivots if p["id"] == pivot), {})
        check("12. after a gate restart the pivot is `lost`, not rebuilt", this.get("status") == "lost", str(this)[:200])
        refusal, state = runner_job("port_scan", "10.215.120.10", ports=[80])
        check("   and a job through it is refused", state is None and ("no route" in refusal or "not up" in refusal), refusal)
        refusal, state = runner_job("port_scan", "10.215.77.10", ports=[80])
        check("   while the primary egress adapter still works", state is not None and "open=80" in state["line"], refusal or (state or {}).get("line", ""))

        # -- 13. the lease: the core stops renewing
        code, body = api("POST", "/api/pivots", {"agent_addr": JUMP, "cidrs": [SLICE]}, token)
        code, body = api("POST", f"/api/pivots/{body['id']}/approve", {}, token)  # type: ignore[index]
        check("13. a pivot waits for its agent on the gate", body["status"] == "waiting_agent", str(body)[:200])  # type: ignore[index]
        compose("stop", "core")
        gone = wait_for("the lease to run out", lambda: json.loads(inside("runner", "python", "/lab/probe.py", "status"))["pivots"], lambda p: p == [], 120)
        check("   the core gone: the gate tears the pivot down by itself", gone == [])
        compose("start", "core")
        print("\nall checks passed")
        return 0
    finally:
        if not keep:
            print("== down")
            compose("down", "-v", check=False)
        SCOPE.write_text(original_scope, encoding="utf-8")


def token_from_logs() -> str:
    logs = compose("logs", "core", check=False)
    for line in logs.splitlines():
        if "one-time setup token:" in line:
            return line.split("one-time setup token:", 1)[1].strip()
    return ""


if __name__ == "__main__":
    sys.exit(main())
