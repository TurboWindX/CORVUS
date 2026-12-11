"""The governed pivot lab's self-test: brings the lab up, runs a real ligolo-ng agent from the
jump host, and checks each promise of Phase 1 against the live containers. Standard library only.

    python lab/pivot/selftest.py            build if needed, run, tear down
    python lab/pivot/selftest.py --keep     leave the lab up afterwards (GUI: 127.0.0.1:8798)
    python lab/pivot/selftest.py --no-build skip the image builds
    python lab/pivot/selftest.py --keep --no-build --only-ssh
                                         only part B (the ssh transport), on a lab left up by --keep

It fails at the first broken promise and prints what it saw. lab/pivot/compose.yaml says what
stands for what.
"""

from __future__ import annotations

import json
import os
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
        raw = exc.read()
        try:
            return exc.code, json.loads(raw)
        except ValueError:  # a crash in the service: say what it sent
            return exc.code, {"detail": f"HTTP {exc.code}: {raw[:300].decode('utf-8', 'replace')!r}"}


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


def start_agent(service: str, fingerprint: str, label: str) -> None:
    """Start the ligolo agent on `service` and wait until its tunnel is active.

    The agent is started with no reconnect (it exits as soon as its one attempt fails), and an
    attempt launched in the moment a restarted gate is still settling is lost: so a tunnel that
    does not come up in 15 s gets the agent started again, up to three times, and the agent's own
    last words are printed when even that is not enough."""
    for attempt in range(3):
        compose("exec", "-d", service, "sh", "/lab/agent.sh", "start", PROXY, fingerprint)
        try:
            wait_for(label, lambda: json.loads(inside("runner", "python", "/lab/probe.py", "status"))["pivots"][0]["state"],
                     lambda s: s == "active", 15)
            return
        except SystemExit:
            if attempt == 2:
                print("   the agent said:", inside(service, "sh", "-c", "tail -3 /tmp/agent.log")[:500])
                raise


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
        if "--only-ssh" in sys.argv:
            ssh_part()
            print("\nall checks passed")
            return 0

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
        start_agent("jump", fingerprint, "the tunnel")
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
        start_agent("jump", body["fingerprint"], "the second tunnel")  # type: ignore[index]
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
        # -- B. the second transport: an SSH session the harness opens to the jump host --------------------------
        print("== B. the ssh transport")
        ssh_part()
        print("\nall checks passed")
        return 0
    finally:
        if not keep:
            print("== down")
            compose("down", "-v", check=False)
        SCOPE.write_text(original_scope, encoding="utf-8")


JUMP_PASSWORD = "Jump-P@ss-9"
CTL = "import json,httpx; c=httpx.Client(transport=httpx.HTTPTransport(uds='/run/corvus-pivot/ctl.sock'), base_url='http://x'); print(c.get('/ssh').text)"


def tunnels() -> list[dict]:
    """What the pivot-ssh service says it carries, read through its own control socket."""
    out = inside("pivot-ssh", "python", "-c", CTL, check=False)
    try:
        return json.loads(out.strip().splitlines()[-1]).get("tunnels") or []
    except (ValueError, IndexError, AttributeError):
        return []


def tunnel_processes() -> str:
    """The ssh and pivot-tun processes inside pivot-ssh, with their uid and capabilities."""
    script = (
        'for d in /proc/[0-9]*; do c=$(tr "\\0" " " < "$d/cmdline" 2>/dev/null); '
        'case "$c" in "/usr/bin/ssh "*|"/usr/local/bin/python -m turboharness.pivot_tun "*) echo "$c" | cut -c1-70; '
        'grep -E "^(Uid|CapEff|NoNewPrivs)" "$d/status";; esac; done; true'
    )
    return inside("pivot-ssh", "sh", "-c", script, check=False)


def password_nowhere(passwords: list[str]) -> str:
    """Where one of the passwords shows up (container logs, the core's data), or ''."""
    import io
    hits = []
    logs = compose("logs", "--no-log-prefix", "pivot-ssh", "gate", "core", "runner", check=False)
    data = inside("core", "sh", "-c", "grep -r -l -F -e '" + "' -e '".join(passwords) + "' /data 2>/dev/null; true", check=False)
    for password in passwords:
        if password in logs:
            hits.append(f"{password!r} is in a container's log")
        if password in data:
            hits.append(f"{password!r} is in a file under /data ({data.strip()[:80]})")
    return "; ".join(hits)


def ssh_part() -> None:
    wait_for("the core to answer", lambda: api("GET", "/api/health")[0], lambda code: code == 200, 90)
    api("POST", "/api/setup", {"setup_token": token_from_logs(), "passphrase": PASSPHRASE})  # a fresh lab, when run alone
    token = api("POST", "/api/login", {"passphrase": PASSPHRASE})[1]["token"]
    api("POST", "/api/killswitch", {"engaged": False}, token)

    on = {name: inside(name, "sh", "-c", "test -e /run/corvus-pivot/ctl.sock && echo present || echo absent").strip()
          for name in ("core", "pivot-ssh", "runner", "gate")}
    check("B1. the pivot-ssh control socket is on core and pivot-ssh, on neither gate nor runner",
          on == {"core": "present", "pivot-ssh": "present", "runner": "absent", "gate": "absent"}, str(on))
    ready = wait_for("the jump host's SSH", lambda: inside("runner", "python", "/lab/probe.py", "tcp", f"{JUMP}:22", check=False),
                     lambda s: "CONNECTED" in s, 60)

    def loot(value: str) -> str:
        code, item = api("POST", "/api/loot", {"kind": "password", "value": value, "account": "jdoe", "realm": "jump-lab"}, token)
        assert code == 200, item
        return item["id"]

    def propose(credential: str, label: str) -> dict:
        code, body = api("POST", "/api/pivots", {"agent_addr": JUMP, "cidrs": [SLICE], "transport": "ssh", "ssh_user": "jdoe",
                                                 "credential_id": credential}, token)
        check(label, code == 200 and body.get("kind") == "ssh" and body.get("status") == "pending_approval",
              f"{code} {str(body)[:220]}")
        return body

    good = loot(JUMP_PASSWORD)
    card = propose(good, "B2. an ssh pivot is proposed with the jump host's host keys from a scan that sent no credential")
    keys = card.get("host_keys") or []
    check("   the card carries each key type, its key and its fingerprint, and no agent command",
          len(keys) >= 1 and all(k.get("type") and k.get("key") and str(k.get("fingerprint", "")).startswith("SHA256:") for k in keys)
          and card.get("agent_commands") == {} and card.get("targets") == ["10.215.120.0/25"],
          f"{[k.get('type') for k in keys]} {card.get('targets')}")
    pivot = card["id"]
    code, body = api("POST", f"/api/pivots/{pivot}/approve", {}, token)
    check("B3. approving without confirming a host key is refused: the tunnel is pinned, or not made",
          code == 409 and "host_key" in str(body), f"{code} {str(body)[:200]}")
    confirmed = next((k for k in keys if k["type"] == "ssh-ed25519"), keys[0])
    code, body = api("POST", f"/api/pivots/{pivot}/approve", {"host_key": "SHA256:" + "0" * 43}, token)
    check("   and so is confirming a key the scan did not find", code == 409 and "host_key" in str(body), f"{code} {str(body)[:160]}")
    code, body = api("POST", f"/api/pivots/{pivot}/approve", {"host_key": confirmed["fingerprint"]}, token)
    check("B4. the operator confirms the key; the harness logs in; the pivot is active", code == 200 and body.get("status") == "active",
          f"{code} {str(body)[:240]}")
    live = next((t for t in tunnels() if t.get("id") == pivot), {})
    check("   pivot-ssh says the tunnel is connected, with the password",
          live.get("state") == "connected" and live.get("method") == "password" and live.get("user") == "jdoe", json.dumps(live)[:200])

    refusal, state = runner_job("port_scan", "10.215.120.10", ports=[80, 443])
    refusal, state = runner_job("port_scan", "10.215.120.10", ports=[80, 22, 443, 445, 3306, 3389, 5985, 8080, 9999])
    check("B5. a port scan through the SSH tunnel reports only the port that is open (80), and no closed one",
          state is not None and "10.215.120.10 up open=80 |" in state["line"] + " |", refusal or (state or {}).get("line", ""))
    check("   with nmap --unprivileged (an SSH tunnel carries TCP; no raw packets)",
          state is not None and "--unprivileged" in state["argv"] and "-sT" in state["argv"] and "-e" not in state["argv"].split(), (state or {}).get("argv", ""))
    refusal, state = runner_job("service_detection", "10.215.120.10", ports=[80])
    check("   and service detection reads the real banner", state is not None and "open=80" in state["line"], refusal or (state or {}).get("line", ""))
    refusal, state = runner_job("host_discovery", "10.215.120.10", "10.215.120.11", "10.215.120.12", "10.215.120.13", "10.215.120.14")
    line = (state or {}).get("line", "")
    check("   and host discovery names the three live hosts and neither dead one (the first stack tried here, tun2socks, said every one was up)",
          "10.215.120.10 up" in line and "10.215.120.11 up" in line and "10.215.120.14 up" in line
          and "10.215.120.12" not in line and "10.215.120.13" not in line, refusal or line)
    # what crosses the tunnel arrives as it left: 16 MB of random bytes, against the digest the server took
    got = inside("runner", "python", "/lab/probe.py", "fetch", "http://10.215.120.14:8000/big.bin").strip()
    truth = inside("files", "cat", "/srv/big.sha").split()[0]
    check("B5b. 16 MB through the tunnel arrive byte for byte (sha256 equal to the server's)", got.split()[1:2] == [truth], f"{got} | server {truth[:16]}...")
    closed = inside("runner", "python", "-c", "import socket,time\nfor port in (445, 3389):\n    s=socket.socket(); s.settimeout(6); t=time.time()\n    try: s.connect(('10.215.120.10', port)); print('connect', port, 'ACCEPTED (wrong)')\n    except OSError as e: print('connect', port, type(e).__name__, '%.2fs' % (time.time()-t))")
    check("   and a closed port refuses the connection itself, not after accepting it",
          closed.count("ConnectionRefusedError") == 2 and "ACCEPTED" not in closed, closed.strip().replace("\n", " | "))
    reachable = inside("runner", "python", "/lab/probe.py", "tcp", "127.0.0.1:10800", "10.215.120.200:80", f"{JUMP}:22")
    check("B6. the SOCKS port is not the runner's (dropped), nor the witness; the jump host's SSH still answers",
          reachable.count("CONNECTED") == 1 and reachable.strip().splitlines()[-1].endswith("CONNECTED"), reachable.strip())
    rules = inside("gate", "nft", "list", "table", "inet", "th_egress")
    check("B7. the rules: the SOCKS port is one uid's alone, and that uid's way out is the jump host alone",
          'oifname "lo" tcp dport 10800 meta skuid 65533 accept' in rules and 'oifname "lo" tcp dport 10800 drop' in rules
          and f'meta skuid 65533 ip daddr != {JUMP} drop' in rules and 'oifname "pivot0" ip daddr 10.215.120.0/25 accept' in rules,
          "\n".join(l for l in rules.splitlines() if "65533" in l or "pivot0" in l or "10800" in l))
    check("   both lines come before the ones that accept loopback and the egress adapter for everyone",
          rules.index("meta skuid 65533") < rules.index('oifname "lo" accept') < rules.index('ip saddr 10.215.77.0/24 accept')
          and rules.index("ip daddr != ") < rules.index('ip saddr 10.215.77.0/24 accept'))
    procs = tunnel_processes()
    check("B8. ssh and pivot-tun run as uid 65533 with no capability, and the password is on no command line",
          procs.count("Uid:\t65533") == 2 and procs.count("CapEff:\t0000000000000000") == 2 and JUMP_PASSWORD not in procs, procs.strip()[:400])
    check("   the pivot's TUN carries the gate's address for it", "198.18.0.1" in inside("gate", "ip", "-o", "-4", "addr", "show", "dev", "pivot0"))
    time.sleep(1)
    leaked = password_nowhere([JUMP_PASSWORD])
    check("B9. the password is in no container log and in no file of the core", leaked == "", leaked)

    # the operator stops the pivot: the session on the jump host ends, then the TUN, routes and rules go
    code, body = api("POST", f"/api/pivots/{pivot}/stop", token=token)
    gone = wait_for("pivot-ssh to end its SSH session", tunnel_processes, lambda p: "ssh" not in p and "pivot_tun" not in p, 20)
    wait_for("the gate to drop the pivot", lambda: json.loads(inside("runner", "python", "/lab/probe.py", "status"))["pivots"], lambda p: p == [], 20)
    check("B9b. stopping the pivot ends the SSH session on the jump host, and takes TUN, routes and rules away",
          body.get("status") == "stopped" and "ssh" not in gone
          and "does not exist" in inside("gate", "ip", "-o", "link", "show", "pivot0", check=False)
          and "10800" not in inside("gate", "nft", "list", "table", "inet", "th_egress"))

    # a wrong password: the tunnel does not come up, the reason is the tool's, and nothing is left behind
    bad = loot("Wr0ng-Pass-1")
    wrong = propose(bad, "B10. a pivot with a password that does not work is proposed the same way")
    code, body = api("POST", f"/api/pivots/{wrong['id']}/approve", {"host_key": confirmed["fingerprint"]}, token)
    check("   and refused at the login, with ssh's own reason", code == 409 and "Permission denied" in str(body), f"{code} {str(body)[:260]}")
    left = inside("gate", "sh", "-c", "ip link show pivot0 2>&1", check=False)
    procs = tunnel_processes()
    check("   nothing is left: no TUN, no ssh, and the pivot is gone from the gate",
          "does not exist" in left and "ssh" not in procs and json.loads(inside("runner", "python", "/lab/probe.py", "status"))["pivots"] == [],
          f"{left.strip()[:80]} | {procs.strip()[:80]}")
    check("   the wrong password is in no log either", password_nowhere(["Wr0ng-Pass-1"]) == "", password_nowhere(["Wr0ng-Pass-1"]))

    # the gate takes the TUN away (the lease, with the core gone): pivot-ssh ends the SSH session by itself
    again = propose(good, "B11. a new pivot is proposed, for the lease")
    key = next(k for k in again["host_keys"] if k["type"] == "ssh-ed25519")
    code, body = api("POST", f"/api/pivots/{again['id']}/approve", {"host_key": key["fingerprint"]}, token)
    check("   and is active", body.get("status") == "active", str(body)[:200])
    compose("stop", "core")
    wait_for("the lease to run out on the gate", lambda: json.loads(inside("runner", "python", "/lab/probe.py", "status"))["pivots"], lambda p: p == [], 120)
    ended = wait_for("pivot-ssh to end its SSH session", tunnel_processes, lambda p: "ssh" not in p, 20)
    check("   the core gone: the gate drops the pivot, and pivot-ssh ends ssh and pivot-tun by itself", "ssh" not in ended and "pivot_tun" not in ended)
    left = tunnels()
    check("   and keeps the tunnel on show as lost, with the reason, until the core has read it (then it is forgotten)",
          len(left) == 1 and left[0]["state"] == "lost" and "gone" in left[0]["problem"], json.dumps(left)[:200])
    compose("start", "core")
    wait_for("the core", lambda: api("GET", "/api/health")[0], lambda code: code == 200, 60)
    token = api("POST", "/api/login", {"passphrase": PASSPHRASE})[1]["token"]
    api("POST", "/api/killswitch", {"engaged": False}, token)

    # the kill switch ends the SSH session too
    third = propose(good, "B12. a pivot is proposed, for the kill switch")
    key = next(k for k in third["host_keys"] if k["type"] == "ssh-ed25519")
    code, body = api("POST", f"/api/pivots/{third['id']}/approve", {"host_key": key["fingerprint"]}, token)
    check("   and is active", body.get("status") == "active", str(body)[:200])
    api("POST", "/api/killswitch", {"engaged": True}, token)
    wait_for("the gate to tear the pivot down", lambda: json.loads(inside("runner", "python", "/lab/probe.py", "status"))["pivots"], lambda p: p == [], 20)
    ended = wait_for("pivot-ssh to end its SSH session", tunnel_processes, lambda p: "ssh" not in p, 20)
    check("   the kill switch ends the session on the jump host: no ssh, no pivot-tun, no tunnel", "ssh" not in ended and "pivot_tun" not in ended and tunnels() == [])
    api("POST", "/api/killswitch", {"engaged": False}, token)

    # a private key from the depot instead of a password
    import tempfile
    with tempfile.TemporaryDirectory() as holder:
        keyfile = os.path.join(holder, "id_lab")
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "pivot-lab", "-f", keyfile)
        with open(keyfile, encoding="utf-8") as handle:
            private = handle.read()
        with open(keyfile + ".pub", encoding="utf-8") as handle:
            public = handle.read().strip()
    inside("jump", "sh", "-c", "mkdir -p /home/jdoe/.ssh && printf '%s\\n' '" + public + "' > /home/jdoe/.ssh/authorized_keys"
           " && chown -R jdoe:jdoe /home/jdoe/.ssh && chmod 700 /home/jdoe/.ssh && chmod 600 /home/jdoe/.ssh/authorized_keys")
    code, item = api("POST", "/api/loot", {"kind": "key", "value": private, "account": "jdoe", "realm": "jump-lab"}, token)
    assert code == 200, item
    card = propose(item["id"], "B13. a pivot whose login is a private key the depot holds is proposed the same way")
    key = next(k for k in card["host_keys"] if k["type"] == "ssh-ed25519")
    code, body = api("POST", f"/api/pivots/{card['id']}/approve", {"host_key": key["fingerprint"]}, token)
    live = next((t for t in tunnels() if t.get("id") == card["id"]), {})
    check("   and logs in with it: the pivot is active, by public key", body.get("status") == "active" and live.get("method") == "publickey",
          f"{code} {str(body)[:200]} | method {live.get('method')}")
    refusal, state = runner_job("port_scan", "10.215.120.10", ports=[80, 445])
    check("   and carries a scan", state is not None and "open=80 |" in state["line"] + " |", refusal or (state or {}).get("line", ""))
    leaked = password_nowhere([private.strip(), "BEGIN OPENSSH PRIVATE KEY"])
    check("   the private key is in no container log and in no file of the core in the clear", leaked == "", leaked)
    api("POST", f"/api/pivots/{card['id']}/stop", token=token)
    wait_for("pivot-ssh to end its SSH session", tunnel_processes, lambda p: "ssh" not in p and "pivot_tun" not in p, 20)
    left = inside("pivot-ssh", "sh", "-c", "ls /dev/shm 2>/dev/null; find /dev/shm -type f 2>/dev/null | wc -l")
    check("   and the key's file is gone from pivot-ssh's memory when the pivot is stopped", left.strip().endswith("0"), left.strip()[:120])


def token_from_logs() -> str:
    logs = compose("logs", "core", check=False)
    for line in logs.splitlines():
        if "one-time setup token:" in line:
            return line.split("one-time setup token:", 1)[1].strip()
    return ""


if __name__ == "__main__":
    sys.exit(main())
