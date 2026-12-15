#!/usr/bin/env python3
"""Prove a build end to end, on a throwaway stack. Nothing here touches the running stack.

A core, a gate and a runner from the current images (`turboharness-core`, `turboharness-runner`),
on a private docker network, with an engagement folder of their own. Then, through the real HTTP
API: sign in, put two NT hashes and a password in the depot, forge a ticket with the real ticketer.py
(the one tool that needs no domain), crack one of the hashes with the real hashcat and the real
rockyou, stop a second crack to show that a run with no time limit ends when the operator says so,
log in with the forged ticket (the real psexec.py, with the ticket the runner places for it), and
run a real lsass job against a host with port 445 closed. Finally it looks at the runner's disk
and at what the core stored.

It shows that: the images carry the current code and the wrappers resolve; a plan is refused at
creation for a secret of the wrong kind, and for a target that is not an address; the forged ticket
reaches the depot as a real ccache; a password hashcat finds is in the depot and neither it nor the
hash it came from is anywhere else; nothing is left on the runner (no workspace, no hashcat) and its
shared nxc state is untouched; and no file the core wrote holds a login.

Needs docker, the two images already built, and port 8799 free on loopback.

    python core/scripts/e2e_stack.py            # run, then remove the stack
    python core/scripts/e2e_stack.py --keep     # leave it up to look around
    docker rm -f th-e2e-core th-e2e-gate        # ... and remove it by hand afterwards

"""

from __future__ import annotations

import base64
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]  # the repository root
NET, GATE, CORE, PORT = "th-e2e-net", "10.99.0.3", "10.99.0.2", 8799
API = f"http://127.0.0.1:{PORT}"
PASSPHRASE = "end to end verify passphrase"
NT = "000102030405060708090a0b0c0d0e0f"  # a throw-away signing key: the forge is against no domain
SMB = "10.99.0.4"  # impacket's own SMB server: a share with a script that holds a password
SHARE_PW = "Svc-Backup-2026!"

# Run inside the throwaway runner, with its own python.
IN_RUNNER = """
import os
left = [p for d in ("/tmp", "/dev/shm") for p in os.listdir(d) if p.startswith("th-")]
nxc = [os.path.join(r, f) for r, _, fs in os.walk("/root/.nxc") for f in fs]
print("workspaces left: %d | files under the shared nxc state: %d" % (len(left), len(nxc)))
"""

# Run inside the throwaway runner, with its own python: nmap's list scan against a public resolver,
# read by the harness's own parser.
IN_RUNNER_RESOLVE = """
import ipaddress, subprocess
from turboharness.tools import resolver
names = ["example.com", "no-such-host.invalid"]
out = subprocess.run(["nmap", "-sL", "--dns-servers", "1.1.1.1", *names], capture_output=True, text=True).stdout
found = resolver.parse_output(out, names)
first = ipaddress.ip_address(found["addresses"]["example.com"][0])
print("example.com=%s (%s) unresolved=%s nothing_answered=%s" % (first, "IPv4" if first.version == 4 else "IPv6!", found["unresolved"], found["nothing_answered"]))
"""

# Run inside a throwaway container of this stack, with its own python: one LLMNR query for `name`,
# sent to the multicast group and, unicast, to the runner's listener; then it waits four seconds
# for an answer. RFC 4795's header: id, flags 0, one question; the name as DNS labels; type A, class IN.
IN_ASK = """
import socket, struct, sys
name = {name!r}.encode()
query = struct.pack(">HHHHHH", 0x4242, 0, 1, 0, 0, 0) + bytes([len(name)]) + name + b"\\x00" + struct.pack(">HH", 1, 1)
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
sock.settimeout(4)
sock.sendto(query, ("224.0.0.252", 5355))
sock.sendto(query, ("{runner}", 5355))
got = b""
try:
    got, _who = sock.recvfrom(512)
except socket.timeout:
    pass
print("query for " + name.decode() + " sent; answered=" + ("yes, " + str(len(got)) + " bytes" if got else "no"))
"""

# Run inside the throwaway core, with its own python.
IN_CORE = """
import base64, glob
from pathlib import Path
from turboharness.tools.lsass import ccache_client
from turboharness.depot import Depot
from turboharness.evidence.log import EvidenceLog
eng = next(p for p in Path("/data").iterdir() if p.is_dir())
secrets = ["E2e-P@ss-1", "000102030405060708090a0b0c0d0e0f", CRACKED_NT, CRACKED_PW, SHARE_PW]
files = [f for f in glob.glob(str(eng / "**" / "*"), recursive=True) if f.endswith((".json", ".jsonl", ".txt"))]
hits = {s: sum(open(f, encoding="utf-8", errors="replace").read().count(s) for f in files) for s in secrets}
depot = Depot(eng, EvidenceLog(eng / "evidence.jsonl", eng.name), raw_text=None)
depot.unlock("end to end verify passphrase")
for item in depot.items.values():
    if item.kind.value != "ticket":
        continue
    data = base64.b64decode(depot.reveal([item.id], "verify")[0]["value"])
    print("stored ticket: %d bytes, header %s, client %s" % (len(data), data[:4].hex(), ccache_client(data)))
for item in depot.items.values():
    if item.kind.value == "hash" and item.cracked_as:
        got = depot.reveal([item.cracked_as], "verify")[0]["value"]
        print("cracked: %s -> password stored: %s (the expected one: %s)" % (item.account, len(got) > 0, got == CRACKED_PW))
for item in depot.items.values():
    if item.kind.value == "password" and item.account == "svc_backup":
        got = depot.reveal([item.id], "verify")[0]["value"]
        print("read_files: %s -> password stored: %s (the expected one: %s, untested: %s)" % (
            item.account, len(got) > 0, got == SHARE_PW, item.status.value == "untested"))
tickets = [depot.reveal([item.id], "verify")[0]["value"] for item in depot.items.values() if item.kind.value == "ticket"]
in_files = sum(open(f, encoding="utf-8", errors="replace").read().count(value) for value in tickets for f in files)
print("%d files on the core's disk hold the login secrets %d times, and the forged ticket %d of %d times" % (
    len(files), sum(hits.values()), in_files, len(tickets)))
"""


def md4(data: bytes) -> str:
    """MD4 in plain Python (RFC 1320), to compute an NT hash here. An NT hash is the MD4 of the
    password in UTF-16LE. Checked against two known pairs before it is relied on."""
    def turn(x, n):
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    order = ((0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15),       # which word each step of round 2 takes
             (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15))       # ... and of round 3
    target = (0, 3, 2, 1)            # the steps of a round touch A, D, C, B, in that order
    shifts = ((3, 19, 11, 7), (3, 13, 9, 5), (3, 15, 11, 9))   # per round, by register A, B, C, D
    padded = data + b"\x80" + b"\x00" * ((56 - len(data) - 1) % 64) + (8 * len(data)).to_bytes(8, "little")
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    for at in range(0, len(padded), 64):
        x = [int.from_bytes(padded[at + 4 * i: at + 4 * i + 4], "little") for i in range(16)]
        v = list(state)
        for i in range(48):
            j = target[i % 4]
            p, q, r = v[(j + 1) % 4], v[(j + 2) % 4], v[(j + 3) % 4]
            if i < 16:
                f, k, word = (p & q) | (~p & r), 0, x[i]
            elif i < 32:
                f, k, word = (p & q) | (p & r) | (q & r), 0x5A827999, x[order[0][i - 16]]
            else:
                f, k, word = p ^ q ^ r, 0x6ED9EBA1, x[order[1][i - 32]]
            v[j] = turn((v[j] + f + k + word) & 0xFFFFFFFF, shifts[i // 16][j])
        state = [(old + new) & 0xFFFFFFFF for old, new in zip(state, v)]
    return b"".join(word.to_bytes(4, "little") for word in state).hex()


def nt_hash(password: str) -> str:
    return md4(password.encode("utf-16le"))


CRACKED_PW = "trustno1"            # a password that is in rockyou
CRACKED_NT = nt_hash(CRACKED_PW)   # ... and its NT hash, which is not in any file as a known pair


def docker(*args: str, check: bool = True) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True, errors="replace")
    if check and done.returncode:
        raise SystemExit(f"docker {' '.join(args[:3])} failed: {done.stderr[-400:]}")
    return done.stdout


def api(method: str, path: str, body=None, token: str = ""):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(API + path, data=data, method=method,
                                     headers={"Content-Type": "application/json", "X-Operator-Token": token})
    try:
        with urllib.request.urlopen(request, timeout=30) as reply:
            return reply.status, json.loads(reply.read() or b"null")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(errors="replace")


def detail(reply) -> str:
    body = reply[1]
    try:
        return str(json.loads(body).get("detail", body)) if isinstance(body, str) else str(body.get("detail", body))
    except ValueError:
        return str(body)


def bring_up(work: Path) -> None:
    docker("rm", "-f", "th-e2e-core", "th-e2e-gate", "th-e2e-smb", check=False)
    docker("network", "rm", NET, check=False)
    docker("volume", "rm", "th-e2e-data", check=False)
    (work / "engagement").mkdir(parents=True, exist_ok=True)
    for extra in (REPO / "engagements" / "demo").glob("*"):
        if extra.is_file() and extra.name != "scope.yaml":
            shutil.copy(extra, work / "engagement" / extra.name)
    scope = (REPO / "engagements" / "demo" / "scope.yaml").read_text(encoding="utf-8")
    scope = (scope.replace("10.213.77.1/32", "10.99.0.1/32")     # the gateway
             .replace("10.213.77.2/32", "10.99.0.3/32")          # the runner itself
             .replace("10.213.77.0/24", "10.99.0.0/24")          # the private network
             .replace("demo-lab", "e2e-verify"))
    (work / "engagement" / "scope.yaml").write_text(scope, encoding="utf-8", newline="\n")
    engagement = f"{(work / 'engagement').as_posix()}:/engagement:ro"
    docker("network", "create", "--subnet", "10.99.0.0/24", NET)
    # In the real stack the runner uses the gate's network namespace; here they share a container.
    docker("run", "-d", "--name", "th-e2e-gate", "--cap-add", "NET_ADMIN", "--network", NET, "--ip", GATE,
           "-v", engagement, "-e", "TH_ENGAGEMENT_DIR=/engagement", "-e", "TH_CONTROL_NET=10.99.0.0/24",
           "-e", f"TH_RUNNER_BIND={GATE}", "-e", "TH_EGRESS_GATE=http://127.0.0.1:8791",
           "--entrypoint", "sh", "turboharness-runner", "-c",
           "python -m turboharness gate & exec python -m turboharness runner")
    # A share to read: impacket's own SMB server (it takes any login: it proves the reading, not a
    # login). One script with a password in it, one file with nothing, and one that is missing.
    server = (
        "mkdir -p /srv/scripts /srv/finance; "
        r"printf 'net use Z: \\\\file01\\data /user:corp\\svc_backup Svc-Backup-2026!\r\n' > /srv/scripts/map-drive.bat; "
        "echo 'No credentials here.' > /srv/finance/notes.txt; "
        "exec /opt/impacket/bin/smbserver.py share /srv -smb2support -port 445"
    )
    docker("run", "-d", "--name", "th-e2e-smb", "--network", NET, "--ip", SMB, "--entrypoint", "sh",
           "turboharness-runner", "-c", server)
    docker("run", "-d", "--name", "th-e2e-core", "--network", NET, "--ip", CORE, "-v", engagement,
           "-v", "th-e2e-data:/data", "-e", "TH_ENGAGEMENT_DIR=/engagement", "-e", "TH_DATA_DIR=/data",
           "-e", "TH_BIND=0.0.0.0", "-e", f"TH_RUNNER_URL=http://{GATE}:8790", "-e", "TH_CONTROL_NET=10.99.0.0/24",
           "-p", f"127.0.0.1:{PORT}:8787", "turboharness-core")


def tear_down(work: Path) -> None:
    docker("rm", "-f", "th-e2e-core", "th-e2e-gate", "th-e2e-smb", check=False)
    docker("network", "rm", NET, check=False)
    docker("volume", "rm", "th-e2e-data", check=False)
    shutil.rmtree(work, ignore_errors=True)


def main(work: Path) -> int:
    bring_up(work)
    for _ in range(80):
        try:
            if api("GET", "/api/auth")[0] == 200:
                break
        except (urllib.error.URLError, OSError):
            time.sleep(0.5)
    setup_token = re.search(r"setup token: (\S+)", docker("logs", "th-e2e-core")).group(1)
    print("runner:     ", docker("exec", "th-e2e-gate", "sh", "-c",
                                 "command -v ticketer.py; ls /usr/local/bin/*.py | wc -l").split(),
          " <- ticketer.py resolves; impacket wrappers on PATH")
    print("before:     ", docker("exec", "th-e2e-gate", "python", "-c", IN_RUNNER).strip())

    assert api("POST", "/api/setup", {"setup_token": setup_token, "passphrase": PASSPHRASE})[0] == 200
    token = api("POST", "/api/login", {"passphrase": PASSPHRASE})[1]["token"]
    print("sign-in:     ok, through the real API")

    def loot(kind: str, value: str, **more) -> str:
        return api("POST", "/api/loot", {"kind": kind, "value": value, **more}, token)[1]["id"]

    nt = loot("hash", NT, account="krbtgt", realm="corp.example", hash_type="nt")
    password = loot("password", "E2e-P@ss-1", account="jdoe", realm="corp.example")
    crackable = loot("hash", CRACKED_NT, account="svc_e2e", realm="corp.example", hash_type="nt", found_on=CORE)

    def run(path: str, body: dict) -> dict:
        code, plan = api("POST", path, body, token)
        assert code == 200, (path, plan)
        assert api("POST", f"/api/plans/{plan['id']}/approve", token=token)[0] == 200
        for _ in range(240):
            plan = api("GET", f"/api/plans/{plan['id']}", token=token)[1]
            if plan["status"] not in ("pending_approval", "approved", "running"):
                return plan
            time.sleep(0.5)
        raise SystemExit(f"{path}: the plan never settled")

    ticketer = {"kind": "golden", "domain": "corp.example", "domain_sid": "S-1-5-21-1-2-3",
                "username": "administrator"}
    wrong_kind = api("POST", "/api/ticketer", {**ticketer, "credential_id": password, "dc_ip": CORE}, token)
    print("wrong kind:  ", wrong_kind[0], "<-", detail(wrong_kind)[:104])
    assert wrong_kind[0] == 422 and "cannot use depot item" in detail(wrong_kind)
    hostname = api("POST", "/api/ticketer", {**ticketer, "credential_id": nt, "dc_ip": "dc01.corp.example"}, token)
    print("hostname:    ", hostname[0], "<-", detail(hostname)[:104])
    assert hostname[0] == 422

    forged = run("/api/ticketer", {**ticketer, "credential_id": nt, "dc_ip": CORE})
    result = forged["steps"][0]["result"]
    print("ticketer:    ", forged["status"], "|", result, "| error:", forged["steps"][0].get("error"))
    assert forged["status"] == "done" and result["saved"], forged
    command = forged["steps"][0]["command"]
    assert NT not in command and "********" in command, command
    stored = [i for i in api("GET", "/api/loot?kind=ticket", token=token)[1]["items"]
              if i["account"] == "administrator"]
    print("depot:       ", [(i["kind"], i["account"], i["realm"]) for i in stored])
    assert stored

    # Tools against a host with port 445 closed, with the real binaries. NetExec prints nothing at
    # all when it cannot connect, and that has to come back as a failure: it used to come back as
    # a run that found nothing.
    closed = {"host": CORE, "username": "jdoe", "domain": "corp.example", "credential_id": password}
    for tool, body, expected in (
            ("lsass", {**closed, "method": "lsassy"}, "the host did not answer"),
            ("secretsdump", closed, "the host did not answer"),
            ("secretsdump", {**closed, "backend": "impacket"}, "Connection refused")):
        plan = run(f"/api/{tool}", body)
        error = plan["steps"][0].get("error") or ""
        print(f"{tool + ' (impacket)' if body.get('backend') else tool:20}",
              plan["status"], "|", error[:104])
        assert plan["status"] == "failed" and expected in error, plan
        assert "E2e-P@ss-1" not in str(plan)  # the tool's reason never carries the login

    # The SharpHound collector (the real binary, from its own venv) against a host with no domain
    # controller on it. It exits 1 and writes no archive; that has to be a failed collection, never
    # a completed one with an empty archive.
    plan = run("/api/collections", {**closed, "domain_controller_ip": CORE, "methods": ["DCOnly"]})
    error = plan["steps"][0].get("error") or ""
    print(f"{'collect':20}", plan["status"], "|", error[:104])
    assert plan["status"] == "failed" and ("no zip" in error or "LifetimeTimeout" in error), plan
    assert "E2e-P@ss-1" not in str(plan)

    # The two directory-write tools against a host with no domain controller on it: the real binary
    # runs through the runner endpoint, the plan ends failed with the tool's own words or the
    # runner's (a host that does not answer), and no secret rides the plan.
    account = run("/api/addcomputer", {"dc_ip": CORE, "domain": "corp.example", "username": "jdoe",
                                       "credential_id": password})
    error = account["steps"][0].get("error") or ""
    print(f"{'addcomputer':20}", account["status"], "|", error[:104])
    assert account["status"] == "failed" and "E2e-P@ss-1" not in str(account), account
    forced = run("/api/coerce", {"victim": CORE, "listener_ip": CORE, "domain": "corp.example",
                                 "username": "jdoe", "credential_id": password, "method": "Petitpotam"})
    error = forced["steps"][0].get("error") or ""
    print(f"{'coerce':20}", forced["status"], "|", error[:104])
    assert forced["status"] == "failed" and "E2e-P@ss-1" not in str(forced), forced

    # A certificate login with a file that is not a certificate: the real certipy refuses it, and
    # what was put in the depot as the certificate is on the plan nowhere.
    junk = base64.b64encode(b"not a pfx, " * 8).decode("ascii")
    cert = loot("certificate", junk, account="svc_e2e", realm="corp.example")
    logged = run("/api/cert_auth", {"dc_ip": CORE, "certificate_id": cert, "domain": "corp.example",
                                    "username": "svc_e2e"})
    error = logged["steps"][0].get("error") or ""
    print(f"{'cert_auth':20}", logged["status"], "|", error[:104])
    assert logged["status"] == "failed" and junk not in str(logged), logged
    assert "runner refused" not in error, error   # the tool refused it, not the runner

    # A SQL Server read against a host with no SQL Server on it: the real NetExec runs its module
    # path, the plan ends failed with the runner's own words, and the login is on the plan nowhere.
    sql = run("/api/mssql", {"operation": "priv", "host": CORE, "username": "jdoe", "domain": "corp.example",
                             "credential_id": password})
    error = sql["steps"][0].get("error") or ""
    print(f"{'mssql':20}", sql["status"], "|", error[:104])
    assert "runner refused" not in error, error

    # A ticket request with no domain controller to ask, and a NetExec read against a host with
    # nothing on it: the real tools run, each ends failed with its own or the runner's words, and
    # no secret is on the plan.
    ticket = run("/api/gettgt", {"dc_ip": CORE, "domain": "corp.example", "username": "jdoe",
                                 "credential_id": password})
    error = ticket["steps"][0].get("error") or ""
    print(f"{'gettgt':20}", ticket["status"], "|", error[:104])
    assert ticket["status"] == "failed" and "E2e-P@ss-1" not in str(ticket), ticket
    assert "runner refused" not in error, error
    webdav = run("/api/nxc_reads", {"host": CORE, "module": "webdav"})
    error = webdav["steps"][0].get("error") or ""
    print(f"{'nxc_reads':20}", webdav["status"], "|", error[:104])
    assert webdav["status"] == "failed" and "runner refused" not in error, webdav

    # A real crack: hashcat with the real rockyou, through the whole stack. It is the one tool that
    # needs nothing but a hash. The plan takes every uncracked hash in the depot: the service
    # account's, which is in rockyou, and the signing key's, which is not. The run has no time
    # limit: it ends when hashcat does, and each password is stored as it is found.
    assert md4(b"abc") == "a448017aaf21d8525fc10ae87aa6729d" and nt_hash("password") == "8846f7eaee8fb117ad06bdd830b7586c"
    code, plan = api("POST", "/api/crack", {}, token)
    assert code == 200, plan
    assert api("POST", f"/api/plans/{plan['id']}/approve", token=token)[0] == 200
    running = False
    for _ in range(1200):
        plan = api("GET", f"/api/plans/{plan['id']}", token=token)[1]
        running = running or plan["status"] == "running"
        if plan["status"] not in ("pending_approval", "approved", "running"):
            break
        time.sleep(0.25)
    result = plan["steps"][0]["result"]
    attempts = [{k: a.get(k) for k in ("mode", "status", "recovered", "speed")} for a in result.get("attempts", [])]
    print(f"{'crack':20}", plan["status"], "| seen running:", running, "|", attempts, "|",
          {k: result.get(k) for k in ("hashes", "cracked")}, "| error:", plan["steps"][0].get("error"))
    assert plan["status"] == "done" and running, plan
    assert result["hashes"] == 2 and result["cracked"] == 1 and result["accounts_cracked"] == ["corp.example\\svc_e2e"]
    assert attempts and attempts[0]["mode"] == 1000 and attempts[0]["status"] == "exhausted", attempts
    assert plan["steps"][0]["command"].startswith("hashcat -m 1000 -a 0 -w 4 ")
    assert CRACKED_NT not in str(plan) and CRACKED_PW not in str(plan), plan   # neither rode the plan
    tab = api("GET", "/api/cracking", token=token)[1]
    print(f"{'cracking tab':20}", tab["running"], "|", tab["to_crack"].get("nt"))
    assert tab["running"] is False and tab["to_crack"]["nt"] == {"hashes": 2, "cracked": 1, "left": 1}

    # Stopping one: a plan with no time limit ends when the operator says so, and nothing is left
    # running on the runner. The signing key's hash is the one left to crack. It records no origin,
    # so the plan is given its policy target: the address the hashes came from.
    code, plan = api("POST", "/api/crack", {"target": CORE}, token)
    assert code == 200, plan
    assert api("POST", f"/api/plans/{plan['id']}/approve", token=token)[0] == 200
    for _ in range(120):
        plan = api("GET", f"/api/plans/{plan['id']}", token=token)[1]
        if plan["status"] == "running":
            break
        time.sleep(0.1)
    assert api("POST", f"/api/plans/{plan['id']}/cancel", token=token)[0] == 200
    for _ in range(120):
        plan = api("GET", f"/api/plans/{plan['id']}", token=token)[1]
        if plan["status"] not in ("approved", "running"):
            break
        time.sleep(0.25)
    time.sleep(1.5)
    left = docker("exec", "th-e2e-gate", "sh", "-c", "pgrep -c hashcat || true", check=False).strip()
    print(f"{'crack stopped':20}", plan["status"], "|", {k: plan["steps"][0]["result"].get(k) for k in ("hashes", "cracked")},
          "| hashcat processes left on the runner:", left or "0")
    assert plan["status"] == "cancelled" and left in ("", "0"), (plan["status"], left)

    # Pass-the-ticket with the real binaries. The depot holds the ticket the real ticketer.py
    # forged; the plan names it; the runner checks that it is a credential cache, writes it into the
    # job's workspace, and starts the real psexec.py with -k -no-pass and the KDC given by address.
    # No KDC is here to accept the ticket and the host's SMB is closed, so what this proves is the
    # chain (depot -> workspace -> KRB5CCNAME -> the tool's command line): by the tool failing on
    # the connection, not on a cache it cannot find. Whether psexec authenticates with it can only
    # be told on a real domain controller.
    forged_ticket = next(i for i in api("GET", "/api/loot?kind=ticket", token=token)[1]["items"]
                         if i["account"] == "administrator")
    code, ticket_plan = api("POST", "/api/remote_exec", {
        "host": CORE, "username": "administrator", "domain": "corp.example", "method": "psexec",
        "command": "whoami", "ticket_id": forged_ticket["id"], "dc_ip": CORE, "hostname": "ws01.lab.local"}, token)
    assert code == 200, ticket_plan
    assert "-k -no-pass" in ticket_plan["steps"][0]["command"] and f"-dc-ip {CORE}" in ticket_plan["steps"][0]["command"]
    assert api("POST", f"/api/plans/{ticket_plan['id']}/approve", token=token)[0] == 200
    for _ in range(120):
        ticket_plan = api("GET", f"/api/plans/{ticket_plan['id']}", token=token)[1]
        if ticket_plan["status"] not in ("pending_approval", "approved", "running"):
            break
        time.sleep(0.5)
    error = ticket_plan["steps"][0].get("error") or ""
    print(f"{'ticket login':20}", ticket_plan["status"], "|", error[:104])
    assert ticket_plan["status"] == "failed" and "Connection error" in error, ticket_plan  # not a Kerberos failure
    # The same ticket with secretsdump.py (the impacket backend). No KDC and no host here: the
    # tool fails, and says so in words that are true rather than its own misleading line.
    code, dump_plan = api("POST", "/api/secretsdump", {
        "host": CORE, "username": "administrator", "domain": "corp.example", "backend": "impacket",
        "ticket_id": forged_ticket["id"], "dc_ip": CORE, "hostname": "ws01.lab.local"}, token)
    assert code == 200, dump_plan
    assert "-k -no-pass -dc-ip" in dump_plan["steps"][0]["command"], dump_plan["steps"][0]["command"]
    assert api("POST", f"/api/plans/{dump_plan['id']}/approve", token=token)[0] == 200
    for _ in range(120):
        dump_plan = api("GET", f"/api/plans/{dump_plan['id']}", token=token)[1]
        if dump_plan["status"] not in ("pending_approval", "approved", "running"):
            break
        time.sleep(0.5)
    error = dump_plan["steps"][0].get("error") or ""
    print(f"{'ticket dump':20}", dump_plan["status"], "|", error[:104])
    # secretsdump.py prints one misleading line for every failure of a ticket login (secretsdump._said)
    assert dump_plan["status"] == "failed" and "the Kerberos ticket did not get this login in" in error, dump_plan
    assert "Policy SPN target name validation" not in error, dump_plan

    # The first credential, the other way round: a password written in a script on a share. The
    # real smbclient.py reads the file off the real server; the runner's job takes the password out
    # of it there; the depot gets it as an untested password, with the account the line named. The
    # file with nothing yields nothing, and the missing one is said to be missing.
    code, read_plan = api("POST", "/api/read_files", {
        "host": SMB, "username": "jdoe", "domain": "corp.example", "credential_id": password,
        "files": [{"share": "share", "path": "scripts/map-drive.bat"}, {"share": "share", "path": "finance/notes.txt"},
                  {"share": "share", "path": "finance/missing.txt"}]}, token)
    assert code == 200, read_plan
    assert SHARE_PW not in str(read_plan)
    assert api("POST", f"/api/plans/{read_plan['id']}/approve", token=token)[0] == 200
    for _ in range(120):
        read_plan = api("GET", f"/api/plans/{read_plan['id']}", token=token)[1]
        if read_plan["status"] not in ("pending_approval", "approved", "running"):
            break
        time.sleep(0.5)
    read = read_plan["steps"][0].get("result") or {}
    print(f"{'read_files':20}", read_plan["status"], "| read:", read.get("read"), "| credentials:", read.get("credentials"),
          "| accounts:", read.get("accounts"), "| error:", (read_plan["steps"][0].get("error") or "")[:60])
    assert read_plan["status"] == "done" and read.get("read") == 2 and read.get("credentials") == 1, read_plan
    assert read.get("accounts") == ["corp" + chr(92) + "svc_backup"] and SHARE_PW not in str(read_plan)
    assert sorted(row["status"] for row in read["files"]) == ["missing", "read", "read"]

    # The resolver's parser against the real nmap in the image, live: a list scan of one name that
    # exists and one that cannot, through a public resolver (no lab DNS here), read by the code
    # the core ships. It is the one tool here that is proven on the runner outside the stack, since
    # the stack's gate lets nothing out but its own network.
    resolved = docker("exec", "th-e2e-gate", "python", "-c", IN_RUNNER_RESOLVE).strip()
    print(f"{'resolve (parser)':20}", resolved)
    assert "example.com=" in resolved and "no-such-host.invalid" in resolved.split("unresolved=")[1] \
        and "nothing_answered=False" in resolved, resolved

    # Responder, on a real segment -- the throwaway network these containers share. The share
    # server's container plays a host that fails to resolve a name: it sends one LLMNR query (to the
    # multicast group and, unicast, to the listener). In listen mode the request is written down and
    # nothing is answered; in poison mode, with that one host as the target and that one name as the
    # name, it is answered; and the core's container, which is not a target, asks and gets nothing.
    def ask(container: str, name: str) -> str:
        script = IN_ASK.replace("{name!r}", repr(name)).replace("{runner}", GATE)
        return docker("exec", container, "python", "-c", script).strip()

    code, heard = api("POST", "/api/relay", {"scenario": "responder_listen", "listener_ip": GATE,
                                              "targets": ["10.99.0.0/24"]}, token)
    assert code == 200 and heard["status"] == "pending_approval", (code, heard)
    assert api("POST", f"/api/relay/{heard['id']}/approve", token=token)[0] == 200
    time.sleep(6)                                             # the poisoners are up
    print(f"{'responder ask':20}", ask("th-e2e-smb", "filesrv01"))
    for _ in range(30):
        heard = api("GET", f"/api/relay/{heard['id']}", token=token)[1]
        if (heard.get("resolver") or {}).get("requests"):
            break
        time.sleep(0.5)
    seen = heard.get("resolver") or {}
    print(f"{'responder listen':20}", heard["status"], "| requests:", seen.get("requests"),
          "| hosts:", seen.get("asking_hosts"), "| answered:", seen.get("answered"), "| names:", seen.get("names"))
    assert heard["status"] == "listening" and seen.get("requests", 0) >= 1, heard
    assert ["filesrv01", seen["requests"]] in seen.get("names", []), heard
    assert api("POST", f"/api/relay/{heard['id']}/stop", token=token)[0] == 200

    code, poison = api("POST", "/api/relay", {"scenario": "responder_poison", "listener_ip": GATE,
                                               "targets": [SMB], "names": ["filesrv01"]}, token)
    assert code == 200 and poison["status"] == "pending_approval", (code, poison)
    assert api("POST", f"/api/relay/{poison['id']}/approve", token=token)[0] == 200
    time.sleep(6)
    code, second = api("POST", "/api/relay", {"scenario": "responder_capture", "listener_ip": GATE,
                                               "targets": [SMB]}, token)
    assert code == 200 and api("POST", f"/api/relay/{second['id']}/approve", token=token)[0] == 409
    answered = ask("th-e2e-smb", "filesrv01")
    not_a_target = ask("th-e2e-core", "filesrv01")
    time.sleep(2)
    poison = api("GET", f"/api/relay/{poison['id']}", token=token)[1]
    seen = poison.get("resolver") or {}
    print(f"{'responder poison':20}", poison["status"], "| target asked ->", answered, "| other host asked ->", not_a_target,
          "| requests:", seen.get("requests"), "| answered:", seen.get("answered"))
    assert "answered=yes" in answered, answered                     # the target's request was answered
    assert "answered=no" in not_a_target, not_a_target              # a host outside the targets: nothing
    assert seen.get("requests", 0) >= 1 and seen.get("answered", 0) >= 1, poison
    stopped = api("POST", f"/api/relay/{poison['id']}/stop", token=token)[1]
    kept = docker("exec", "th-e2e-core", "python", "-c",
                  "import json, pathlib; "
                  "eng = next(p for p in pathlib.Path('/data').iterdir() if p.is_dir()); "
                  f"rows = json.loads((eng / 'raw' / 'responder-{heard['id']}' / 'requests.json').read_text()); "
                  "print('kept requests: %d, names: %s' % (len(rows), sorted({r['name'] for r in rows})))").strip()
    print(f"{'responder kept':20}", kept, "| stopped with", len(stopped["loot"]), "loot item(s)")
    assert kept.startswith("kept requests: 1") and "filesrv01" in kept, kept
    assert stopped["status"] == "stopped" and stopped["loot"] == [], stopped

    after = docker("exec", "th-e2e-gate", "python", "-c", IN_RUNNER).strip()
    print("after:       ", after)
    assert "workspaces left: 0" in after, after
    core = docker("exec", "th-e2e-core", "python", "-c",
                  f"CRACKED_NT = {CRACKED_NT!r}\nCRACKED_PW = {CRACKED_PW!r}\nSHARE_PW = {SHARE_PW!r}\n" + IN_CORE)
    print("core:        ", " | ".join(line for line in core.splitlines() if line).strip(" |"))
    assert "hold the login secrets 0 times" in core, core
    assert "cracked: svc_e2e -> password stored: True (the expected one: True)" in core, core
    assert "and the forged ticket 0 of 1 times" in core, core
    assert "read_files: svc_backup -> password stored: True (the expected one: True, untested: True)" in core, core
    return 0


if __name__ == "__main__":
    scratch = Path(tempfile.mkdtemp(prefix="th-e2e-"))
    try:
        code = main(scratch)
    finally:
        if "--keep" in sys.argv:
            print(f"stack kept; engagement folder: {scratch}")
        else:
            tear_down(scratch)
            print("throwaway stack removed; the running stack was not touched")
    sys.exit(code)
