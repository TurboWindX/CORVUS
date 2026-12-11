"""Spike for the ssh_tun transport, kept as the record of what was tried before it was built
(2026-12-12). It answered its three questions -- yes, yes, yes -- and showed the one thing the
design had to add: neither ssh nor tun2socks ends when the gate takes the TUN away. It still runs
tun2socks, which the image no longer carries: through it every port of every host read "open", and
it was replaced by core/src/turboharness/pivot_tun.py.

Run inside a container with NET_ADMIN, SETUID, SETGID and
/dev/net/tun (a stand-in for the gate + pivot-ssh containers), with an sshd host at JUMP that a
target at TARGET is reachable only through. It answers three questions:

  1. does tun2socks, as an unprivileged uid with no capability, attach to a TUN the gate made for it;
  2. does OpenSSH as that uid log in with a password that is on no command line, against a pinned host key;
  3. does traffic route through it, and does an nftables rule on the SOCKS port hold for every other uid.

    python ssh_spike.py <jump ip> <ssh user> <ssh password> <target ip>
"""

import ctypes
import os
import pty
import select
import subprocess
import sys
import time

JUMP, USER, PASSWORD, TARGET = sys.argv[1:5]
PORT, TUN, UID = 10801, "pivot0", 65534


def run(*argv, check=True):
    done = subprocess.run(argv, capture_output=True, text=True)
    if check and done.returncode != 0:
        raise SystemExit(f"{argv} failed: {done.stderr.strip()[:300]}")
    return done.stdout.strip()


def demote():
    os.setgroups([])
    os.setgid(UID)
    os.setuid(UID)
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    libc.prctl(38, 1, 0, 0, 0)  # PR_SET_NO_NEW_PRIVS

    class Header(ctypes.Structure):
        _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int32)]

    class Data(ctypes.Structure):
        _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32), ("inheritable", ctypes.c_uint32)]

    header, data = Header(0x20080522, 0), (Data * 2)(Data(0, 0, 0), Data(0, 0, 0))
    assert libc.capset(ctypes.byref(header), ctypes.byref(data)) == 0


def spawn(argv, env=None):
    """Start a process as the proxy uid with no capability, on a PTY we keep, like the gate does."""
    pid, fd = pty.fork()
    if pid == 0:
        try:
            demote()
            os.execvpe(argv[0], argv, {**os.environ, **(env or {})})
        except BaseException as exc:
            os.write(2, f"exec failed: {exc}\n".encode())
            os._exit(127)
    time.sleep(0.8)  # by now the child has given up its privileges and exec'd
    return pid, fd


def drain(fd, seconds):
    out, end = b"", time.monotonic() + seconds
    while time.monotonic() < end:
        ready, _, _ = select.select([fd], [], [], 0.2)
        if ready:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            out += chunk
    return out.decode("utf-8", "replace")


def identity(pid):
    with open(f"/proc/{pid}/status") as handle:
        keep = [line.strip() for line in handle if line.split(":")[0] in ("Uid", "CapEff", "CapPrm", "NoNewPrivs")]
    return " | ".join(keep)


# -- 1. the gate's part: the TUN, owned by the proxy uid, with its route -------------------------------
run("ip", "link", "del", TUN, check=False)
print("tuntap add (user, vnet_hdr):", run("ip", "tuntap", "add", "dev", TUN, "mode", "tun", "user", str(UID), "vnet_hdr", check=False) or "ok")
run("ip", "link", "set", TUN, "up")
run("ip", "addr", "add", "198.18.0.1/30", "dev", TUN)
run("ip", "route", "replace", f"{TARGET}/32", "dev", TUN)
print("route:", run("ip", "route", "get", TARGET).splitlines()[0])

# -- 2. the password reaches ssh through an askpass program, never the command line --------------------
os.makedirs("/tmp/spike", exist_ok=True)
with open("/tmp/spike/askpass", "w") as handle:
    handle.write('#!/bin/sh\nprintf %s "$SPIKE_PW"\n')
run("cp", "/tmp/kh", "/tmp/spike/known_hosts")
run("chown", f"{UID}:{UID}", "/tmp/spike/askpass", check=False)  # may be refused: no CAP_CHOWN
os.chmod("/tmp/spike/askpass", 0o755)
os.chmod("/tmp/spike/known_hosts", 0o644)
grep = subprocess.run(["grep", "-v", "^#", "/tmp/spike/known_hosts"], capture_output=True, text=True).stdout
with open("/tmp/spike/known_hosts", "w") as handle:
    handle.write(grep)
ssh_pid, ssh_fd = spawn([
    "ssh", "-N",
    "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile=/tmp/spike/known_hosts",
    "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
    "-o", "PreferredAuthentications=password,keyboard-interactive", "-o", "PubkeyAuthentication=no",
    "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes" if False else "ControlMaster=no",
    "-D", f"127.0.0.1:{PORT}", f"{USER}@{JUMP}",
], env={"SSH_ASKPASS": "/tmp/spike/askpass", "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":0", "SPIKE_PW": PASSWORD})
print("ssh:", identity(ssh_pid))
said = drain(ssh_fd, 4)
print("ssh said:", " ".join(said.split())[:300])
print("ssh argv on disk has the password:", PASSWORD in open(f"/proc/{ssh_pid}/cmdline").read() if os.path.exists(f"/proc/{ssh_pid}/cmdline") else "(ssh gone)")

# -- 3. tun2socks, the same way ---------------------------------------------------------------------------
t2s_pid, t2s_fd = spawn(["/usr/local/bin/tun2socks", "--device", TUN, "--proxy", f"socks5://127.0.0.1:{PORT}", "--loglevel", "warn"])  # v2.7: long flags take two dashes
print("tun2socks:", identity(t2s_pid))
print("tun2socks said:", " ".join(drain(t2s_fd, 4).split())[:400])
time.sleep(1)
print("tun2socks alive:", os.path.exists(f"/proc/{t2s_pid}"))

# -- 4. through the tunnel ----------------------------------------------------------------------------------
got = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "12", f"http://{TARGET}/"], capture_output=True, text=True)
print(f"curl http://{TARGET}/ through {TUN}: {got.stdout!r} {got.stderr.strip()[:120]}")

# -- 5. the SOCKS port is the proxy's alone ----------------------------------------------------------------
run("nft", "-f", "-", check=False) if False else None
script = subprocess.run(["nft", "-f", "-"], input=(
    "table inet spike {\n"
    " chain output {\n"
    "  type filter hook output priority 0; policy accept;\n"
    f"  oifname \"lo\" tcp dport {PORT} meta skuid {UID} accept\n"
    f"  tcp dport {PORT} drop\n"
    " }\n"
    "}\n"), capture_output=True, text=True)
print("nft:", script.returncode, script.stderr.strip()[:200])
direct = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "6", f"--socks5-hostname", f"127.0.0.1:{PORT}", f"http://{TARGET}/"], capture_output=True, text=True)
print(f"root -> SOCKS port directly: {direct.stdout!r} exit {direct.returncode} (28 = timed out, i.e. dropped)")
got = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "12", f"http://{TARGET}/"], capture_output=True, text=True)
print(f"curl through {TUN} with the rule in place: {got.stdout!r}")
run("nft", "delete", "table", "inet", "spike", check=False)

# -- 6. the gate takes the TUN away: both end ----------------------------------------------------------------
run("ip", "link", "del", TUN)
time.sleep(3)
for name, pid in (("ssh", ssh_pid), ("tun2socks", t2s_pid)):
    try:
        done, _ = os.waitpid(pid, os.WNOHANG)
        print(f"{name} after the TUN was deleted:", "exited" if done else "still running")
    except ChildProcessError:
        print(f"{name}: already gone")
for pid in (ssh_pid, t2s_pid):
    try:
        os.kill(pid, 9)
    except OSError:
        pass
