"""Gate-side governed pivot controller (Phase 1: ligolo-ng proxy on gate-owned TUN).

Security invariants enforced here (below the runner, inside `gate`):
  1. No privilege on `ligolo-proxy`: `gate` creates `pivot0` (`ip tuntap add dev pivot0 mode tun
     user 65534`), brings it UP, and manages every kernel route and `nftables` rule. `ligolo-proxy`
     runs as that unprivileged uid (so it can attach to the TUN it owns, and nothing else), after
     `prctl(PR_SET_NO_NEW_PRIVS, 1)` with effective, permitted and inheritable capabilities cleared:
     it cannot create interfaces, add routes, alter firewall rules, signal or trace the gate. The
     gate itself needs `SETUID` and `SETGID` for that one step (compose.yaml). The bounding set is
     the one thing left to it (see drop_all_caps_and_nnp). `lab/pivot/selftest.py` checks it live.
  2. No loopback control surface: `ligolo-ng.yaml` sets `web.enabled: false` and `web.enableui:
     false`, and `-laddr` binds strictly to the carrier interface's IP (never `0.0.0.0`).
  3. Source-address admission control: `egress.ruleset()` installs `chain input` admitting only
     `iifname "<carrier>" ip saddr <agent_addr> tcp dport <port> accept` and dropping everything
     else on `<port>` (including `runner` dialing from the shared network namespace).
  4. Scope + collision enforcement: every CIDR is partitioned against `scope.yaml` on start AND on
     every 3 s gate refresh. If a CIDR becomes excluded, BOTH its kernel route and its `nftables`
     accept rule are removed together. Four route collisions are refused outright at start.
  5. Renewable lease: `core` renews active pivots on a short TTL (default 60 s). If `core` crashes
     and stops renewing, `gate` tears down proxy, TUN, routes, and rules automatically.
"""

from __future__ import annotations

import contextlib
import ctypes
import ipaddress
import os
import re
import select
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from .policy.scope import ActionClass, ScopeEngine, Verdict
from .pivot_models import pivot_port_problem

MAX_PIVOTS = 4   # pivots at once, and so the most hops in a chain (each hop rides the one before)
# The uid (and gid) the proxy runs under, and the only one that may open a pivot TUN. 65534 is
# "nobody" in the image; it owns nothing there and belongs to no group.
PROXY_UID = 65534
PROXY_GID = 65534
# The uid of the `pivot-ssh` container's service (ssh and pivot-tun), the other tunnel transport
# (`ssh_tun`). Its own uid, so that the one proxy can never use what is admitted to the other: the
# SOCKS port on the loopback is this uid's alone, and its way out is the jump host alone.
SSH_PROXY_UID = 65533
CALL_WAIT_S = 150.0   # how long one call may take: the proxy's own dial has no timeout, and an address nothing answers stays pending
SOCKS_BASE_PORT = 10800  # ssh listens here for pivot-tun: pivot0 on 10800, pivot1 on 10801, ...
SSH_TUN_ADDRESS = "198.18.0.1/30"  # the gate's own address on an SSH pivot's TUN: packets need a source
SSH_TUN_MTU = 60000  # the tunnel is a stream inside SSH: big packets mean few of them for pivot-tun
TRANSPORTS = ("ligolo", "ssh")
DEFAULT_LEASE_TTL_S = 60.0
MIN_LEASE_TTL_S = 15.0
MAX_LEASE_TTL_S = 300.0
_PIVOT_PREFIX = "pivot"
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
# A line of the proxy's output that says something: a logrus tag, a logrus timestamp, or an
# agent or a tunnel being mentioned. The rest is the prompt being redrawn.
# ... or what its command line refuses (`error: ...`: found in the lab, where the watcher dropped
# exactly the line that said the agent was not the pinned one)
_SAYS_SOMETHING = re.compile(
    r"\b(?:ERRO|WARN|INFO|DEBU|FATA|TRAC)\b\[|^\d{4}/\d\d/\d\d |Agent (?:joined|connected)|tunnel|^error: ", re.I)
# What the proxy prints (v0.9.3) with an agent's name and address: "Agent joined." when one
# called in, "Agent connected." when the proxy called one (connect_agent: a hop past the first).
# On the terminal the gate gives it, the message is bare (INFO[0000] Agent joined.  id=...); without
# one, the same logger quotes it (msg="Agent joined." id=...). Both are taken.
_AGENT_JOIN_RE = re.compile(r'Agent (?:joined|connected)\.?"?\s+id=(\S+)\s+name=(\S+)\s+remote="([^"]+)"')
# What the proxy prints (v0.9.3) when an agent's connection ends, in either direction.
_AGENT_GONE = ("Agent dropped", "Lost tunnel connection with agent")
# What connect_agent prints (v0.9.3) when the agent it called is not the one the operator pinned.
_WRONG_AGENT_CERT = "certificate does not match fingerprint"
# ... and when nothing answered where the agent should be listening: the operator may not have
# started it yet, so the proxy is told to call again.
_DIAL_RETRY = ("dial tcp", "connect: connection refused", "no route to host", "i/o timeout", "connection timed out")
# ligolo-ng v0.9.3 listener lines (app.go: logrus.Infof("Listener %d created on remote agent!") and
# "Listener stopped: [#%d] ...").
_LISTENER_CREATED = re.compile(r"Listener (\d+) created on remote agent")
_LISTENER_STOPPED = re.compile(r"Listener stopped:.*\[#(\d+)\]")
_COMMAND_ERROR = re.compile(r"^error: ", re.I)
_HEX_FP = re.compile(r"^[0-9a-f]{64}$")
DIAL_PORT_BASE = 12000  # a proxy that calls its agent still opens a listener: on loopback, port 12000 + n, closed to all
# The proxy's own configuration: no API, no Web UI, on any address.
CONFIG = "web:\n  enabled: false\n  enableui: false\n"


class PivotGateError(ValueError):
    """Refusal or operational failure inside the gate's pivot controller."""


@dataclass(frozen=True)
class PivotRuleSpec:
    """Firewall data passed from PivotManager to egress.ruleset()."""

    interface: str
    carrier: str
    agent_addr: str
    listen_port: int
    cidrs: tuple[str, ...]
    transport: str = "ligolo"  # ligolo: an input rule admits the agent. ssh: the SOCKS port is one uid's
    socks_port: int = 0
    parent_interface: str = ""  # a hop past the first: the TUN it rides
    dial_port: int = 0          # ligolo, riding another pivot: its proxy's listener, closed to all


def drop_all_caps_and_nnp() -> None:
    """Drop ALL Linux capabilities (Eff/Prm/Inh=0) and set PR_SET_NO_NEW_PRIVS.

    Works inside `cap_drop: [ALL], cap_add: [NET_ADMIN]` with no CAP_SETUID or CAP_SETPCAP.
    """
    if not hasattr(os, "fork"):
        return
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    PR_SET_NO_NEW_PRIVS = 38
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))

    class _CapHeader(ctypes.Structure):
        _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int32)]

    class _CapData(ctypes.Structure):
        _fields_ = [
            ("effective", ctypes.c_uint32),
            ("permitted", ctypes.c_uint32),
            ("inheritable", ctypes.c_uint32),
        ]

    # _LINUX_CAPABILITY_VERSION_3 = 0x20080522 uses two 32-bit capability structs.
    hdr = _CapHeader(0x20080522, 0)
    data = (_CapData * 2)(_CapData(0, 0, 0), _CapData(0, 0, 0))
    if libc.capset(ctypes.byref(hdr), ctypes.byref(data)) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    # The BOUNDING set keeps the gate's three capabilities: dropping from it needs CAP_SETPCAP,
    # which the gate does not have. That is only a way back for a binary with file capabilities
    # (under no-new-privs, such a binary may still grant what the bounding set holds), and the
    # image has none; lab/pivot/selftest.py checks that it stays that way.


def become_proxy_user() -> None:
    """In a freshly forked child: give up every group and become the proxy's uid.

    Needs CAP_SETUID and CAP_SETGID in the gate, which is the only reason it has them. A process
    that is root without them cannot change uid at all, so this is refused loudly, not skipped.
    """
    try:
        os.setgroups([])
        os.setgid(PROXY_GID)
        os.setuid(PROXY_UID)
    except OSError as exc:
        raise PivotGateError(
            f"could not start the proxy as uid {PROXY_UID}: {exc}. The gate needs SETUID and SETGID"
        ) from exc


def _default_run(*argv: str, stdin: str | None = None) -> tuple[int, str, str]:
    try:
        done = subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=15)
        return done.returncode, done.stdout, done.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)


def filter_scope_cidrs(cidrs: list[str], scope: ScopeEngine) -> tuple[list[str], list[str]]:
    """Trim excluded/denied sub-ranges out of `cidrs` via `scope.yaml`.

    Returns `(allowed_cidrs, excluded_cidrs)` collapsed cleanly per address family.
    """
    allowed_v4: list[ipaddress.IPv4Network] = []
    allowed_v6: list[ipaddress.IPv6Network] = []
    excluded: list[str] = []
    for raw in cidrs:
        try:
            part = scope.partition(raw.strip(), ActionClass.active_safe)
        except ValueError as exc:
            raise PivotGateError(f"invalid CIDR {raw!r}: {exc}") from exc
        for piece in part.pieces:
            net = ipaddress.ip_network(piece.network, strict=False)
            if piece.verdict is Verdict.allow:
                if net.version == 4:
                    allowed_v4.append(net)  # type: ignore[arg-type]
                else:
                    allowed_v6.append(net)  # type: ignore[arg-type]
            else:
                excluded.append(str(net))
    allowed = [str(n) for n in ipaddress.collapse_addresses(allowed_v4)] + [
        str(n) for n in ipaddress.collapse_addresses(allowed_v6)
    ]
    return allowed, excluded


def local_interface_networks(interfaces: list[dict], *, exclude_prefixes: tuple[str, ...] = (_PIVOT_PREFIX,)) -> list[str]:
    """Extract all global/site-local subnets currently assigned to non-pivot interfaces."""
    nets: list[str] = []
    for iface in interfaces:
        name = str(iface.get("ifname") or "")
        if name == "lo" or any(name.startswith(p) for p in exclude_prefixes):
            continue
        for addr in iface.get("addr_info", []):
            if addr.get("family") not in ("inet", "inet6"):
                continue
            local = addr.get("local")
            prefix = addr.get("prefixlen")
            if not local or prefix is None:
                continue
            with contextlib.suppress(ValueError):
                net = ipaddress.ip_network(f"{local}/{prefix}", strict=False)
                if not net.is_link_local and not net.is_loopback:
                    nets.append(str(net))
    return nets


def carrier_ip_for(interface: str, interfaces: list[dict], *, family: int = 4) -> str | None:
    """Return the first global IPv4 (or IPv6) address assigned to `interface`."""
    wanted_family = "inet" if family == 4 else "inet6"
    for item in interfaces:
        if item.get("ifname") != interface:
            continue
        for addr in item.get("addr_info", []):
            if addr.get("family") == wanted_family and addr.get("scope") == "global" and addr.get("local"):
                return str(addr["local"])
    return None


def check_pivot_collisions(
    cidrs: list[str],
    agent_addr: str,
    control_net: str | None,
    local_nets: list[str],
    active_pivots: dict[str, list[str]],
    jump_hosts: dict[str, str] | None = None,
) -> str | None:
    """Enforce the five mandatory route-collision refusals at pivot start.

    1. Control network overlap (core <-> runner link must never route into a pivot).
    2. Namespace-local network overlap (primary egress/uplink subnet must not be hijacked).
    3. Containing `agent_addr` (routing the jump host into its own tunnel loops and breaks it).
    4. Overlap with another active pivot's CIDRs.
    5. Containing the jump host of another active pivot (`jump_hosts`: its id and the address its
       tunnel is carried by). Rule 3 was only ever run for the new pivot's own jump host, so a
       rider or a sibling whose CIDRs held another pivot's jump host was started, and its route
       took that pivot's carrier away: the chain came down.
    """
    try:
        agent_ip = ipaddress.ip_address(agent_addr)
    except ValueError as exc:
        return f"invalid agent_addr {agent_addr!r}: {exc}"

    ctrl = ipaddress.ip_network(control_net, strict=False) if control_net else None
    locals_parsed = []
    for raw in local_nets:
        with contextlib.suppress(ValueError):
            locals_parsed.append(ipaddress.ip_network(raw, strict=False))

    for raw in cidrs:
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            return f"invalid CIDR {raw!r}: {exc}"
        if ctrl is not None and net.version == ctrl.version and net.overlaps(ctrl):
            return f"CIDR {net} overlaps the internal control network ({ctrl}); refused"
        for lnet in locals_parsed:
            if net.version == lnet.version and net.overlaps(lnet):
                return f"CIDR {net} overlaps namespace-local network ({lnet}); refused"
        if agent_ip.version == net.version and agent_ip in net:
            return f"CIDR {net} contains the pivot jump host itself ({agent_ip}); refused to prevent routing loop"
        for other_id, other_cidrs in active_pivots.items():
            for other_raw in other_cidrs:
                with contextlib.suppress(ValueError):
                    onet = ipaddress.ip_network(other_raw, strict=False)
                    if net.version == onet.version and net.overlaps(onet):
                        return f"CIDR {net} overlaps active pivot {other_id} ({onet}); refused"
    for other_id, other_addr in (jump_hosts or {}).items():
        try:
            other_ip = ipaddress.ip_address(other_addr)
        except ValueError:
            continue
        for raw in cidrs:
            net = ipaddress.ip_network(raw, strict=False)
            if other_ip.version == net.version and other_ip in net:
                return (f"CIDR {net} contains the jump host of active pivot {other_id} ({other_ip}): routing it here "
                        f"would take that pivot's own tunnel away; refused")
    return None


class GateCert:
    """One ephemeral TLS certificate per gate instance, generated on first use via openssl."""

    def __init__(self, cert_dir: Path, run_fn: Callable[..., tuple[int, str, str]] = _default_run) -> None:
        self.cert_dir = cert_dir
        self.cert_path = cert_dir / "cert.pem"
        self.key_path = cert_dir / "key.pem"
        self._run = run_fn
        self._fingerprint: str = ""
        self._lock = threading.Lock()

    def ensure(self) -> tuple[Path, Path, str]:
        with self._lock:
            if self._fingerprint and self.cert_path.is_file() and self.key_path.is_file():
                return self.cert_path, self.key_path, self._fingerprint
            self.cert_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
            code, _, err = self._run(
                "openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", str(self.key_path), "-out", str(self.cert_path),
                "-days", "7", "-nodes", "-subj", "/CN=corvus-pivot",
            )
            if code != 0:
                raise PivotGateError(f"failed to generate gate TLS certificate: {err.strip()[:200]}")
            # Readable by the proxy's uid, which is not the gate's: the key is a seven-day
            # certificate for this one tunnel, and the directory is inside the gate's own
            # container, where the gate and the proxy are the only processes.
            with contextlib.suppress(OSError):
                os.chmod(self.cert_dir, 0o755)
                os.chmod(self.key_path, 0o644)
                os.chmod(self.cert_path, 0o644)
            code, out, err = self._run(
                "openssl", "x509", "-in", str(self.cert_path), "-noout", "-fingerprint", "-sha256"
            )
            if code != 0 or "=" not in out:
                raise PivotGateError(f"failed to read certificate fingerprint: {err.strip()[:200]}")
            self._fingerprint = out.split("=", 1)[1].replace(":", "").strip().lower()
            return self.cert_path, self.key_path, self._fingerprint

    @property
    def fingerprint(self) -> str:
        if not self._fingerprint:
            with contextlib.suppress(PivotGateError):
                self.ensure()
        return self._fingerprint


@dataclass(frozen=True)
class Dial:
    """A hop past the first: the proxy calls a bind-mode agent on the jump host, through the TUN
    of the hop before, and takes it for what the operator pinned (the fingerprint of the
    certificate the agent generated when it started: `agent -bind` prints it)."""

    host: str
    port: int
    fingerprint: str


class LigoloProcess:
    """Manages one zero-capability ligolo-ng v0.9.x proxy process over a PTY.

    One proxy per hop. The first hop's proxy listens for its agent to call in. A later hop's
    proxy calls its agent (connect_agent), which is a plain TCP connection from the proxy through
    the kernel -- so through the TUN of the hop before, where the jump host's address is routed --
    and pins the agent's certificate by the fingerprint the operator supplied. (The proxy's own
    `session` command picks an agent from a list whose order is a Go map's, so a proxy that held
    two agents could not be driven reliably from a terminal; with one agent each, it is the same
    three typed commands for every hop.)
    """

    def __init__(
        self,
        binary: str,
        work_dir: Path,
        cert_path: Path,
        key_path: Path,
        listen_addr: str,
        listen_port: int,
        tun_name: str,
        dial: Dial | None = None,
    ) -> None:
        self.dial = dial
        self.binary = binary
        self.work_dir = work_dir
        self.cert_path = cert_path
        self.key_path = key_path
        self.listen_addr = listen_addr
        self.listen_port = listen_port
        self.tun_name = tun_name
        self.pid: int | None = None
        self.fd: int | None = None
        self.state: str = "starting"  # starting | waiting_agent | active | lost | stopped
        self.problem: str = ""        # set when the proxy would not end (see stop)
        self.agent_info: dict = {}
        self.log: deque[str] = deque(maxlen=40)
        self._log_seq: int = 0
        self._log_ring: deque[tuple[int, str]] = deque(maxlen=40)
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._command_lock = threading.Lock()   # one typed command at a time (the PTY is a terminal)
        self._attached = False
        self._wrong_agent: str | None = None  # what the proxy said when the agent was not the pinned one
        self._call_failed = False             # the proxy said its call did not get through (so another is due)

    def _record_log(self, line: str) -> None:
        self._log_seq = getattr(self, "_log_seq", 0) + 1
        self.log.append(line)
        ring = getattr(self, "_log_ring", None)
        if ring is None:
            ring = deque(maxlen=40)
            self._log_ring = ring
        ring.append((self._log_seq, line))

    def start(self) -> None:
        if not Path(self.binary).is_file():
            raise PivotGateError(f"ligolo-ng proxy binary not found at {self.binary}")
        import pty  # POSIX only (gate runs in Linux container)

        # The proxy rewrites its configuration file when it starts (viper saves what it read), so
        # the file is made by the unprivileged child, which is then its owner. The gate (root,
        # without CAP_CHOWN) can only hand over a directory others may write in; it is inside the
        # gate's own container and nothing else runs there.
        self.work_dir.mkdir(mode=0o777, parents=True, exist_ok=True)
        os.chmod(self.work_dir, 0o777)
        cfg_path = self.work_dir / "ligolo-ng.yaml"
        host = f"[{self.listen_addr}]" if ":" in self.listen_addr else self.listen_addr
        argv = [
            self.binary,
            "-nobanner",
            "-config", str(cfg_path),
            "-certfile", str(self.cert_path),
            "-keyfile", str(self.key_path),
            "-laddr", f"{host}:{int(self.listen_port)}",
            "-history", "",
        ]
        pid, fd = pty.fork()
        if pid == 0:
            try:
                become_proxy_user()
                drop_all_caps_and_nnp()
                cfg_path.write_text(CONFIG, encoding="utf-8")
                os.chdir(str(self.work_dir))
                os.execv(self.binary, argv)
            except BaseException as exc:  # pragma: no cover - child exec path
                os.write(2, f"ligolo-proxy exec failed: {exc}\n".encode("utf-8", errors="replace"))
                os._exit(127)
        self.pid = pid
        self.fd = fd
        self.state = "waiting_agent"
        self._thread = threading.Thread(target=self._watch, name=f"ligolo-{self.tun_name}", daemon=True)
        self._thread.start()
        if self.dial is not None:
            threading.Thread(target=self._send_dial, daemon=True).start()

    def _send_dial(self) -> None:
        """Type the call to the agent, and type it again until something answers.

        The agent is started by the operator, by hand, on a host the tunnel has only just begun
        to reach; a call that nothing answers yet is not a failure, so it is typed again until
        the proxy logs the agent: soon when the proxy says the call failed, otherwise when the
        call has had its time. It goes on for as long as the pivot lives (its lease, which the
        core renews while the operator starts the agent). An agent that is there and is not the
        one the operator pinned is a failure, and the watcher ends the tunnel for it."""
        target = f"{self.dial.host}:{self.dial.port}"
        unanswered = 0
        while True:
            if self.fd is None or self._stop_event.is_set() or self.state != "waiting_agent" or self._attached:
                return
            try:
                with self._command_lock:
                    os.write(self.fd, f"connect_agent --ip {target} --accept-fingerprint {self.dial.fingerprint}\n".encode("ascii"))
            except OSError:
                return
            deadline = time.monotonic() + CALL_WAIT_S
            while time.monotonic() < deadline and self.state == "waiting_agent" and not self._attached:
                if self._stop_event.is_set() or self._wrong_agent is not None or self._call_failed:
                    break
                time.sleep(0.3)
            if self._attached or self._wrong_agent is not None or self._stop_event.is_set():
                return
            # only the proxy's own word that the call failed gets another one typed soon: while a
            # call is still pending its command line is busy, and what is typed now waits behind it
            failed, self._call_failed = self._call_failed, False
            time.sleep(5.0 if failed else 0.0)
            unanswered += 1
            if unanswered % 8 == 1:
                self.log.append(f"[gate] nothing has answered at {target} yet: is the agent started there, in bind mode?")

    def _send_attach(self) -> None:
        """Select the joined session and start tunneling on the pre-created TUN interface.

        The proxy has no control socket: its own command line is the only way in, so the commands
        are typed on the PTY the gate holds. It is tried again until the proxy says the tunnel
        started, since the agent list is drawn a moment after the join is logged.
        """
        for attempt in range(6):
            if self.fd is None or self._stop_event.is_set() or self.state in ("active", "lost"):
                return
            try:
                with self._command_lock:
                    os.write(self.fd, b"session\n")
                    time.sleep(0.8)
                    os.write(self.fd, b"\n")  # the first agent in the list is the only one admitted
                    time.sleep(0.8)
                    os.write(self.fd, f"tunnel_start --tun {self.tun_name}\n".encode("ascii"))
            except OSError:
                return
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and self.state == "waiting_agent":
                if self._stop_event.is_set():
                    return
                time.sleep(0.2)
            if self.state == "active":
                return
            time.sleep(1.0)
        self.log.append("[gate] the proxy did not start the tunnel on the agent's session")

    def command(self, line: str, *, expect: re.Pattern[str], timeout: float = 8.0) -> tuple[str, re.Match[str]]:
        """Type one command on the proxy's terminal and wait for its answer in the log. `expect`
        matches the line; `error: ...` and a lost tunnel end it at once. The PTY is a terminal, so
        one command at a time (the lock) and the answer is read back from the watcher's log.

        Nothing here is a control socket: this is the same interface an operator uses by hand, and
        a command that never answers is a timeout, not a silent success."""
        if self.fd is None or self.state != "active":
            raise PivotGateError(f"the pivot's tunnel is {self.state}: no listener can be made on it")
        with self._command_lock:
            mark = self._log_seq
            try:
                os.write(self.fd, (line + "\n").encode("ascii"))
            except OSError as exc:
                raise PivotGateError(f"the proxy's terminal would not take the command: {exc}") from exc
            deadline = time.monotonic() + max(timeout, 1.0)
            while time.monotonic() < deadline:
                for _seq, entry in list(self._log_ring):
                    if _seq <= mark:
                        continue
                    match = expect.search(entry)
                    if match:
                        return entry, match
                    if _COMMAND_ERROR.match(entry):
                        raise PivotGateError(entry)
                if self.state != "active":
                    raise PivotGateError(f"the pivot's tunnel ended while the command ran ({self.state})")
                time.sleep(0.15)
        raise PivotGateError(f"the proxy did not answer {line!r} in {timeout:.0f}s")

    def listener_add(self, listen_addr: str, listen_port: int, to: str, proto: str = "tcp",
                     timeout: float = 8.0) -> int:
        """`listener_add`: bind listen_addr:listen_port on the AGENT's network and forward each
        connection through the tunnel to `to` (the attacker-side service). Returns the listener id
        the proxy reports; the caller keeps it so it can be stopped by name later."""
        flag = "--udp" if proto == "udp" else "--tcp"
        line = f"listener_add --addr {listen_addr}:{int(listen_port)} --to {to} {flag}"
        _entry, match = self.command(line, expect=_LISTENER_CREATED, timeout=timeout)
        return int(match.group(1))

    def listener_del(self, listener_id: int, listen_addr: str, listen_port: int,
                     timeout: float = 10.0) -> None:
        """`listener_stop`. v0.9.3 answers it with an interactive select, so the listener's own
        address is typed as the filter, Enter selects the surviving match, and the proxy's
        "Listener stopped: [#id]" line is checked: stopping a different listener by a filter that
        did not match is refused loudly rather than reported as ours."""
        if self.fd is None:
            raise PivotGateError("the proxy's terminal is gone")
        with self._command_lock:
            mark = self._log_seq
            try:
                os.write(self.fd, b"listener_stop\n")
                time.sleep(0.6)
                os.write(self.fd, f"{listen_addr}:{int(listen_port)}\n".encode("ascii"))
            except OSError as exc:
                raise PivotGateError(f"the proxy's terminal would not take listener_stop: {exc}") from exc
            deadline = time.monotonic() + max(timeout, 1.0)
            while time.monotonic() < deadline:
                for _seq, entry in list(self._log_ring):
                    if _seq <= mark:
                        continue
                    stop = _LISTENER_STOPPED.search(entry)
                    if stop:
                        if int(stop.group(1)) != int(listener_id):
                            raise PivotGateError(
                                f"listener_stop removed #{stop.group(1)}, not #{listener_id}: the filter "
                                f"{listen_addr}:{listen_port} did not select the listener this session made")
                        return
                    if _COMMAND_ERROR.match(entry):
                        raise PivotGateError(entry)
                time.sleep(0.15)
        raise PivotGateError(f"the proxy did not stop listener #{listener_id} in {timeout:.0f}s")

    def _watch(self) -> None:
        buf = ""
        fd = self.fd
        if fd is None:
            return
        while not self._stop_event.is_set():
            try:
                ready, _, _ = select.select([fd], [], [], 0.3)
            except (OSError, ValueError):
                break
            if not ready:
                if self.pid is not None:
                    try:
                        wpid, _ = os.waitpid(self.pid, os.WNOHANG)
                    except ChildProcessError:
                        wpid = self.pid
                    if wpid == self.pid:
                        self.pid = None
                        if not self._stop_event.is_set():
                            self.state = "lost"
                            self.log.append("[gate] ligolo-proxy exited unexpectedly")
                        break
                continue
            try:
                raw = os.read(fd, 4096)
            except OSError:
                break
            if not raw:
                break
            # the lines are cut before the control characters go: with them stripped first, one
            # read was one "line", and a log line the proxy wrote across two reads was never
            # seen whole (so "Agent dropped" could be missed, and a dead tunnel stayed "active")
            buf = (buf + raw.decode("utf-8", errors="replace"))[-16384:]
            *lines, buf = re.split(r"[\r\n]", buf)
            for line in lines:
                clean = _CONTROL_RE.sub("", _ANSI_RE.sub("", line)).strip()
                # the proxy's command line redraws its prompt with backspaces and arrows: keep
                # what it logged (a line with a time or a level tag, or about an agent), not that
                if not clean or not _SAYS_SOMETHING.search(clean):
                    continue
                self._record_log(clean[:240])
                match = _AGENT_JOIN_RE.search(clean)
                if match and self._attached and self.state != "lost":
                    # one agent is admitted per pivot, by the address it calls in from. A second
                    # one joining, before or after the tunnel started, is another process at that
                    # address: the proxy would keep the first session, and nothing would say which
                    # agent answers the tools. The pivot is lost rather than guessed about.
                    self.log.append(f"[gate] a second agent joined from the admitted address ({match.group(3)}): "
                                    f"the address is what was admitted, not the agent; tunnel ended")
                    self.state = "lost"
                elif match and not self._attached:
                    self._attached = True
                    self.agent_info = {
                        "agent_id": match.group(1),
                        "agent_name": match.group(2),
                        "remote": match.group(3),
                        "connected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    }
                    threading.Thread(target=self._send_attach, daemon=True).start()
                elif "Starting tunnel to" in clean and self.state != "stopped":
                    self.state = "active"
                elif _WRONG_AGENT_CERT in clean:
                    self._wrong_agent = clean[:200]
                    self.state = "lost"
                    self.log.append("[gate] the agent that answered is not the one the operator pinned")
                elif self.dial is not None and any(mark in clean for mark in _DIAL_RETRY) and not self._attached:
                    self._call_failed = True
                    self.log.append("[gate] nothing answered where the agent should be; calling again")
                elif any(mark in clean for mark in _AGENT_GONE) and self.state == "active":
                    self.state = "lost"
                    self.log.append("[gate] agent disconnected")
        if self.state in ("waiting_agent", "active") and not self._stop_event.is_set():
            self.state = "lost"
        # the watcher owns the terminal: closing it is what ends the proxy (see stop)
        self._close_terminal()

    def _close_terminal(self) -> None:
        fd, self.fd = self.fd, None
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)

    def alive(self) -> bool:
        pid = self.pid
        if pid is None:
            return False
        try:
            wpid, _ = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            wpid = pid  # already reaped, by stop() or by the watcher
        if wpid == pid:
            self.pid = None
            return False
        return True

    STOP_GRACE_S = 5.0

    def stop(self) -> None:
        """End the proxy, and wait in bounded time for it to be gone.

        The proxy runs under another uid and the gate has no CAP_KILL, so the gate cannot signal
        it: `kill` would be refused, and a wait after that would never return (that hung the gate
        until it was found in the lab). What the gate does hold is the proxy's terminal: closing
        it hangs up the session the proxy leads, and a process that does not catch SIGHUP ends.
        If it has not ended after STOP_GRACE_S, its pid is kept and said, and the gate goes on.
        """
        self._stop_event.set()
        self.state = "stopped"
        watcher = self._thread
        if watcher is None or not watcher.is_alive():  # nobody else is about to close the terminal
            self._close_terminal()
        pid = self.pid
        if pid is None:
            return
        deadline = time.monotonic() + self.STOP_GRACE_S
        while True:
            if not self.alive():
                return
            if time.monotonic() >= deadline:
                self.log.append(f"[gate] the proxy (pid {pid}) did not exit within {int(self.STOP_GRACE_S)} s")
                self.problem = f"the proxy (pid {pid}) did not exit"
                return
            time.sleep(0.05)


@dataclass
class LivePivot:
    id: str
    interface: str
    carrier: str
    agent_addr: str
    listen_addr: str
    listen_port: int
    fingerprint: str
    # What the core asked for at start (already what its scope allowed then). The current CIDRs
    # are recomputed from this on every refresh against the current scope file, so an exclusion
    # that is lifted again restores the route with it.
    requested_cidrs: list[str]
    cidrs: list[str]
    excluded_cidrs: list[str]
    lease_expires: float
    process: LigoloProcess | None = None
    state: str = "waiting_agent"  # waiting_agent | active | lost | stopped
    problem: str = ""
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    transport: str = "ligolo"
    socks_port: int = 0
    # A hop past the first: the id of the pivot it rides. Its carrier is that pivot's TUN, its
    # jump host has to be one of that pivot's addresses, and it goes when that pivot goes.
    parent: str = ""
    hop: int = 1        # 1 for a pivot reached over the egress adapter, one more for each pivot it rides
    dial_port: int = 0   # ligolo, riding another pivot: the listener the proxy opens and nobody may reach
    # listener_add listeners made on this pivot (relay forwarding): metadata only
    listeners: list[dict] = field(default_factory=list)



class PivotManager:
    """Gate-owned in-memory pivot table with TUN, route, lease, and scope lifecycle."""

    def __init__(
        self,
        run_dir: Path,
        proxy_bin: str = "/usr/local/bin/ligolo-proxy",
        run_fn: Callable[..., tuple[int, str, str]] = _default_run,
        process_factory: Callable[..., LigoloProcess] | None = None,
        clock: Callable[[], float] = time.monotonic,
        low_port_start: int | None = None,
    ) -> None:
        self.run_dir = run_dir
        self.low_port_start = low_port_start  # None: read the namespace's ip_unprivileged_port_start
        self.proxy_bin = proxy_bin
        self._run = run_fn
        self._process_factory = process_factory or LigoloProcess
        self._clock = clock
        self.cert = GateCert(run_dir / "pivot-cert", run_fn=run_fn)
        self._pivots: dict[str, LivePivot] = {}
        # proxies that were told to end and did not: their pids stay on show until they are gone
        self.stubborn: list[int] = []
        self._lock = threading.RLock()

    def _note_stubborn(self, process: LigoloProcess | None) -> None:
        pid = getattr(process, "pid", None)
        if pid is not None:
            self.stubborn.append(pid)

    def _forget_dead(self) -> None:
        """Drop the stubborn proxies that have ended since."""
        for pid in list(self.stubborn):
            try:
                gone, _ = os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                gone = pid
            if gone == pid:
                self.stubborn.remove(pid)

    def _low_port_problem(self, port: int) -> str:
        """Why the proxy cannot bind `port`, or ''. The proxy is unprivileged, so a port below
        the namespace's ip_unprivileged_port_start is not its to take: compose.yaml sets that to 0
        for the gate's namespace, because a pivot's own traffic uses the ports firewalls pass
        (443, 80, 53 ...), and those are all below 1024."""
        if self.low_port_start is not None:
            start = self.low_port_start
        else:
            try:
                start = int(Path("/proc/sys/net/ipv4/ip_unprivileged_port_start").read_text().strip())
            except (OSError, ValueError):
                start = 1024
        if port >= start:
            return ""
        return (f"the proxy runs without privileges and cannot bind port {port}: set "
                "net.ipv4.ip_unprivileged_port_start=0 for the gate's namespace (compose.yaml: sysctls)")

    def _allocate_interface(self) -> str:
        used = {p.interface for p in self._pivots.values()}
        for idx in range(16):
            name = f"{_PIVOT_PREFIX}{idx}"
            if name not in used:
                return name
        raise PivotGateError("no pivot TUN interface slots available")

    def _create_tun_and_routes(self, interface: str, cidrs: list[str], transport: str = "ligolo") -> None:
        """The TUN, owned by the uid that opens it, with a route per CIDR.

        transport decides the owner: the ligolo proxy's uid, or the pivot-ssh service's. An SSH
        pivot's TUN carries an address (its packets leave the runner with that source) and a large
        MTU: the tunnel is a stream inside SSH, and pivot-tun handles one packet per read."""
        ssh = transport == "ssh"
        self._run("ip", "link", "del", interface)  # clean any stale interface with the same name
        add = ["ip", "tuntap", "add", "dev", interface, "mode", "tun", "user", str(SSH_PROXY_UID if ssh else PROXY_UID)]
        code, _, err = self._run(*add)
        if code != 0:
            raise PivotGateError(f"failed to create TUN {interface}: {err.strip()[:200]}")
        code, _, err = self._run("ip", "link", "set", interface, "up")
        if code != 0:
            self._run("ip", "link", "del", interface)
            raise PivotGateError(f"failed to bring UP {interface}: {err.strip()[:200]}")
        if ssh:
            self._run("ip", "link", "set", interface, "mtu", str(SSH_TUN_MTU))
            code, _, err = self._run("ip", "addr", "add", SSH_TUN_ADDRESS, "dev", interface)
            if code != 0:
                self._run("ip", "link", "del", interface)
                raise PivotGateError(f"failed to give {interface} its address: {err.strip()[:200]}")
        for cidr in cidrs:
            code, _, err = self._run("ip", "route", "replace", cidr, "dev", interface)
            if code != 0:
                self._teardown_tun(interface, cidrs)
                raise PivotGateError(f"failed to add route {cidr} dev {interface}: {err.strip()[:200]}")

    def _teardown_tun(self, interface: str, cidrs: list[str]) -> None:
        for cidr in cidrs:
            self._run("ip", "route", "del", cidr, "dev", interface)
        self._run("ip", "link", "del", interface)

    def start_pivot(
        self,
        *,
        pivot_id: str,
        agent_addr: str,
        cidrs: list[str],
        carrier: str,
        listen_port: int,
        scope: ScopeEngine,
        interfaces: list[dict],
        control_net: str | None,
        lease_ttl_s: float = DEFAULT_LEASE_TTL_S,
        on_before_start: Callable[[], None] | None = None,
        transport: str = "ligolo",
        via_pivot: str = "",
        agent_fingerprint: str = "",
    ) -> dict:
        """Make the TUN, its routes and its place in the rules; for a ligolo pivot, start the proxy.

        transport "ssh": the gate makes everything and starts nothing. The ssh and pivot-tun that
        carry the tunnel run in the pivot-ssh container, started by the core; until it reports the
        login, the pivot is "waiting_agent", and a job into it is refused."""
        with self._lock:
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", str(pivot_id or "")):
                raise PivotGateError(f"invalid pivot_id: {pivot_id!r}")
            if transport not in TRANSPORTS:
                raise PivotGateError(f"transport: one of {', '.join(TRANSPORTS)}")
            live_count = sum(1 for p in self._pivots.values() if p.state in ("waiting_agent", "active"))
            if pivot_id in self._pivots:
                raise PivotGateError(f"pivot {pivot_id} is already present on gate")
            if live_count >= MAX_PIVOTS:
                raise PivotGateError(f"maximum active pivots ({MAX_PIVOTS}) reached; stop the current pivot first")

            try:
                agent_ip = ipaddress.ip_address(agent_addr.strip())
            except ValueError as exc:
                raise PivotGateError(f"invalid agent_addr: {exc}") from exc
            agent_norm = str(agent_ip)
            if transport == "ligolo":
                if not 1 <= int(listen_port) <= 65535:
                    raise PivotGateError(f"listen_port must be 1..65535, got {listen_port}")
                problem = pivot_port_problem(int(listen_port), "listen_port")
                if problem:
                    raise PivotGateError(problem)
                if via_pivot == "" and (problem := self._low_port_problem(int(listen_port))):
                    raise PivotGateError(problem)
            if transport == "ssh":
                listen_port = int(listen_port) or 22  # 0 here meant "no listener": ssh dials its own port
                if problem := pivot_port_problem(listen_port, "ssh_port"):
                    raise PivotGateError(problem)
            if transport == "ssh" and not carrier and not via_pivot:
                raise PivotGateError("an ssh pivot needs the egress adapter: ssh reaches the jump host through it")
            # 5. A hop past the first rides another pivot: that pivot carries, its jump host is one
            #    of its addresses, and (ligolo) the agent it calls is the one the operator pinned.
            parent = self._pivots.get(via_pivot) if via_pivot else None
            if via_pivot and parent is None:
                raise PivotGateError(f"pivot {via_pivot} is not on the gate: a hop rides a pivot that is up")
            if parent is not None and parent.state != "active":
                raise PivotGateError(f"pivot {via_pivot} is {parent.state.replace('_', ' ')}: a hop rides a pivot whose tunnel is carrying")
            agent_fp = agent_fingerprint.strip().lower().replace(":", "")
            if parent is not None:
                if not any(ipaddress.ip_address(agent_norm) in ipaddress.ip_network(net) for net in parent.cidrs):
                    raise PivotGateError(
                        f"the jump host {agent_norm} is not reached through pivot {via_pivot} "
                        f"({', '.join(parent.cidrs)}): a hop's jump host is an address of the pivot it rides")
                if transport == "ligolo" and not _HEX_FP.match(agent_fp):
                    raise PivotGateError("a ligolo agent on a later hop is called by the proxy, and has to be the one the "
                                         "operator pinned: give agent_fingerprint (what `agent -bind` printed where it started)")

            # 1. Re-check scope.yaml directly in gate (trim exclusions, refuse if empty).
            allowed, excluded = filter_scope_cidrs(cidrs, scope)
            if not allowed:
                raise PivotGateError("no requested CIDRs remain in scope after applying scope.yaml exclusions")

            # 2. Enforce all 4 mandatory route-collision refusals.
            local_nets = local_interface_networks(interfaces)
            active_map = {
                pid: list(p.cidrs) for pid, p in self._pivots.items() if p.state in ("waiting_agent", "active")
            }
            carriers_of = {
                pid: p.agent_addr for pid, p in self._pivots.items() if p.state in ("waiting_agent", "active")
            }
            if collision := check_pivot_collisions(allowed, agent_norm, control_net, local_nets, active_map, carriers_of):
                raise PivotGateError(collision)

            # 3. Resolve carrier IP (never bind 0.0.0.0!).
            listen_addr = carrier_ip_for(carrier, interfaces, family=agent_ip.version)
            if not listen_addr:
                raise PivotGateError(f"carrier adapter {carrier!r} has no IPv{agent_ip.version} address")

            interface = self._allocate_interface()
            number = int(interface[len(_PIVOT_PREFIX):])
            socks_port = SOCKS_BASE_PORT + number
            cert_path = key_path = fingerprint = ""
            if transport == "ligolo":
                cert_path, key_path, fingerprint = self.cert.ensure()
            carrier = parent.interface if parent is not None else carrier
            self._create_tun_and_routes(interface, allowed, transport)

            ttl = max(MIN_LEASE_TTL_S, min(MAX_LEASE_TTL_S, float(lease_ttl_s)))
            live = LivePivot(
                id=pivot_id,
                interface=interface,
                carrier=carrier,
                agent_addr=agent_norm,
                listen_addr=listen_addr,
                listen_port=int(listen_port),
                fingerprint=fingerprint,
                requested_cidrs=list(allowed),
                cidrs=allowed,
                excluded_cidrs=excluded,
                lease_expires=self._clock() + ttl,
                process=None,
                state="waiting_agent",
                transport=transport,
                socks_port=socks_port if transport == "ssh" else 0,
                parent=via_pivot,
                hop=parent.hop + 1 if parent is not None else 1,
                dial_port=DIAL_PORT_BASE + number if (transport == "ligolo" and parent is not None) else 0,
            )
            self._pivots[pivot_id] = live
            if transport == "ssh":
                try:
                    if on_before_start is not None:
                        on_before_start()  # the rules of the new pivot are installed before anything uses it
                except Exception:
                    self._pivots.pop(pivot_id, None)
                    self._teardown_tun(interface, allowed)
                    raise
                return self._view(live, interfaces)
            try:
                if on_before_start is not None:
                    on_before_start()
                proc = self._process_factory(
                    binary=self.proxy_bin,
                    work_dir=self.run_dir / f"pivot-{pivot_id}",
                    cert_path=cert_path,
                    key_path=key_path,
                    # a later hop's proxy opens its listener on loopback only (the firewall closes
                    # the port): its agent does not call in, it calls the agent
                    listen_addr=listen_addr if parent is None else "127.0.0.1",
                    listen_port=int(listen_port) if parent is None else int(live.dial_port),
                    tun_name=interface,
                    dial=Dial(agent_norm, int(listen_port), agent_fp) if parent is not None else None,
                )
                proc.start()
                live.process = proc
                live.state = proc.state
            except Exception:
                self._pivots.pop(pivot_id, None)
                self._teardown_tun(interface, allowed)
                if on_before_start is not None:
                    with contextlib.suppress(Exception):
                        on_before_start()
                raise
            return self._view(live, interfaces)

    def renew_lease(self, pivot_id: str, lease_ttl_s: float = DEFAULT_LEASE_TTL_S) -> dict:
        with self._lock:
            live = self._pivots.get(pivot_id)
            if live is None:
                raise PivotGateError(f"unknown pivot: {pivot_id}")
            ttl = max(MIN_LEASE_TTL_S, min(MAX_LEASE_TTL_S, float(lease_ttl_s)))
            live.lease_expires = self._clock() + ttl
            return self._view(live, [])

    def set_state(self, pivot_id: str, state: str) -> dict:
        """What the core reports for a pivot the gate starts nothing for (ssh): its tunnel is up,
        or it is gone. "lost" takes the pivot down here, as a dead proxy would."""
        with self._lock:
            live = self._pivots.get(pivot_id)
            if live is None:
                raise PivotGateError(f"unknown pivot: {pivot_id}")
            if live.transport != "ssh":
                raise PivotGateError(f"pivot {pivot_id} reports its own state")
            if state == "active" and live.state == "waiting_agent":
                live.state = "active"
            elif state == "lost" and live.state != "stopped":
                live.problem = "the ssh tunnel ended"
                for rider in [other.id for other in self._pivots.values() if other.parent == pivot_id]:
                    self.stop_pivot(rider)
                self._teardown_tun(live.interface, live.cidrs)
                del self._pivots[pivot_id]
                return {"id": pivot_id, "state": "lost"}
            return self._view(live, [])

    def add_listener(self, pivot_id: str, *, listen_addr: str, listen_port: int, to: str,
                     proto: str = "tcp", control_net: str | None = None) -> dict:
        """`listener_add` on a live ligolo Perch: bind an address ON THE JUMP HOST (inside the
        pivot's routed, scope-allowed CIDRs) and forward through the tunnel to `to`, which must be
        the attacker side (loopback or the control network) -- never an arbitrary target. The gate
        re-checks all of this itself; the core's checks are the first pass, not the only one."""
        with self._lock:
            live = self._pivots.get(pivot_id)
            if live is None:
                raise PivotGateError(f"unknown pivot: {pivot_id}")
            if live.state != "active":
                raise PivotGateError(f"pivot {pivot_id} is {live.state.replace('_', ' ')}: a listener needs a carrying tunnel")
            if live.transport != "ligolo":
                raise PivotGateError("listener_add is a ligolo-ng primitive: this pivot is an ssh tunnel")
            try:
                addr = str(ipaddress.ip_address(str(listen_addr).strip()))
            except ValueError as exc:
                raise PivotGateError(f"listen_addr is not an address: {exc}") from exc
            if addr == "0.0.0.0":
                raise PivotGateError("listen_addr 0.0.0.0 binds every address on the jump host: name one in the pivot's CIDRs")
            if not any(ipaddress.ip_address(addr).version == ipaddress.ip_network(cidr).version
                       and ipaddress.ip_address(addr) in ipaddress.ip_network(cidr) for cidr in live.cidrs):
                raise PivotGateError(f"listen_addr {addr} is outside the pivot's allowed CIDRs ({', '.join(live.cidrs)})")
            port = int(listen_port)
            if not 1 <= port <= 65535:
                raise PivotGateError(f"listen_port must be 1..65535, got {listen_port}")
            if proto not in ("tcp", "udp"):
                raise PivotGateError("proto: tcp or udp")
            if any(item.get("listen_addr") == addr and item.get("listen_port") == port
                   and item.get("proto") == proto for item in live.listeners):
                raise PivotGateError(f"a listener already binds {addr}:{port} on pivot {pivot_id}")
            try:
                to_host, _, to_port = str(to).rpartition(":")
                to_ip = ipaddress.ip_address(to_host.strip("[]"))
                to_port_n = int(to_port)
            except ValueError as exc:
                raise PivotGateError(f"to must be an address:port (the attacker-side service): {exc}") from exc
            if not 1 <= to_port_n <= 65535:
                raise PivotGateError(f"to port must be 1..65535, got {to_port}")
            if not (to_ip.is_loopback or (control_net and to_ip in ipaddress.ip_network(control_net))):
                raise PivotGateError(
                    f"to {to_ip} is not the attacker side: a listener forwards to loopback or to the "
                    f"control network ({control_net or 'not configured'}), never to a target")
            if live.process is None:
                raise PivotGateError(f"pivot {pivot_id} has no proxy process to take the command")
            canonical_to = f"[{to_ip}]:{to_port_n}" if to_ip.version == 6 else f"{to_ip}:{to_port_n}"
            listener_id = live.process.listener_add(addr, port, canonical_to, proto)
            item = {"id": listener_id, "listen_addr": addr, "listen_port": port, "to": canonical_to,
                    "proto": proto, "added_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
            live.listeners.append(item)
            return dict(item)

    def remove_listener(self, pivot_id: str, listener_id: int) -> dict:
        """`listener_stop` for the listener this harness added, checked by id: the pivot's other
        listeners (an operator's) are not touched. A stop that selected the wrong listener raises."""
        with self._lock:
            live = self._pivots.get(pivot_id)
            if live is None:
                raise PivotGateError(f"unknown pivot: {pivot_id}")
            item = next((row for row in live.listeners if int(row.get("id", -1)) == int(listener_id)), None)
            if item is None:
                raise PivotGateError(f"pivot {pivot_id} has no listener #{listener_id}")
            if live.process is None or live.state != "active":
                # the tunnel is gone, so the listener is gone with it: closing our record is right
                live.listeners.remove(item)
                return {**item, "removed": True, "tunnel_gone": True}
            live.process.listener_del(int(listener_id), item["listen_addr"], int(item["listen_port"]))
            live.listeners.remove(item)
            return {**item, "removed": True, "tunnel_gone": False}

    def stop_pivot(self, pivot_id: str) -> dict:
        """Take a pivot down, and with it every pivot that rides it: their jump hosts are reached
        only through it, so without it their tunnels go nowhere (the farthest hop first)."""
        with self._lock:
            for rider in [other.id for other in self._pivots.values() if other.parent == pivot_id]:
                self.stop_pivot(rider)
            live = self._pivots.pop(pivot_id, None)
            if live is None:
                return {"id": pivot_id, "stopped": False}
            if live.process is not None:
                live.process.stop()
                self._note_stubborn(live.process)
            self._teardown_tun(live.interface, live.cidrs)
            live.state = "stopped"
            return {"id": pivot_id, "stopped": True, "interface": live.interface,
                    "problem": getattr(live.process, "problem", "") if live.process else ""}

    def stop_all(self) -> dict:
        with self._lock:
            stopped = []
            for pid in list(self._pivots):
                stopped.append(self.stop_pivot(pid))
            return {"stopped": stopped}

    def reconcile(self, scope: ScopeEngine | None, interfaces: list[dict], control_net: str | None) -> bool:
        """Sync live pivots with lease TTL, process health, carrier state, and live scope.yaml.

        Returns True if any pivot's state, routes, or firewall rules changed.
        """
        changed = False
        now = self._clock()
        iface_names = {i.get("ifname") for i in interfaces}
        with self._lock:
            self._forget_dead()
            for pid, live in list(self._pivots.items()):
                # 1. Lease expired -> fail closed and remove everything.
                if now > live.lease_expires:
                    live.problem = "lease expired (core did not renew)"
                    self.stop_pivot(pid)
                    changed = True
                    continue

                # 2. Process health / state sync.
                if live.process is not None:
                    proc_state = live.process.state
                    if not live.process.alive() and proc_state != "stopped":
                        proc_state = "lost"
                    if proc_state != live.state:
                        live.state = proc_state
                        changed = True
                    if live.state == "lost":
                        if getattr(live.process, "_wrong_agent", None):
                            live.problem = "the agent that answered is not the one the operator pinned"
                        live.problem = live.problem or "agent disconnected or proxy exited"
                        for rider in [other.id for other in self._pivots.values() if other.parent == pid]:
                            self.stop_pivot(rider)  # reached only through this one: nowhere to go
                        self._teardown_tun(live.interface, live.cidrs)
                        live.process.stop()
                        self._note_stubborn(live.process)
                        del self._pivots[pid]
                        changed = True
                        continue

                # 3. Carrier vanished -> tear down pivot (never break primary egress).
                if live.carrier not in iface_names:
                    live.problem = f"carrier adapter {live.carrier} disappeared"
                    self.stop_pivot(pid)
                    changed = True
                    continue

                # 3b. A hop's jump host is reached through the pivot it rides: when that pivot no
                #     longer carries the jump host's address (a parent lost, its scope shrank), the
                #     hop has nowhere to go.
                if live.parent:
                    ride = self._pivots.get(live.parent)
                    if ride is None or ride.state != "active" or not any(
                            ipaddress.ip_address(live.agent_addr) in ipaddress.ip_network(net) for net in ride.cidrs):
                        live.problem = (f"the pivot it rides ({live.parent}) no longer reaches its jump host "
                                        f"{live.agent_addr}")
                        self.stop_pivot(pid)
                        changed = True
                        continue

                # 4. Re-check scope.yaml: if a CIDR became excluded, remove BOTH route AND rule!
                #    (and add a route back for one that is allowed again: the route and the rule
                #    are always rebuilt from what was asked for, under the scope as it is now).
                #    A scope file that cannot be read right now carries nothing until it can: the
                #    pivot stays up, waiting, with no route and no rule.
                if scope is None:
                    new_allowed, new_excluded, unreadable = [], [], True
                else:
                    new_allowed, new_excluded = filter_scope_cidrs(live.requested_cidrs, scope)
                    unreadable = False
                was_unreadable = live.problem.startswith("scope.yaml unreadable")
                if new_allowed != live.cidrs or unreadable != was_unreadable:
                    old_set = set(live.cidrs)
                    new_set = set(new_allowed)
                    for removed in sorted(old_set - new_set):
                        self._run("ip", "route", "del", removed, "dev", live.interface)
                    for added in sorted(new_set - old_set):
                        self._run("ip", "route", "replace", added, "dev", live.interface)
                    live.cidrs = new_allowed
                    live.excluded_cidrs = sorted(set(live.excluded_cidrs) | set(new_excluded))
                    live.problem = "scope.yaml unreadable; nothing is routed until it can be read" if unreadable else ""
                    changed = True
                    if not live.cidrs and not unreadable:
                        live.problem = "all routed CIDRs are now excluded by scope.yaml"
                        self.stop_pivot(pid)
                        continue
        return changed

    def rule_specs(self) -> tuple[PivotRuleSpec, ...]:
        with self._lock:
            return tuple(
                PivotRuleSpec(
                    interface=p.interface,
                    carrier=p.carrier,
                    agent_addr=p.agent_addr,
                    listen_port=p.listen_port,
                    cidrs=tuple(p.cidrs),
                    transport=p.transport,
                    socks_port=p.socks_port,
                    parent_interface=next((q.interface for q in self._pivots.values() if q.id == p.parent), ""),
                    dial_port=p.dial_port,
                )
                for p in self._pivots.values()
                if p.state in ("waiting_agent", "active") and p.cidrs
            )

    def _view(self, live: LivePivot, interfaces: list[dict]) -> dict:
        by_name = {i.get("ifname"): i for i in interfaces}
        link = by_name.get(live.interface, {})
        stats = link.get("stats64", {})
        agent_info = dict(live.process.agent_info) if live.process else {}
        if stats:
            agent_info["rx_bytes"] = stats.get("rx", {}).get("bytes")
            agent_info["tx_bytes"] = stats.get("tx", {}).get("bytes")
        return {
            "id": live.id,
            "interface": live.interface,
            "carrier": live.carrier,
            "agent_addr": live.agent_addr,
            "listen_addr": live.listen_addr,
            "listen_port": live.listen_port,
            "fingerprint": live.fingerprint,
            "cidrs": list(live.cidrs),
            "excluded_cidrs": list(live.excluded_cidrs),
            "state": live.state,
            "problem": live.problem,
            "transport": live.transport,
            "socks_port": live.socks_port or None,
            "via_pivot": live.parent or None,
            "hop": live.hop,
            "listeners": [dict(item) for item in live.listeners],
            "started_at": live.started_at,
            "lease_remaining_s": max(0, int(live.lease_expires - self._clock())),
            "agent_info": agent_info,
            "log": list(live.process.log)[-8:] if live.process else [],
        }

    def views(self, interfaces: list[dict] | None = None) -> list[dict]:
        with self._lock:
            return [self._view(p, interfaces or []) for p in self._pivots.values()]

    def close(self) -> None:
        self.stop_all()
