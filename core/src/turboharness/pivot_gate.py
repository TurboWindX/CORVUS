"""Gate-side governed pivot controller (Phase 1: ligolo-ng proxy on gate-owned TUN).

Security invariants enforced here (below the runner, inside `gate`):
  1. Zero capabilities on `ligolo-proxy`: `gate` creates `pivot0` (`ip tuntap add dev pivot0 mode
     tun user 0`), brings it UP, and manages every kernel route and `nftables` rule. `ligolo-proxy`
     is launched after `prctl(PR_SET_NO_NEW_PRIVS, 1)` + `capset(2)` clearing all capability sets
     (Effective=Permitted=Inheritable=0), so it cannot create interfaces, add routes, or alter
     firewall rules — verified in Step 0 on `ligolo-ng` v0.9.3.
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
import signal
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from .policy.scope import ActionClass, ScopeEngine, Verdict

MAX_PIVOTS = 1
DEFAULT_LEASE_TTL_S = 60.0
MIN_LEASE_TTL_S = 15.0
MAX_LEASE_TTL_S = 300.0
_PIVOT_PREFIX = "pivot"
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_AGENT_JOIN_RE = re.compile(r'Agent joined\.\s+id=(\S+)\s+name=(\S+)\s+remote="([^"]+)"')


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
) -> str | None:
    """Enforce the four mandatory route-collision refusals at pivot start.

    1. Control network overlap (core <-> runner link must never route into a pivot).
    2. Namespace-local network overlap (primary egress/uplink subnet must not be hijacked).
    3. Containing `agent_addr` (routing the jump host into its own tunnel loops and breaks it).
    4. Overlap with another active pivot's CIDRs.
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
            self.cert_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            code, _, err = self._run(
                "openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", str(self.key_path), "-out", str(self.cert_path),
                "-days", "7", "-nodes", "-subj", "/CN=corvus-pivot",
            )
            if code != 0:
                raise PivotGateError(f"failed to generate gate TLS certificate: {err.strip()[:200]}")
            with contextlib.suppress(OSError):
                os.chmod(self.key_path, 0o600)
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


class LigoloProcess:
    """Manages one zero-capability ligolo-ng v0.9.x proxy process over a PTY."""

    def __init__(
        self,
        binary: str,
        work_dir: Path,
        cert_path: Path,
        key_path: Path,
        listen_addr: str,
        listen_port: int,
        tun_name: str,
    ) -> None:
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
        self.agent_info: dict = {}
        self.log: deque[str] = deque(maxlen=40)
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._attached = False

    def start(self) -> None:
        if not Path(self.binary).is_file():
            raise PivotGateError(f"ligolo-ng proxy binary not found at {self.binary}")
        import pty  # POSIX only (gate runs in Linux container)

        self.work_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        cfg_path = self.work_dir / "ligolo-ng.yaml"
        cfg_path.write_text("web:\n  enabled: false\n  enableui: false\n", encoding="utf-8")
        host = f"[{self.listen_addr}]" if ":" in self.listen_addr else self.listen_addr
        argv = [
            self.binary,
            "-nobanner",
            "-config", str(cfg_path),
            "-certfile", str(self.cert_path),
            "-keyfile", str(self.key_path),
            "-laddr", f"{host}:{int(self.listen_port)}",
        ]
        pid, fd = pty.fork()
        if pid == 0:
            try:
                os.chdir(str(self.work_dir))
                drop_all_caps_and_nnp()
                os.execv(self.binary, argv)
            except BaseException as exc:  # pragma: no cover - child exec path
                os.write(2, f"ligolo-proxy exec failed: {exc}\n".encode("utf-8", errors="replace"))
                os._exit(127)
        self.pid = pid
        self.fd = fd
        self.state = "waiting_agent"
        self._thread = threading.Thread(target=self._watch, name=f"ligolo-{self.tun_name}", daemon=True)
        self._thread.start()

    def _send_attach(self) -> None:
        """Select the joined session and start tunneling on the pre-created TUN interface."""
        if self.fd is None or self._stop_event.is_set():
            return
        try:
            time.sleep(0.4)
            os.write(self.fd, b"session\n")
            time.sleep(0.35)
            os.write(self.fd, b"\n")
            time.sleep(0.35)
            os.write(self.fd, f"tunnel_start --tun {self.tun_name}\n".encode("ascii"))
        except OSError:
            pass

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
                    wpid, _ = os.waitpid(self.pid, os.WNOHANG)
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
            text = _ANSI_RE.sub("", raw.decode("utf-8", errors="replace"))
            buf = (buf + text)[-8192:]
            for line in text.splitlines():
                clean = line.strip()
                if not clean or clean.startswith(("ligolo-ng", "[Agent")):
                    continue
                self.log.append(clean[:240])
                match = _AGENT_JOIN_RE.search(clean)
                if match and not self._attached:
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
                elif ("Agent disconnected" in clean or "Connection lost" in clean) and self.state == "active":
                    self.state = "lost"
                    self.log.append("[gate] agent disconnected")
        if self.state in ("waiting_agent", "active") and not self._stop_event.is_set():
            self.state = "lost"

    def alive(self) -> bool:
        if self.pid is None:
            return False
        try:
            wpid, _ = os.waitpid(self.pid, os.WNOHANG)
            if wpid == self.pid:
                self.pid = None
                return False
            return True
        except ChildProcessError:
            self.pid = None
            return False

    def stop(self) -> None:
        self._stop_event.set()
        self.state = "stopped"
        if self.pid is not None:
            with contextlib.suppress(ProcessLookupError, OSError):
                os.kill(self.pid, getattr(signal, "SIGKILL", signal.SIGTERM))
            with contextlib.suppress(ChildProcessError, OSError):
                os.waitpid(self.pid, 0)
            self.pid = None
        if self.fd is not None:
            with contextlib.suppress(OSError):
                os.close(self.fd)
            self.fd = None


@dataclass
class LivePivot:
    id: str
    interface: str
    carrier: str
    agent_addr: str
    listen_addr: str
    listen_port: int
    fingerprint: str
    cidrs: list[str]
    excluded_cidrs: list[str]
    lease_expires: float
    process: LigoloProcess | None = None
    state: str = "waiting_agent"  # waiting_agent | active | lost | stopped
    problem: str = ""
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))


class PivotManager:
    """Gate-owned in-memory pivot table with TUN, route, lease, and scope lifecycle."""

    def __init__(
        self,
        run_dir: Path,
        proxy_bin: str = "/usr/local/bin/ligolo-proxy",
        run_fn: Callable[..., tuple[int, str, str]] = _default_run,
        process_factory: Callable[..., LigoloProcess] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.run_dir = run_dir
        self.proxy_bin = proxy_bin
        self._run = run_fn
        self._process_factory = process_factory or LigoloProcess
        self._clock = clock
        self.cert = GateCert(run_dir / "pivot-cert", run_fn=run_fn)
        self._pivots: dict[str, LivePivot] = {}
        self._lock = threading.RLock()

    def _allocate_interface(self) -> str:
        used = {p.interface for p in self._pivots.values()}
        for idx in range(16):
            name = f"{_PIVOT_PREFIX}{idx}"
            if name not in used:
                return name
        raise PivotGateError("no pivot TUN interface slots available")

    def _create_tun_and_routes(self, interface: str, cidrs: list[str]) -> None:
        self._run("ip", "link", "del", interface)  # clean any stale interface with the same name
        code, _, err = self._run("ip", "tuntap", "add", "dev", interface, "mode", "tun", "user", "0")
        if code != 0:
            raise PivotGateError(f"failed to create TUN {interface}: {err.strip()[:200]}")
        code, _, err = self._run("ip", "link", "set", interface, "up")
        if code != 0:
            self._run("ip", "link", "del", interface)
            raise PivotGateError(f"failed to bring UP {interface}: {err.strip()[:200]}")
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
    ) -> dict:
        with self._lock:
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
            if not 1024 <= int(listen_port) <= 65535:
                raise PivotGateError(f"listen_port must be 1024..65535, got {listen_port}")

            # 1. Re-check scope.yaml directly in gate (trim exclusions, refuse if empty).
            allowed, excluded = filter_scope_cidrs(cidrs, scope)
            if not allowed:
                raise PivotGateError("no requested CIDRs remain in scope after applying scope.yaml exclusions")

            # 2. Enforce all 4 mandatory route-collision refusals.
            local_nets = local_interface_networks(interfaces)
            active_map = {
                pid: list(p.cidrs) for pid, p in self._pivots.items() if p.state in ("waiting_agent", "active")
            }
            if collision := check_pivot_collisions(allowed, agent_norm, control_net, local_nets, active_map):
                raise PivotGateError(collision)

            # 3. Resolve carrier IP (never bind 0.0.0.0!).
            listen_addr = carrier_ip_for(carrier, interfaces, family=agent_ip.version)
            if not listen_addr:
                raise PivotGateError(f"carrier adapter {carrier!r} has no IPv{agent_ip.version} address")

            cert_path, key_path, fingerprint = self.cert.ensure()
            interface = self._allocate_interface()
            self._create_tun_and_routes(interface, allowed)

            ttl = max(MIN_LEASE_TTL_S, min(MAX_LEASE_TTL_S, float(lease_ttl_s)))
            live = LivePivot(
                id=pivot_id,
                interface=interface,
                carrier=carrier,
                agent_addr=agent_norm,
                listen_addr=listen_addr,
                listen_port=int(listen_port),
                fingerprint=fingerprint,
                cidrs=allowed,
                excluded_cidrs=excluded,
                lease_expires=self._clock() + ttl,
                process=None,
                state="waiting_agent",
            )
            self._pivots[pivot_id] = live
            try:
                if on_before_start is not None:
                    on_before_start()
                proc = self._process_factory(
                    binary=self.proxy_bin,
                    work_dir=self.run_dir / f"pivot-{pivot_id}",
                    cert_path=cert_path,
                    key_path=key_path,
                    listen_addr=listen_addr,
                    listen_port=int(listen_port),
                    tun_name=interface,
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

    def stop_pivot(self, pivot_id: str) -> dict:
        with self._lock:
            live = self._pivots.pop(pivot_id, None)
            if live is None:
                return {"id": pivot_id, "stopped": False}
            if live.process is not None:
                live.process.stop()
            self._teardown_tun(live.interface, live.cidrs)
            live.state = "stopped"
            return {"id": pivot_id, "stopped": True, "interface": live.interface}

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
                        live.problem = live.problem or "agent disconnected or proxy exited"
                        self._teardown_tun(live.interface, live.cidrs)
                        live.process.stop()
                        del self._pivots[pid]
                        changed = True
                        continue

                # 3. Carrier vanished -> tear down pivot (never break primary egress).
                if live.carrier not in iface_names:
                    live.problem = f"carrier adapter {live.carrier} disappeared"
                    self.stop_pivot(pid)
                    changed = True
                    continue

                # 4. Re-check scope.yaml: if a CIDR became excluded, remove BOTH route AND rule!
                if scope is None:
                    live.problem = "scope.yaml unreadable; pivot stopped"
                    self.stop_pivot(pid)
                    changed = True
                    continue
                new_allowed, new_excluded = filter_scope_cidrs(live.cidrs, scope)
                if new_allowed != live.cidrs:
                    old_set = set(live.cidrs)
                    new_set = set(new_allowed)
                    for removed in sorted(old_set - new_set):
                        self._run("ip", "route", "del", removed, "dev", live.interface)
                    for added in sorted(new_set - old_set):
                        self._run("ip", "route", "replace", added, "dev", live.interface)
                    live.cidrs = new_allowed
                    live.excluded_cidrs = sorted(set(live.excluded_cidrs) | set(new_excluded))
                    changed = True
                    if not live.cidrs:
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
