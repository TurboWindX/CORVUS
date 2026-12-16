"""The SSH end of an `ssh_tun` pivot: a service of its own, in the `pivot-ssh` container.

Why a third container. `gate` owns the namespace and holds NET_ADMIN, and never touches a Depot
credential; `runner` runs the tools and holds credentials only while a job runs, beside every tool
subprocess that parses what a target sent. An SSH pivot needs both a TUN in `gate`'s namespace
and a login for the jump host. So the login lives here, in a container that shares `gate`'s
network namespace and nothing else with it:

  * `core` commands `gate` over one private socket: make `pivotN` (owned by this service's uid),
    route the approved CIDRs into it, and lock the firewall.
  * `core` commands this service over ANOTHER private socket, which `gate` does not mount: start
    the tunnel for that `pivotN`, with the credential in the request's body. In memory only.

What runs here, as one unprivileged uid with no capability at all (compose.yaml: `user`, and
every capability dropped -- the service refuses to start as root):

  * OpenSSH: `ssh -N -D 127.0.0.1:<port>`, the SOCKS5 server of the pivot. The host key is
    pinned: the file holds the one key the operator confirmed and nothing else, with
    `StrictHostKeyChecking=yes`, and a jump host that presents another key ends the pivot.
  * pivot-tun (core/src/turboharness/pivot_tun.py), as a process of its own: the packets of
    `pivotN` become SOCKS5 connections to that port, honestly -- a SYN is answered only after the
    proxy connected, so what a scan sees through this tunnel is what the jump host sees.

Why the SOCKS port is not a way around the CIDR lock (the hole in the first design of this: a
process in `runner` could ask the SOCKS server for anything the jump host routes). The port is on
the loopback the whole namespace shares, and `gate` admits it for this service's uid only
(`meta skuid`) and drops it for every other; `runner` runs as root with no capability to become
another uid. The lock was tried in the spike (lab/pivot/ssh_spike.py) and is a lab check.

The password is on no command line: it reaches ssh through an askpass program that prints it from
the process's own environment (SSH_ASKPASS_REQUIRE=force). That program is a file of the image and
holds nothing: it prints TH_PW. A private key is a file under /dev/shm, mode 0600, removed when
the tunnel ends. (The first version wrote the askpass program beside the key in /dev/shm, and ssh
could not run it: Docker mounts /dev/shm noexec.) Neither is ever logged; what ssh and pivot-tun
print is kept with the secret starred out.

The gate tears a pivot down by deleting its TUN (lease, kill switch, scope). ssh does not end when
that happens (seen in the spike), and an idle ssh is still a session on the client's host: so this
service watches the TUN, and ends everything the moment it is gone.

INTERFACE, read from the sources and tried in the runner image (2026-12-12: OpenSSH 10.0p2,
against OpenSSH 9.2p1 and 10.0p2):
  * ssh says "Authenticated to <host> as <user> using ..." at LogLevel DEBUG1 only, and it sets the
    `-D` listener up after the login: a port that accepts a connection means the login worked.
  * OpenSSH refuses to run as a uid with no passwd entry ("No user exists for uid"): the image has
    one for this service's uid.
  * tun2socks (xjasonlyu, v2.7.0) ran here first and was replaced: through it nmap reported 15 of
    15 ports open on a host whose jump host got "connection refused" on 13, and a dead address
    "up". It completes the TCP handshake before it asks the proxy. pivot_tun.py says the rest.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

DEFAULT_SOCK = "/run/corvus-pivot/ctl.sock"
SSH = "/usr/bin/ssh"
SHM = Path("/dev/shm")  # memory, not disk: where a private key lives for the life of its tunnel
ASKPASS = "/usr/libexec/th-askpass"  # of the image (Docker mounts /dev/shm noexec); holds no secret itself
CONNECT_TIMEOUT_S = 30.0
LOST_KEEP_S = 300.0  # how long a tunnel that ended stays on show with its reason, for the core to read
STOP_GRACE_S = 5.0
HOST_KEY_TYPES = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
                  "rsa-sha2-256", "rsa-sha2-512", "ssh-rsa")

_INTERFACE = re.compile(r"^pivot\d{1,2}$")
_BASE64 = re.compile(r"^[A-Za-z0-9+/]+={0,3}$")
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
# what ssh says at DEBUG1 once it is in
_AUTHENTICATED = re.compile(r"Authenticated to (\S+) .* using \"(\S+[^\"]*)\"")
_GONE = ("Permission denied", "Host key verification failed", "REMOTE HOST IDENTIFICATION HAS CHANGED",
         "Connection refused", "Connection timed out", "No route to host", "Could not resolve hostname",
         "banner exchange", "Connection closed by")


class PivotSshError(ValueError):
    """A refusal or a failure in the pivot-ssh service."""


def fingerprint(key_type: str, key: str) -> str:
    """The OpenSSH SHA256 fingerprint of a public key (`ssh-keygen -lf`): of the decoded blob."""
    digest = hashlib.sha256(base64.b64decode(key)).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def parse_keyscan(text: str, host: str, port: int = 22) -> list[dict]:
    """`ssh-keyscan` output as [{type, key, fingerprint}]: one per key type the host holds."""
    name = host if port == 22 else f"[{host}]:{port}"
    out = []
    for line in text.splitlines():
        parts = line.split()  # `<host> <type> <key>`: three fields, a comment line starts with '#'
        if len(parts) != 3 or parts[0].startswith("#") or not parts[0].startswith(name):
            continue
        key_type, key = parts[1], parts[2]
        if key_type not in HOST_KEY_TYPES or not _BASE64.match(key):
            continue
        try:
            base64.b64decode(key, validate=True)
        except ValueError:
            continue
        out.append({"type": key_type, "key": key, "fingerprint": fingerprint(key_type, key)})
    return out


# -- the scan that reads a host's public keys -------------------------------------------------------------------

KEYSCAN_TYPES = "ed25519,ecdsa,rsa"


class KeyscanRequest(BaseModel):
    """Read a host's public host keys (`ssh-keyscan`): what the approval card shows the operator."""

    model_config = ConfigDict(extra="forbid")

    host: str
    port: int = Field(default=22, ge=1, le=65535)

    @field_validator("host")
    @classmethod
    def _host(cls, value: str) -> str:
        import ipaddress
        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError as exc:
            raise ValueError("host: the jump host's IP address") from exc


def keyscan_argv(req: KeyscanRequest) -> list[str]:
    """`ssh-keyscan -T 5 -p <port> -t <types> <host>`: one connection, no credential, no name to resolve."""
    return ["ssh-keyscan", "-T", "5", "-p", str(req.port), "-t", KEYSCAN_TYPES, req.host]


# -- one child process ---------------------------------------------------------------------------------------


class Child:
    """A process of the tunnel (ssh or pivot-tun): its output kept short with the secret starred out."""

    def __init__(self, argv: list[str], env: dict, secrets: list[str], cwd: Path) -> None:
        self.argv = argv
        self.secrets = [secret for secret in secrets if secret]
        self.log: deque[str] = deque(maxlen=30)
        try:
            self.proc = subprocess.Popen(
                argv, cwd=str(cwd), env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, start_new_session=True,
            )
        except OSError as exc:
            raise PivotSshError(f"could not start {argv[0]}: {exc}") from exc
        threading.Thread(target=self._read, name=f"read-{argv[0].rsplit('/', 1)[-1]}", daemon=True).start()

    def _scrub(self, text: str) -> str:
        for secret in self.secrets:
            text = text.replace(secret, "********")
        return text

    def _read(self) -> None:
        for raw in self.proc.stdout or []:
            clean = _ANSI.sub("", raw.decode("utf-8", errors="replace")).strip()
            if clean:
                self.log.append(self._scrub(clean)[:300])

    def alive(self) -> bool:
        return self.proc.poll() is None

    def stop(self) -> None:
        if self.proc.poll() is None:
            with contextlib.suppress(OSError):
                self.proc.terminate()
            try:
                self.proc.wait(STOP_GRACE_S)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(OSError):
                    self.proc.kill()
                with contextlib.suppress(OSError, ValueError):
                    self.proc.wait(STOP_GRACE_S)


# -- one tunnel ---------------------------------------------------------------------------------------------


@dataclass
class SshTunnel:
    id: str
    interface: str
    host: str
    port: int
    user: str
    socks_port: int
    state: str = "starting"  # starting | connected | lost | stopped
    problem: str = ""
    log: deque = field(default_factory=lambda: deque(maxlen=40))
    ssh: Child | None = None
    stack: Child | None = None  # pivot-tun: the TUN side of the tunnel
    directory: Path | None = None
    secrets: list[str] = field(default_factory=list)
    method: str = ""
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    connected_at: str = ""
    lost_at: float = 0.0            # when the tunnel ended (it stays on show for LOST_KEEP_S, with its reason)
    _stop: threading.Event = field(default_factory=threading.Event)

    def say(self, line: str) -> None:
        self.log.append(line[:300])

    def tun_is_there(self) -> bool:
        return Path("/sys/class/net", self.interface).exists()


class SshService:
    """The tunnels of this container, and the thread that watches each one."""

    def __init__(self) -> None:
        self.tunnels: dict[str, SshTunnel] = {}
        self._lock = threading.RLock()

    def ready(self) -> dict:
        return {
            "uid": os.getuid(),
            "ssh": os.access(SSH, os.X_OK),
            "askpass": os.access(ASKPASS, os.X_OK),
            "stack": os.access(os.path.join(os.path.dirname(__file__), "pivot_tun.py"), os.R_OK),
            "memory": SHM.is_dir(),
            "tunnels": len(self.tunnels),
        }

    def view(self, tunnel: SshTunnel) -> dict:
        return {
            "id": tunnel.id, "interface": tunnel.interface, "host": tunnel.host, "port": tunnel.port,
            "user": tunnel.user, "socks_port": tunnel.socks_port, "state": tunnel.state,
            "problem": tunnel.problem, "method": tunnel.method, "started_at": tunnel.started_at,
            "connected_at": tunnel.connected_at, "log": [line for line in tunnel.log if line.strip()][-10:],
            # what the TUN stack said last (with TH_PIVOT_TRACE: every packet): the lab reads it
            "stack_log": list(tunnel.stack.log)[-20:] if tunnel.stack else [],
        }

    def views(self) -> list[dict]:
        with self._lock:
            self._expire()
            return [self.view(tunnel) for tunnel in self.tunnels.values()]

    # -- start ---------------------------------------------------------------------------------------------

    def start(self, body: "StartBody") -> dict:
        with self._lock:
            if body.pivot_id in self.tunnels and self.tunnels[body.pivot_id].state in ("starting", "connected"):
                raise PivotSshError(f"tunnel {body.pivot_id} is already up")
            if not SHM.is_dir():
                raise PivotSshError("/dev/shm is not there: this container has no memory-backed directory")
            for path, name in ((SSH, "ssh"), (ASKPASS, "the askpass program")):
                if not os.access(path, os.X_OK):
                    raise PivotSshError(f"{name} is not in this image ({path})")
            tunnel = SshTunnel(
                id=body.pivot_id, interface=body.interface, host=body.host, port=body.port, user=body.user,
                socks_port=body.socks_port,
                method="publickey" if body.key is not None else "password",
            )
            tunnel.directory = SHM / f"th-pivot-{body.pivot_id}"
            try:
                tunnel.directory.mkdir(mode=0o700)
                known = tunnel.directory / "known_hosts"
                name = body.host if body.port == 22 else f"[{body.host}]:{body.port}"
                known.write_text(f"{name} {body.host_key.type} {body.host_key.key}\n", encoding="utf-8")
                os.chmod(known, 0o600)
                argv = [
                    SSH, "-N",
                    "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}",
                    "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UpdateHostKeys=no",
                    "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
                    "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "PermitLocalCommand=no",
                    "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "IdentityAgent=none",
                    "-o", "GSSAPIAuthentication=no", "-o", "LogLevel=DEBUG1",
                    "-p", str(body.port),
                ]
                env = {"PATH": "/usr/bin:/bin", "HOME": str(tunnel.directory), "LANG": "C", "LC_ALL": "C"}
                if body.key is not None:
                    key = tunnel.directory / "key"
                    key.write_text(body.key if body.key.endswith("\n") else body.key + "\n", encoding="utf-8")
                    os.chmod(key, 0o600)
                    tunnel.secrets.append(body.key)
                    argv += ["-i", str(key), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes"]
                else:
                    env |= {"SSH_ASKPASS": ASKPASS, "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":0",
                            "TH_PW": body.password or ""}
                    tunnel.secrets.append(body.password or "")
                argv += ["-D", f"127.0.0.1:{body.socks_port}", f"{body.user}@{body.host}"]
                self.tunnels[body.pivot_id] = tunnel
                tunnel.ssh = Child(argv, env, tunnel.secrets, tunnel.directory)
            except PivotSshError:
                self._discard(tunnel)
                raise
            except OSError as exc:
                self._discard(tunnel)
                raise PivotSshError(f"could not prepare the tunnel: {exc}") from exc
            threading.Thread(target=self._watch, args=(tunnel,), name=f"pivot-ssh-{body.pivot_id}", daemon=True).start()
            return self.view(tunnel)

    # -- the life of a tunnel -------------------------------------------------------------------------------

    def _listening(self, tunnel: SshTunnel) -> bool:
        try:
            with socket.create_connection(("127.0.0.1", tunnel.socks_port), timeout=1):
                return True
        except OSError:
            return False

    def _watch(self, tunnel: SshTunnel) -> None:
        """From the start to the end of one tunnel: the login, the stack, then what keeps it alive."""
        deadline = time.monotonic() + CONNECT_TIMEOUT_S
        while not tunnel._stop.is_set():
            if tunnel.tun_is_there() is False:
                return self._lose(tunnel, f"{tunnel.interface} is gone (the gate took the pivot down)")
            ssh = tunnel.ssh
            if ssh is None or not ssh.alive():
                return self._lose(tunnel, "ssh ended before the login: " + self._why(tunnel))
            if self._listening(tunnel):
                tunnel.connected_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
                break
            if time.monotonic() > deadline:
                return self._lose(tunnel, f"ssh did not log in within {int(CONNECT_TIMEOUT_S)} s: " + self._why(tunnel))
            time.sleep(0.5)
        try:
            tunnel.stack = Child(
                [sys.executable, "-m", "turboharness.pivot_tun", "--device", tunnel.interface,
                 "--proxy", f"127.0.0.1:{tunnel.socks_port}", *(["--trace"] if os.environ.get("TH_PIVOT_TRACE") else []),
                 # the jump host's own SSH port: the one target the proxy must be able to connect.
                 # A jump host that forbids forwarding closes every request the same way a refusal
                 # looks, and every port of every host behind it would read "closed"
                 "--canary", f"{tunnel.host}:{tunnel.port}"],
                {"PATH": "/usr/bin:/bin"}, tunnel.secrets, tunnel.directory or SHM,
            )
        except PivotSshError as exc:
            return self._lose(tunnel, str(exc))
        # the stack checks its canary before it reads the TUN, in well under a second when the
        # proxy connects; one that ends here is a tunnel that would have looked up and said
        # "closed" for everything
        settled = time.monotonic() + 3.0
        while not tunnel._stop.is_set() and time.monotonic() < settled:
            if not tunnel.stack or not tunnel.stack.alive():
                ended = " ".join(list(tunnel.stack.log)[-2:]) if tunnel.stack else ""
                return self._lose(tunnel, "pivot-tun ended" + (f": {ended[:160]}" if ended else ""))
            time.sleep(0.2)
        if not tunnel._stop.is_set():
            tunnel.state = "connected"
        while not tunnel._stop.is_set():
            if not tunnel.tun_is_there():
                return self._lose(tunnel, f"{tunnel.interface} is gone (the gate took the pivot down)")
            if not tunnel.ssh or not tunnel.ssh.alive():
                return self._lose(tunnel, "the ssh connection ended: " + self._why(tunnel))
            if not tunnel.stack or not tunnel.stack.alive():
                ended = " ".join(list(tunnel.stack.log)[-2:]) if tunnel.stack else ""
                return self._lose(tunnel, "pivot-tun ended" + (f": {ended[:160]}" if ended else ""))
            time.sleep(1.0)

    def _why(self, tunnel: SshTunnel) -> str:
        """The last thing ssh said that names a cause, or its last line."""
        lines = list(tunnel.ssh.log) if tunnel.ssh else []
        for line in reversed(lines):
            if any(mark in line for mark in _GONE):
                return line[:200]
        return (lines[-1][:200] if lines else "it said nothing")

    def _lose(self, tunnel: SshTunnel, why: str) -> None:
        self._end(tunnel)
        self._wipe_files(tunnel)
        tunnel.problem = why
        tunnel.state = "lost"
        tunnel.lost_at = time.monotonic()
        tunnel.say(f"[pivot-ssh] {why}")

    def _expire(self) -> None:
        """Forget the tunnels that ended a while ago: their processes and files are long gone, and
        the reason was on show for the core to read."""
        for pivot_id, tunnel in list(self.tunnels.items()):
            if tunnel.state == "lost" and time.monotonic() - tunnel.lost_at > LOST_KEEP_S:
                self._discard(tunnel)

    def _end(self, tunnel: SshTunnel) -> None:
        """End both processes, the stack first: after it no application can open a connection the
        proxy is no longer there to carry."""
        tunnel._stop.set()
        for child in (tunnel.stack, tunnel.ssh):
            if child is not None:
                child.stop()

    def _wipe_files(self, tunnel: SshTunnel) -> None:
        """Unlink the tunnel's key/known_hosts directory immediately once the processes stop."""
        if tunnel.directory is not None:
            with contextlib.suppress(OSError):
                for path in list(tunnel.directory.iterdir()):
                    with contextlib.suppress(OSError):
                        path.unlink()  # the key, first of all
            with contextlib.suppress(OSError):
                tunnel.directory.rmdir()
            tunnel.directory = None
        tunnel.secrets.clear()

    def _discard(self, tunnel: SshTunnel) -> None:
        self.tunnels.pop(tunnel.id, None)
        self._wipe_files(tunnel)

    def stop(self, pivot_id: str) -> dict:
        """End the tunnel and forget it: the key and the askpass program go with it."""
        with self._lock:
            tunnel = self.tunnels.pop(pivot_id, None)
            if tunnel is None:
                return {"id": pivot_id, "stopped": False}
            self._end(tunnel)
            tunnel.state = "stopped"
            self._discard(tunnel)
            return {"id": pivot_id, "stopped": True}

    def stop_all(self) -> dict:
        with self._lock:
            return {"stopped": [self.stop(pivot_id) for pivot_id in list(self.tunnels)]}


# -- the control socket --------------------------------------------------------------------------------------


class HostKey(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: str
    key: str = Field(min_length=20, max_length=2000)

    @field_validator("type")
    @classmethod
    def _type(cls, value: str) -> str:
        if value not in HOST_KEY_TYPES:
            raise ValueError(f"host key type: one of {', '.join(HOST_KEY_TYPES)}")
        return value

    @field_validator("key")
    @classmethod
    def _key(cls, value: str) -> str:
        if not _BASE64.match(value):
            raise ValueError("host key: base64")
        try:
            base64.b64decode(value, validate=True)
        except ValueError as exc:
            raise ValueError("host key: base64") from exc
        return value

    def fingerprint(self) -> str:
        return fingerprint(self.type, self.key)


class StartBody(BaseModel):
    """What `core` sends to start one tunnel. `password` or `key` is the Depot credential, in this
    body and nowhere else: not on a command line, not in a file that outlives the tunnel."""

    model_config = ConfigDict(extra="forbid")

    pivot_id: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$")
    interface: str
    socks_port: int = Field(ge=1024, le=65535)
    host: str
    port: int = Field(default=22, ge=1, le=65535)
    user: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z_][A-Za-z0-9_.-]*$")
    password: str | None = Field(default=None, max_length=1024)
    key: str | None = Field(default=None, max_length=20000)
    host_key: HostKey

    @field_validator("interface")
    @classmethod
    def _interface(cls, value: str) -> str:
        if not _INTERFACE.match(value):
            raise ValueError("interface: the gate's name for the TUN (pivot0, pivot1, ...)")
        return value

    @field_validator("host")
    @classmethod
    def _host(cls, value: str) -> str:
        import ipaddress
        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError as exc:
            raise ValueError("host: the jump host's IP address (no name is resolved here)") from exc

    @model_validator(mode="after")
    def _one_login(self) -> "StartBody":
        if (self.password is None) == (self.key is None):
            raise ValueError("give exactly one of: password or key")
        if self.password is not None and not self.password:
            raise ValueError("password: not empty")
        return self


def create_pivot_ssh_app(service: SshService | None = None) -> FastAPI:
    service = service or SshService()

    async def run(fn, *args):
        return await asyncio.to_thread(fn, *args)

    def refused(exc: PivotSshError) -> HTTPException:
        return HTTPException(409, str(exc))

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI):
        try:
            yield
        finally:
            await run(service.stop_all)

    app = FastAPI(title="TurboHarness pivot-ssh", docs_url=None, redoc_url=None, lifespan=lifespan)
    app.state.service = service

    @app.get("/info")
    async def info() -> dict:
        return service.ready()

    @app.post("/ssh")
    async def start(body: StartBody) -> dict:
        try:
            return await run(service.start, body)
        except PivotSshError as exc:
            raise refused(exc) from exc

    @app.get("/ssh")
    async def listed() -> dict:
        return {"tunnels": await run(service.views)}

    @app.delete("/ssh/{pivot_id}")
    async def stop(pivot_id: str) -> dict:
        return await run(service.stop, pivot_id)

    @app.post("/stop-all")
    async def stop_all() -> dict:
        return await run(service.stop_all)

    return app


def main(sock: str = DEFAULT_SOCK) -> None:
    """`python -m turboharness pivot-ssh`: serve the control socket until stopped."""
    import uvicorn

    if os.getuid() == 0:
        raise SystemExit("pivot-ssh must not run as root: it holds the login of a jump host (compose.yaml: user)")
    service = SshService()
    app = create_pivot_ssh_app(service)
    path = Path(sock)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    path.parent.chmod(0o755)

    async def serve() -> None:
        config = uvicorn.Config(app, uds=str(path), log_level="warning")
        server = uvicorn.Server(config)
        task = asyncio.ensure_future(server.serve())
        for _ in range(50):  # the socket is made by the server: open it to the core's uid (a private volume)
            if path.exists():
                os.chmod(path, 0o666)
                break
            await asyncio.sleep(0.1)
        await task

    asyncio.run(serve())


if __name__ == "__main__":  # pragma: no cover - the container's entry point
    import sys

    main(sys.argv[1] if len(sys.argv) > 1 else DEFAULT_SOCK)
