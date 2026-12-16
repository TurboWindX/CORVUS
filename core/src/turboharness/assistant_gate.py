"""Dedicated kernel-enforced egress firewall (`assistant-gate`) for the `assistant` container.

Mirrors the `gate` + `runner` architecture:
- `assistant-gate` owns the network namespace and holds `NET_ADMIN` to install an atomic
  `nftables` `inet` ruleset with `policy drop;` on `output`.
- `assistant` shares `network_mode: service:assistant-gate` with `cap_drop: [ALL]` and
  `no-new-privileges:true`, so the LLM runtime process cannot alter firewall rules.

What `assistant-gate` allows out of the assistant container:
1. Loopback (`lo`, including Docker's embedded resolver `127.0.0.11`).
2. `ct state established,related` (replies to `core -> assistant:8792` and active HTTPS/DNS flows).
3. `core` on its exact brain IP and TCP port (`TH_CORE_ADDR`, e.g. `10.213.251.2:8787`) — ONLY
   that IP and port, never `runner` or any other port on `core`.
4. Optional host-local LLM endpoints (`host.docker.internal`) on explicitly allowlisted TCP ports
   (`11434` Ollama, `1234` LM Studio, `8000` vLLM, configurable via `TH_ASSISTANT_LOCAL_PORTS`).
   Off unless the operator turns it on: the assistant is steered by text that comes off
   targets, and this is a channel from it to whatever listens on those ports of the operator's
   own machine. Turn it on when the Crow runs on a model on the host, and name its ports.
   The operator does that in the GUI (Assistant tab): `core` sends the choice over a control
   socket on a volume the `assistant` container does not mount, and this gate keeps it in a
   file beside that socket. Until the operator has chosen, `TH_ASSISTANT_ALLOW_HOST_LLM=1` and
   `TH_ASSISTANT_LOCAL_PORTS` decide, as before. The assistant shares this network namespace
   and reaches the loopback port below: it reads the state there and can change nothing.
5. DNS (UDP/TCP 53) and HTTPS (TCP 443) to **public** IP addresses ONLY — all private RFC1918,
   link-local/cloud-metadata (`169.254.0.0/16`), CGNAT, loopback, and IPv4-mapped IPv6 ranges are
   dropped before the public HTTPS rule so a compromised assistant cannot reach lab/client targets,
   cloud metadata, or internal services.
6. Everything else (SMB 445, LDAP 389, Kerberos 88, SSH 22, HTTP 80, raw TCP/UDP) is dropped and
   counted.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import socket
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

TABLE = "th_assistant_egress"
ASSISTANT_GATE_PORT = 8793
DEFAULT_LOCAL_LLM_PORTS: tuple[int, ...] = (11434, 1234, 8000)
# What the operator may open from the GUI: a few ports, none of them a system port. A model
# server listens above 1024; SSH, SMB and the like do not, and are not what this is for.
HOST_LLM_MAX_PORTS = 8
HOST_LLM_MIN_PORT = 1024
HOST_LLM_STATE = "host-llm.json"


class HostLLMError(ValueError):
    """The operator's choice was refused, or could not be put in place."""


def check_operator_ports(ports) -> tuple[int, ...]:
    """The ports of a choice made in the GUI, in order and once each, or `HostLLMError`."""
    clean: set[int] = set()
    for raw in ports or ():
        if isinstance(raw, bool) or not isinstance(raw, int):
            raise HostLLMError(f"not a port: {raw!r}")
        if not HOST_LLM_MIN_PORT <= raw <= 65535:
            raise HostLLMError(f"port {raw} is outside {HOST_LLM_MIN_PORT}-65535")
        clean.add(raw)
    if len(clean) > HOST_LLM_MAX_PORTS:
        raise HostLLMError(f"at most {HOST_LLM_MAX_PORTS} ports")
    return tuple(sorted(clean))


def read_host_llm(path: Path | None) -> tuple[bool, tuple[int, ...]] | None:
    """The operator's saved choice, or None when there is none that can be read as one."""
    if path is None:
        return None
    try:
        saved = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(saved, dict) or not isinstance(saved.get("allow"), bool):
            return None
        return saved["allow"], check_operator_ports(saved.get("ports"))
    except (OSError, ValueError):
        return None

_PRIVATE_V4 = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
)
_PRIVATE_V6 = (
    "::/128",
    "::1/128",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "2001::/32",
    "2002::/16",
    "fc00::/7",
    "fe80::/10",
    "fec0::/10",
    "ff00::/8",
    "::ffff:0:0/96",
    "::ffff:0:0:0/96",
)


def parse_addr_port(raw: str, default_port: int) -> tuple[str, int]:
    """Parse an IP:port string (e.g. `10.213.251.2:8787`) into `(ip, port)`."""
    clean = (raw or "").strip().removeprefix("http://").removeprefix("https://").split("/", 1)[0]
    if not clean:
        raise ValueError("address is empty")
    if clean.startswith("[") and "]:" in clean:
        host, port_s = clean[1:].split("]:", 1)
    elif ":" in clean:
        host, port_s = clean.rsplit(":", 1)
    else:
        host, port_s = clean, str(default_port)
    ip = ipaddress.ip_address(host.strip())
    port = int(port_s)
    if not 1 <= port <= 65535:
        raise ValueError(f"port out of range: {port}")
    return str(ip), port


def parse_core_addr(raw: str) -> tuple[str, int]:
    """Parse `TH_CORE_ADDR` (e.g. `10.213.251.2:8787`) into `(ip, port)`."""
    return parse_addr_port(raw or "10.213.251.2:8787", 8787)


def parse_local_ports(raw: str | None) -> tuple[int, ...]:
    if raw is None or not raw.strip():
        return DEFAULT_LOCAL_LLM_PORTS
    ports: list[int] = []
    for tok in raw.split(","):
        tok = tok.strip()
        if not tok:
            continue
        p = int(tok)
        if not 1 <= p <= 65535:
            raise ValueError(f"local LLM port out of range: {p}")
        ports.append(p)
    return tuple(sorted(set(ports)))


def resolve_host_llm_ips(hostname: str = "host.docker.internal") -> tuple[str, ...]:
    """Resolve the Docker host gateway IP (for local Ollama / LM Studio / vLLM)."""
    found: list[str] = []
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except OSError:
        return ()
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        with contextlib.suppress(ValueError):
            ip = ipaddress.ip_address(str(sockaddr[0]).split("%", 1)[0])
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
                continue
            s = str(ip)
            if s not in found:
                found.append(s)
    return tuple(found)


def assistant_ruleset(
    *,
    core_ip: str,
    core_port: int = 8787,
    local_llm_ip: str | None = None,
    local_llm_port: int = 11434,
    host_llm_ips: tuple[str, ...] = (),
    host_llm_ports: tuple[int, ...] = DEFAULT_LOCAL_LLM_PORTS,
) -> str:
    """Render an atomic `nftables` `inet` ruleset locking down the `assistant` container's egress."""
    parsed_core = ipaddress.ip_address(core_ip)
    if not 1 <= int(core_port) <= 65535:
        raise ValueError(f"core port out of range: {core_port}")
    core_fam = "ip6" if parsed_core.version == 6 else "ip"

    parsed_local_llm = None
    local_llm_fam = ""
    if local_llm_ip:
        parsed_local_llm = ipaddress.ip_address(local_llm_ip)
        if not 1 <= int(local_llm_port) <= 65535:
            raise ValueError(f"local LLM port out of range: {local_llm_port}")
        if (
            parsed_local_llm.is_loopback
            or parsed_local_llm.is_link_local
            or parsed_local_llm.is_unspecified
            or parsed_local_llm.is_multicast
        ):
            raise ValueError(f"forbidden local LLM IP: {parsed_local_llm}")
        local_llm_fam = "ip6" if parsed_local_llm.version == 6 else "ip"

    valid_ports = tuple(sorted({int(p) for p in host_llm_ports if 1 <= int(p) <= 65535}))
    v4_host_ips: list[str] = []
    v6_host_ips: list[str] = []
    for raw in host_llm_ips:
        ip = ipaddress.ip_address(raw)
        if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            raise ValueError(f"forbidden host LLM IP: {ip}")
        (v6_host_ips if ip.version == 6 else v4_host_ips).append(str(ip))

    rules = [
        'oifname "lo" accept',
        "ct state established,related accept",
        f"{core_fam} daddr {parsed_core} tcp dport {int(core_port)} accept",
    ]
    if parsed_local_llm is not None:
        rules.append(f"{local_llm_fam} daddr {parsed_local_llm} tcp dport {int(local_llm_port)} accept")
    if valid_ports and v4_host_ips:
        ips_expr = ", ".join(v4_host_ips)
        ports_expr = ", ".join(str(p) for p in valid_ports)
        rules.append(f"ip daddr {{ {ips_expr} }} tcp dport {{ {ports_expr} }} accept")
    if valid_ports and v6_host_ips:
        ips_expr = ", ".join(v6_host_ips)
        ports_expr = ", ".join(str(p) for p in valid_ports)
        rules.append(f"ip6 daddr {{ {ips_expr} }} tcp dport {{ {ports_expr} }} accept")

    rules += [
        f"ip daddr {{ {', '.join(_PRIVATE_V4)} }} counter drop",
        f"ip6 daddr {{ {', '.join(_PRIVATE_V6)} }} counter drop",
        "udp dport 53 accept",
        "tcp dport { 53, 443 } accept",
        "counter drop",
    ]

    body = "\n        ".join(rules)
    return (
        f"table inet {TABLE}\n"
        f"delete table inet {TABLE}\n"
        f"table inet {TABLE} {{\n"
        f"    chain output {{\n"
        f"        type filter hook output priority 0; policy drop;\n"
        f"        {body}\n"
        f"    }}\n"
        f"    chain forward {{\n"
        f"        type filter hook forward priority 0; policy drop;\n"
        f"    }}\n"
        f"}}\n"
    )


def _apply_nft(text: str) -> str | None:
    try:
        res = subprocess.run(["nft", "-f", "-"], input=text, text=True, capture_output=True, timeout=10)
    except OSError as exc:
        return f"nft not available: {exc}"
    if res.returncode != 0:
        return (res.stderr or res.stdout or f"nft exited {res.returncode}").strip()[:300]
    return None


def _blocked_packets() -> int | None:
    try:
        res = subprocess.run(["nft", "-j", "list", "table", "inet", TABLE], text=True, capture_output=True, timeout=5)
        if res.returncode != 0:
            return None
        data = json.loads(res.stdout)
        total = 0
        for item in data.get("nftables") or []:
            rule = item.get("rule") if isinstance(item, dict) else None
            if not isinstance(rule, dict):
                continue
            for expr in rule.get("expr") or []:
                if isinstance(expr, dict) and "counter" in expr:
                    total += int((expr["counter"] or {}).get("packets") or 0)
        return total
    except (OSError, ValueError):
        return None


class AssistantGate:
    """Applies and reports the assistant container's `nftables` egress lock."""

    def __init__(self, *, apply_fn=_apply_nft, counter_fn=_blocked_packets, state_path: Path | None = None,
                 resolve_fn=resolve_host_llm_ips) -> None:
        self._apply_fn = apply_fn
        self._counter_fn = counter_fn
        self._resolve_fn = resolve_fn
        self._state_path = state_path
        self._lock = threading.Lock()
        self._choice_lock = threading.Lock()
        self.host_llm_allowed = False
        self.host_llm_source = "environment"
        self.locked = False
        self.problem = ""
        self.core_ip = ""
        self.core_port = 8787
        self.local_llm_ip = ""
        self.local_llm_port = 11434
        self.host_llm_ips: tuple[str, ...] = ()
        self.host_llm_ports: tuple[int, ...] = DEFAULT_LOCAL_LLM_PORTS
        self.checked = ""

    def apply(self) -> dict:
        with self._lock:
            self.checked = datetime.now(timezone.utc).isoformat(timespec="seconds")
            try:
                self.core_ip, self.core_port = parse_core_addr(os.environ.get("TH_CORE_ADDR", "10.213.251.2:8787"))
                raw_local_llm = os.environ.get("TH_LOCAL_LLM_ADDR", "").strip()
                if raw_local_llm:
                    self.local_llm_ip, self.local_llm_port = parse_addr_port(raw_local_llm, 11434)
                else:
                    self.local_llm_ip, self.local_llm_port = "", 11434
                saved = read_host_llm(self._state_path)
                if saved is not None:        # the operator has chosen: the environment no longer decides
                    allow_host, self.host_llm_ports = saved
                    self.host_llm_source = "operator"
                else:
                    allow_host = os.environ.get("TH_ASSISTANT_ALLOW_HOST_LLM", "0").strip().lower() in ("1", "true", "yes")
                    self.host_llm_ports = parse_local_ports(os.environ.get("TH_ASSISTANT_LOCAL_PORTS"))
                    self.host_llm_source = "environment"
                self.host_llm_allowed = allow_host
                self.host_llm_ips = tuple(self._resolve_fn()) if allow_host else ()
                text = assistant_ruleset(
                    core_ip=self.core_ip,
                    core_port=self.core_port,
                    local_llm_ip=self.local_llm_ip or None,
                    local_llm_port=self.local_llm_port,
                    host_llm_ips=self.host_llm_ips,
                    host_llm_ports=self.host_llm_ports,
                )
            except ValueError as exc:
                self.locked = False
                self.problem = str(exc)
                return self.status()

            err = self._apply_fn(text)
            if err:
                self.locked = False
                self.problem = err
            else:
                self.locked = True
                self.problem = ""
            return self.status()

    def set_host_llm(self, allow: bool, ports) -> dict:
        """Put the operator's choice in place and keep it. The rules are replaced in one step; if
        they cannot be, the choice before this one is put back and the error says why."""
        if self._state_path is None:
            raise HostLLMError("this gate keeps no choice of the operator's (no control socket)")
        clean = check_operator_ports(ports)
        if allow and not clean:
            raise HostLLMError("name at least one port")
        with self._choice_lock:
            try:
                before = self._state_path.read_bytes()
            except OSError:
                before = None
            self._write_choice(json.dumps({"allow": bool(allow), "ports": list(clean)}).encode("utf-8"))
            state = self.apply()
            if not state["locked"]:
                problem = state["problem"]
                self._write_choice(before)
                self.apply()
                raise HostLLMError(f"the rules could not be changed: {problem}")
            return state

    def _write_choice(self, data: bytes | None) -> None:
        path = self._state_path
        try:
            if data is None:
                path.unlink(missing_ok=True)
                return
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        except OSError as exc:
            raise HostLLMError(f"the choice could not be stored ({type(exc).__name__})") from exc

    def status(self) -> dict:
        return {
            "locked": self.locked,
            "problem": self.problem,
            "host_llm_allowed": self.host_llm_allowed,
            "host_llm_source": self.host_llm_source,
            "core": f"{self.core_ip}:{self.core_port}" if self.core_ip else "",
            "local_llm": f"{self.local_llm_ip}:{self.local_llm_port}" if self.local_llm_ip else "",
            "host_llm_ips": list(self.host_llm_ips),
            "host_llm_ports": list(self.host_llm_ports),
            "blocked_packets": self._counter_fn() if self.locked else None,
            "checked": self.checked,
        }


class HostLLMBody(BaseModel):
    allow: bool
    ports: list[int] = Field(default_factory=list, max_length=64)


def create_assistant_gate_ctl_app(gate: AssistantGate) -> FastAPI:
    """What `core` reaches over the control socket, and nobody else: the one thing about this
    gate that the operator may change while it runs."""
    app = FastAPI(title="CORVUS Assistant Egress Gate control", docs_url=None, redoc_url=None)

    @app.get("/host-llm")
    def host_llm() -> dict:
        return gate.status()

    @app.post("/host-llm")
    def set_host_llm(body: HostLLMBody) -> dict:
        try:
            return gate.set_host_llm(body.allow, body.ports)
        except HostLLMError as exc:
            raise HTTPException(400, str(exc)) from exc

    return app


def create_assistant_gate_app(gate: AssistantGate | None = None) -> FastAPI:
    if gate is None:
        gate = AssistantGate()
    gate.apply()
    app = FastAPI(title="CORVUS Assistant Egress Gate", docs_url=None, redoc_url=None)
    app.state.gate = gate

    @app.get("/status")
    def status() -> dict:
        return gate.status()

    @app.post("/reload")
    def reload_rules() -> dict:
        return gate.apply()

    return app
