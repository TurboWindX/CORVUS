"""Egress lock: tool traffic leaves through the selected network adapter, or not at all.

Why: a client authorises one path ("use this VPN only").  If that path drops and
a scan quietly goes out through another adapter, the operator's own address ends
up attached to the test.  So the choice of adapter is enforced below the tools,
by the kernel, and it fails closed.

How
- The engagement's scope.yaml names the adapter (`egress.adapter`): an interface
  name ("tun0") or a network ("10.8.0.0/24": the adapter holding an address in it).
- The gate is a small process that owns the network namespace the runner lives
  in.  It installs an nftables ruleset whose output policy is drop; the only
  exits are loopback, the selected adapter, and replies to the core on the
  control network.  The rule names the adapter, so when the adapter disappears
  nothing matches and everything is dropped.  IPv6 is covered by the same table.
- The runner has no right to change the rules.  Before every job it asks the gate
  for the lock state and checks that each target is routed through the selected
  adapter; otherwise the job is refused with the reason.  A refusal is better
  than a scan that reports "no hosts" because its packets were dropped.
- No adapter selected means nothing leaves.

VPN chain
- The gate can run the VPN clients itself (`egress.chain`), in order: the first
  connects over the plain network, each later one only through the one before
  it ("our work VPN is the address the client has allowed; their VPN is reached
  from there").  The rules follow the chain: the plain network may carry packets
  to the first VPN server and nothing else; each tunnel may carry packets to the
  next VPN server and nothing else; only the last tunnel carries tool traffic.
- Profiles are data from someone else.  The gate rewrites them before use: no
  scripts, no device or remote settings of their own, and names are resolved by
  the gate so that the address it allowed is the address the client dials.
- A hop is OpenVPN (a client process the gate runs) or WireGuard (`type: wireguard`:
  no process, the kernel carries it and the gate sets it up with `ip` and `wg`).
  From a WireGuard profile the gate takes the keys, the tunnel address, the one
  peer and its allowed networks; PreUp/PostUp/PreDown/PostDown, DNS, Table, FwMark
  and the rest are left out and reported.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .engagements import resolve_engagement_dir
from .pivot_models import DEFAULT_PIVOT_PORT, pivot_port_problem
from .pivot_gate import (
    DEFAULT_LEASE_TTL_S,
    PROXY_UID,
    SSH_PROXY_UID,
    PivotGateError,
    PivotManager,
    PivotRuleSpec,
    carrier_ip_for,
)
from .policy.scope import EgressConfig, Hop, ScopeEngine, load_scope
from .settings import Settings

TABLE = "th_egress"
GATE_PORT = 8791


def resolve_adapter(adapter: str | None, interfaces: list[dict]) -> tuple[str | None, str]:
    """(interface name, problem). interfaces: `ip -j addr` output."""
    if not adapter:
        return None, "no egress adapter selected in scope.yaml (egress.adapter); nothing may leave"
    by_name = {i.get("ifname"): i for i in interfaces}
    try:
        wanted = ipaddress.ip_network(adapter, strict=False)
    except ValueError:
        wanted = None
    if wanted is None:
        chosen = by_name.get(adapter)
        if chosen is None:
            return None, f"selected adapter {adapter} is not present"
    else:
        holders = [
            i for i in interfaces
            if any(
                _in(a.get("local"), wanted) for a in i.get("addr_info", [])
            )
        ]
        if not holders:
            return None, f"no adapter holds an address in {wanted}"
        if len(holders) > 1:
            names = ", ".join(str(i.get("ifname")) for i in holders)
            return None, f"more than one adapter holds an address in {wanted} ({names}); name one"
        chosen = holders[0]
    name = str(chosen.get("ifname"))
    if name == "lo":
        return None, "loopback cannot be the egress adapter"
    flags = chosen.get("flags", [])
    if "UP" not in flags or chosen.get("operstate") == "DOWN":
        return name, f"selected adapter {name} is down"
    if not any(a.get("family") in ("inet", "inet6") and a.get("scope") == "global" for a in chosen.get("addr_info", [])):
        return name, f"selected adapter {name} has no address"
    return name, ""


def _in(address: str | None, network) -> bool:
    try:
        return address is not None and ipaddress.ip_address(address) in network
    except ValueError:
        return False


def _ifname(name: str) -> str:
    if not name.replace("-", "").replace("_", "").replace(".", "").isalnum() or len(name) > 15:
        raise ValueError(f"bad interface name: {name!r}")
    return name


def _set(values: list) -> str:
    return f"{{ {', '.join(values)} }}" if len(values) > 1 else values[0]


def _own_traffic(pivots, iface: str) -> list[str]:
    """What the tunnel processes may send into `iface`, as themselves, before the line that takes
    the interface for every other process.

    A pivot's own traffic is one TCP connection: an ssh client to its jump host's SSH port, or a
    later hop's proxy to its agent's port on the jump host. On the interface a pivot crosses, its
    tunnel uid gets lines that admit exactly that -- the jump hosts and ports of the pivots of that
    uid -- and drop the rest: not another address, not another port on the right address, not
    another protocol. A proxy that listens for its agent sends nothing but the other half of the
    connections its agent opens to it.

    A tunnel uid with no pivot on an interface gets one line there: drop, and so does a tunnel uid
    with no pivot at all (a transport not in use, or a process that outlived its pivot: its lines
    would otherwise vanish with it). That closes the two ways
    out that the lines per pivot left: onto the egress adapter (a proxy that calls a later agent
    opens connections itself, and would otherwise reach any host the client segment has from the
    engagement's own address), and into the segment of another pivot (a sibling's, or a deeper
    one's) that nobody approved it for. A tunnel process reaches its own TUN by writing to the
    device, never with a socket over it, so the drop is right there too.

    One set per uid for all the pivots that share it, since one line each would refuse each
    other's jump host; two pivots of one transport on one interface can therefore reach each
    other's jump host on the same port. Nothing here is a port chosen at random: the ports were
    checked against the ones firewalls pass when each pivot was proposed."""
    out: list[str] = []
    where = f'oifname "{_ifname(iface)}"'
    clients: dict[int, set[str]] = {}
    listeners: set[int] = set()
    used: set[int] = {SSH_PROXY_UID, PROXY_UID}  # both, always: a uid with no pivot is dropped everywhere
    ports: dict[int, set[str]] = {}
    for pivot in pivots:
        uid = SSH_PROXY_UID if pivot.transport == "ssh" else PROXY_UID
        pass
        if pivot.transport == "ssh" or pivot.dial_port:  # the ports dialled on; a listener's is not one of them
            ports.setdefault(uid, set()).add(str(int(pivot.listen_port)))
        if pivot.parent_interface:  # a later hop: it crosses the TUN it rides
            crosses = pivot.parent_interface == iface
        else:  # a first hop: the egress adapter
            crosses = pivot.carrier == iface
        if not crosses:
            continue
        if pivot.transport == "ssh" or pivot.dial_port:  # an ssh client, or a proxy that calls its agent
            clients.setdefault(uid, set()).add(pivot.agent_addr)
        else:  # the proxy of a first hop, called by its agent
            listeners.add(uid)
    for uid in sorted(used):
        head = f"    {where} meta skuid {uid}"
        if uid not in clients and uid not in listeners:
            out.append(f"{head} drop")
            continue
        if uid in clients:
            v4 = sorted(h for h in clients[uid] if ipaddress.ip_address(h).version == 4)
            v6 = sorted(h for h in clients[uid] if ipaddress.ip_address(h).version == 6)
            if v4:
                out.append(f"{head} ip daddr != {_set(v4)} drop")
            else:
                out.append(f"{head} meta nfproto ipv4 drop")
            if v6:
                out.append(f"{head} ip6 daddr != {_set(v6)} drop")
            else:
                out.append(f"{head} meta nfproto ipv6 drop")
            out.append(f"{head} meta l4proto != tcp drop")
            out.append(f"{head} tcp dport != {_set(sorted(ports[uid]))} drop")
        if uid in listeners:
            # what a listening proxy sends is the other half of connections its agent opened. The
            # SYN-ACK is not "established" yet (the lab's trace showed this line dropping it), so
            # the reply DIRECTION is what admits it; then everything else of that uid is dropped.
            out.append(f"{head} ct state established,related accept")
            out.append(f"{head} ct direction reply accept")
            out.append(f"{head} drop")
    return out


def ruleset(
    interface: str | None,
    control_net: str | None,
    source_net: str | None = None,
    carriers: list[tuple[str | None, str, int, str]] | tuple = (),
    tunnels: list[str] | tuple = (),
    pivots: list[PivotRuleSpec] | tuple[PivotRuleSpec, ...] = (),
) -> str:
    """The whole table, replaced in one transaction.

    source_net: when the adapter was chosen by its network, packets must also carry a
    source address from that network, so another adapter that later takes over the
    same interface name gets nothing through.
    carriers: (adapter or None, address, port, proto) for each VPN server a hop dials.
    None means the plain network: any adapter that is not one of the tunnels.
    pivots: governed pivot TUN rules (output locked to approved destination CIDRs, input
    locked to carrier + agent_addr -> listen_port, dropping all other peers on that port).
    """
    lines = [
        f"table inet {TABLE}",
        f"delete table inet {TABLE}",
        f"table inet {TABLE} {{",
        "  counter blocked { }",
        "  chain output {",
        "    type filter hook output priority filter; policy drop;",
    ]
    ssh_pivots = [p for p in pivots if p.transport == "ssh"]
    # The listener a later hop's ligolo proxy opens on loopback is nobody's (it calls its agent;
    # nothing calls in): closed before the line that takes loopback for everyone.
    for port in sorted({int(p.dial_port) for p in pivots if p.dial_port}):
        if not 1024 <= port <= 65535:
            raise ValueError(f"bad pivot listener port: {port}")
        lines.append(f'    oifname "lo" tcp dport {port} drop')
    # An SSH pivot's SOCKS port is on the loopback the whole namespace shares, and is what turns
    # any connection into one from the jump host: it is the pivot-ssh uid's alone, and this comes
    # BEFORE the line that accepts loopback for everyone.
    for pivot in ssh_pivots:
        port = int(pivot.socks_port)
        if not 1024 <= port <= 65535:
            raise ValueError(f"bad pivot SOCKS port: {port}")
        lines += [
            f'    oifname "lo" tcp dport {port} meta skuid {SSH_PROXY_UID} accept',
            f'    oifname "lo" tcp dport {port} drop',
        ]
    lines.append('    oifname "lo" accept')
    names = ", ".join(f'"{_ifname(name)}"' for name in tunnels)
    for carrier, address, port, proto in carriers:
        ip = ipaddress.ip_address(address)
        if proto not in ("udp", "tcp") or not 0 < int(port) < 65536:
            raise ValueError(f"bad VPN remote: {address} {port} {proto}")
        via = f'oifname "{_ifname(carrier)}" ' if carrier else (f"oifname != {{ {names} }} " if names else "")
        lines.append(f"    {via}{'ip' if ip.version == 4 else 'ip6'} daddr {ip} {proto} dport {int(port)} accept")
    if control_net:
        # The control network is never reached through a tunnel, whatever the routing says: a
        # profile's own route line, or one its server pushes, for the core's address would send
        # the runner's replies to it into the VPN, and the core would only see silence. The
        # routes a VPN installs are its own business (most profiles live on the pushed ones);
        # this line comes before every line that takes a tunnel for tool traffic.
        net = ipaddress.ip_network(control_net, strict=False)
        through = [_ifname(name) for name in tunnels] + sorted({_ifname(p.interface) for p in pivots})
        if through:
            fam = "ip" if net.version == 4 else "ip6"
            lines.append(f"    oifname {_set([chr(34) + name + chr(34) for name in through])} {fam} daddr {net} drop")
    if interface:
        _ifname(interface)
        source = ""
        if source_net:
            net = ipaddress.ip_network(source_net, strict=False)
            source = f" {'ip' if net.version == 4 else 'ip6'} saddr {net}"
        # What the tunnel processes may do with it, BEFORE the line that takes it for every other
        # process: those of the pivots over it reach their one jump host on their one port, a
        # listening proxy sends nothing but the replies to its own agent, and the rest are dropped.
        lines += _own_traffic(pivots, interface)
        lines.append(f'    oifname "{interface}"{source} accept')
    for pivot in sorted(pivots, key=lambda p: _ifname(p.interface)):
        piface = _ifname(pivot.interface)
        # ... and the same, for the pivots that ride this TUN, before the TUN's own line
        lines += _own_traffic(pivots, pivot.interface)
        v4 = [str(ipaddress.ip_network(c, strict=False)) for c in pivot.cidrs if ipaddress.ip_network(c, strict=False).version == 4]
        v6 = [str(ipaddress.ip_network(c, strict=False)) for c in pivot.cidrs if ipaddress.ip_network(c, strict=False).version == 6]
        if v4:
            dst = f"{{ {', '.join(v4)} }}" if len(v4) > 1 else v4[0]
            lines.append(f'    oifname "{piface}" ip daddr {dst} accept')
        if v6:
            dst = f"{{ {', '.join(v6)} }}" if len(v6) > 1 else v6[0]
            lines.append(f'    oifname "{piface}" ip6 daddr {dst} accept')
    if control_net:
        net = ipaddress.ip_network(control_net, strict=False)
        family = "ip" if net.version == 4 else "ip6"
        # the core calls the runner; only answers go back, never new connections
        lines.append(f"    {family} daddr {net} ct state established,related accept")
    lines += [
        "    counter name blocked drop",
        "  }",
        "  chain forward {",
        "    type filter hook forward priority filter; policy drop;",
        "  }",
    ]
    callers = [p for p in pivots if p.transport == "ligolo" and not p.parent_interface]
    if callers:
        lines += [
            "  chain input {",
            "    type filter hook input priority filter; policy accept;",
        ]
        ports_seen: list[int] = []
        # only the agent of a pivot over the egress adapter calls in: an SSH pivot dials out, and
        # the proxy of a later hop calls its agent through the pivot it rides
        for pivot in callers:
            carrier = _ifname(pivot.carrier)
            addr = ipaddress.ip_address(pivot.agent_addr)
            port = int(pivot.listen_port)
            if not 1 <= port <= 65535:
                raise ValueError(f"bad pivot port: {port}")
            family = "ip" if addr.version == 4 else "ip6"
            lines.append(f'    iifname "{carrier}" {family} saddr {addr} tcp dport {port} accept')
            if port not in ports_seen:
                ports_seen.append(port)
        for port in ports_seen:
            lines.append(f"    tcp dport {port} drop")
        lines.append("  }")
    lines.append("}")
    return "\n".join(lines) + "\n"


def classify_target_routes(
    targets: list[str],
    routes: list[dict],
    interface: str,
    pivot_adapters: dict[str, list[str]] | None = None,
) -> tuple[list[str], set[str]]:
    """Verify every target routes through `interface` OR an approved pivot adapter+CIDR.

    Returns `(problems, matched_interfaces)`.
    Two CIDR blocks either nest or are disjoint, so a target is safe when its covering
    route uses an approved interface (primary egress, or a pivot adapter whose approved
    CIDR list covers the target) and no more-specific sub-route escapes to an unapproved dev.
    """
    table = []
    for route in routes:
        dst = route.get("dst")
        try:
            net = ipaddress.ip_network("0.0.0.0/0" if dst == "default" else str(dst), strict=False)
        except ValueError:
            continue
        table.append((net, route.get("dev"), route.get("type", "unicast")))

    pivots_parsed: dict[str, list] = {}
    for dev, cidrs in (pivot_adapters or {}).items():
        parsed = []
        for raw in cidrs:
            with contextlib.suppress(ValueError):
                parsed.append(ipaddress.ip_network(raw, strict=False))
        if parsed:
            pivots_parsed[dev] = parsed

    def _allowed_for(dev: str | None, kind: str, wanted) -> bool:
        if kind != "unicast" or not dev:
            return False
        if dev == interface:
            return True
        if dev in pivots_parsed:
            return any(wanted.version == pnet.version and wanted.subnet_of(pnet) for pnet in pivots_parsed[dev])
        return False

    problems: list[str] = []
    matched: set[str] = set()
    for target in targets:
        try:
            wanted = ipaddress.ip_network(target, strict=False)
        except ValueError:
            problems.append(f"{target}: not an address or range")
            continue
        same = [(net, dev, kind) for net, dev, kind in table if net.version == wanted.version]
        covering = [r for r in same if wanted.subnet_of(r[0])]
        if not covering:
            problems.append(f"{target}: no route")
            continue
        net, dev, kind = max(covering, key=lambda r: r[0].prefixlen)
        if not _allowed_for(dev, kind, wanted):
            problems.append(f"{target}: routed through {dev or kind} ({net}), not {interface}")
            continue
        escaped = False
        for snet, sdev, skind in same:
            if snet != wanted and snet.subnet_of(wanted) and not _allowed_for(sdev, skind, snet):
                problems.append(f"{target}: part of it ({snet}) is routed through {sdev or skind}, not {interface}")
                escaped = True
                break
        if not escaped and dev:
            matched.add(dev)
    return problems, matched


def route_problems(
    targets: list[str],
    routes: list[dict],
    interface: str,
    pivot_adapters: dict[str, list[str]] | None = None,
) -> list[str]:
    """Targets the routing table would send through some unapproved adapter."""
    problems, _ = classify_target_routes(targets, routes, interface, pivot_adapters=pivot_adapters)
    return problems


def egress_problem(adapter: str | None, info: dict) -> str | None:
    """For the core: why the runner must not be asked to send anything. None when it may."""
    if not adapter:
        return "scope.yaml names no egress adapter (egress.adapter). Nothing can be sent until it does."
    egress = info.get("egress")
    if not info.get("reachable", True):
        return f"runner unreachable: {info.get('error', '')}"
    if not isinstance(egress, dict):
        return "the runner reports no egress lock"
    if not egress.get("locked"):
        return f"egress lock is not active: {egress.get('problem') or 'unknown reason'}"
    if egress.get("selected") != adapter:
        return (
            f"egress lock is set for {egress.get('selected')!r} but the engagement says {adapter!r}; "
            "the gate has not picked up the scope file yet, or it reads another one"
        )
    if egress.get("problem"):
        return f"egress: {egress['problem']}"
    return None


# -- VPN profiles ------------------------------------------------------------

# Directives the gate never takes from a profile: anything that runs a program, moves the
# process elsewhere, or decides the device and the remote (the gate sets those itself).
_DROPPED = {
    "dev", "dev-type", "dev-node", "remote", "remote-random", "remote-random-hostname", "proto", "port", "rport",
    "up", "down", "route-up", "route-pre-down", "ipchange", "tls-verify", "auth-user-pass-verify",
    "client-connect", "client-disconnect", "learn-address", "plugin", "script-security", "up-restart", "up-delay",
    "down-pre", "daemon", "log", "log-append", "status", "writepid", "management", "management-hold",
    "management-query-passwords", "management-client", "user", "group", "chroot", "cd", "persist-tun",
    "auth-user-pass", "auth-retry", "auth-federate", "block-outside-dns", "register-dns", "config", "iproute",
    "connect-retry", "auth-nocache",
    # ... nor anything that moves the dial: the address it leaves from (`local`, `lport`), a proxy
    # it would go through (`socks-proxy`, `http-proxy`), or a file it would write as root in the
    # gate (`tls-export-cert`). The routes a profile asks for, and the ones its server pushes, are
    # the tunnel's business and are kept: most profiles live on them. What must never go into a
    # tunnel is the control network, and that is held by the rules (see ruleset), not by trusting
    # the routing.
    "local", "lport", "socks-proxy", "http-proxy", "tls-export-cert",
}
_PROTO = {"udp": "udp", "udp4": "udp", "udp6": "udp", "tcp": "tcp", "tcp4": "tcp", "tcp6": "tcp",
          "tcp-client": "tcp", "tcp4-client": "tcp", "tcp6-client": "tcp"}
_TAG = re.compile(r"^<(/?)([A-Za-z0-9-]+)>$")


class Profile:
    """What an OpenVPN client profile asks for, and its text with the unsafe parts removed."""

    def __init__(self, text: str) -> None:
        self.remotes: list[tuple[str, int, str]] = []
        self.kept: list[str] = []
        self.removed: list[str] = []
        self.wants_password = False
        self.problem = ""
        self.random_hostname = False
        port, proto = 1194, "udp"
        pending: list[tuple[str, str | None, str | None, list | None]] = []
        block: str | None = None
        local = None  # [port, proto] inside a <connection> block
        for raw in text.replace("\r", "").split("\n"):
            line = raw.strip()
            tag = _TAG.match(line)
            if block and block != "connection":  # inline certificate or key: data, kept verbatim
                self.kept.append(raw)
                if tag and tag.group(1) and tag.group(2) == block:
                    block = None
                continue
            if tag:
                if tag.group(2) == "connection":
                    block, local = (None, None) if tag.group(1) else ("connection", [None, None])
                    continue
                if not tag.group(1):
                    block = tag.group(2)
                self.kept.append(raw)
                continue
            if not line or line.startswith(("#", ";")):
                continue
            words = line.split()
            name = words[0].lower()
            if name == "remote" and len(words) >= 2:
                # port and proto of a <connection> block may come after its remote line
                pending.append((words[1], words[2] if len(words) > 2 else None, words[3] if len(words) > 3 else None, local))
            elif name in ("port", "rport") and len(words) > 1:
                if local is not None:
                    local[0] = words[1]
                else:
                    port = int(words[1]) if words[1].isdigit() else port
            elif name == "proto" and len(words) > 1:
                if local is not None:
                    local[1] = words[1]
                else:
                    proto = words[1]
            elif name == "remote-random-hostname":
                self.random_hostname = True
            elif name == "auth-user-pass":
                self.wants_password = True
            elif name == "auth-federate":
                self.problem = "this profile uses a browser (SAML) login, which the gate cannot do"
            if name in _DROPPED:
                if name not in ("remote", "proto", "port", "rport", "dev", "dev-type"):
                    self.removed.append(name)
                continue
            if block != "connection":
                self.kept.append(line)
        for host, p, pr, scope in pending:
            p = p or (scope[0] if scope else None)
            pr = pr or (scope[1] if scope else None)
            number = int(p) if p and str(p).isdigit() else port
            kind = _PROTO.get(str(pr or proto).lower())
            if kind is None or not 0 < number < 65536:
                self.problem = self.problem or f"remote {host}: unsupported protocol or port"
                continue
            entry = (host, number, kind)
            if entry not in self.remotes:
                self.remotes.append(entry)
        if not self.remotes and not self.problem:
            self.problem = "the profile names no remote"

    def render(self, adapter: str, remotes: list[tuple[str, int, str]], auth_file: str | None) -> str:
        lines = ["# written by the TurboHarness gate; scripts, device and remote settings come from the gate"]
        lines += self.kept
        lines += [f"dev {adapter}", "dev-type tun", "script-security 1", "auth-nocache", "connect-retry 5 30"]
        lines += [f"remote {ip} {port} {'tcp-client' if proto == 'tcp' else 'udp'}" for ip, port, proto in remotes]
        if len(remotes) > 1:
            lines.append("remote-random")
        if auth_file:
            lines.append(f"auth-user-pass {auth_file}")
        return "\n".join(lines) + "\n"


def resolve_remotes(
    remotes: list[tuple[str, int, str]], may_look_up: bool, random_hostname: bool = False, lookup=None
) -> tuple[list[tuple[str, int, str]], str]:
    """Addresses for a hop's remotes. Names are looked up only for the first hop: a lookup for
    an inner VPN would leave by the wrong path and tell the outside which gateway we are after."""
    lookup = lookup or (lambda host: sorted({info[4][0] for info in socket.getaddrinfo(host, None, socket.AF_INET)}))
    out: list[tuple[str, int, str]] = []
    for host, port, proto in remotes:
        try:
            out.append((str(ipaddress.ip_address(host)), port, proto))
            continue
        except ValueError:
            pass
        if not may_look_up:
            return [], (
                f"remote {host} is a name. This VPN is reached through another one, and looking the name up "
                "would not go through it. Put the address in the profile."
            )
        name = f"{secrets.token_hex(8)}.{host}" if random_hostname else host
        try:
            found = lookup(name)
        except OSError as exc:
            return [], f"cannot resolve {host}: {exc}"
        out += [(ip, port, proto) for ip in found[:8] if (ip, port, proto) not in out]
    return (out, "") if out else ([], "no usable remote address")


# -- the gate process --------------------------------------------------------


def _run(*argv: str, stdin: str | None = None) -> tuple[int, str, str]:
    try:
        done = subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, "", str(exc)
    return done.returncode, done.stdout, done.stderr


def _json(text: str) -> list:
    try:
        return json.loads(text) if text.strip() else []
    except ValueError:
        return []


def _blocked_now() -> int:
    try:
        counters = json.loads(_run("nft", "-j", "list", "counter", "inet", TABLE, "blocked")[1] or "{}")
        for item in counters.get("nftables", []):
            if "counter" in item:
                return int(item["counter"].get("packets", 0))
    except (ValueError, AttributeError, TypeError):
        pass
    return 0


class Tunnel:
    """One VPN client the gate runs and watches."""

    RESTART_AFTER = 90.0  # seconds without a connection before starting over (new address lookup)

    def __init__(self, hop: Hop, engagement_dir: Path, run_dir: Path) -> None:
        self.hop = hop
        self.engagement_dir = engagement_dir
        self.run_dir = run_dir
        self.proc: subprocess.Popen | None = None
        self.log: deque[str] = deque(maxlen=30)
        self.connected = False
        self.remotes: list[tuple[str, int, str]] = []
        self.problem = ""
        self.started = 0.0
        self.restarts = 0
        self.removed: list[str] = []

    def _inside(self, relative: str) -> Path:
        path = (self.engagement_dir / relative).resolve()
        if not path.is_relative_to(self.engagement_dir.resolve()):
            raise ValueError(f"{relative} is outside the engagement folder")
        return path

    def prepare(self, may_look_up: bool) -> None:
        """Read the profile and work out where this hop connects to. Sets problem on failure."""
        self.problem = ""
        try:
            self._path = self._inside(self.hop.config)
            self._profile = Profile(self._path.read_text(encoding="utf-8", errors="replace"))
            self._auth = str(self._inside(self.hop.auth)) if self.hop.auth else None
            if self._auth and not Path(self._auth).is_file():
                raise ValueError(f"{self.hop.auth} not found")
        except (OSError, ValueError) as exc:
            self.remotes, self.problem = [], f"profile: {exc}"
            return
        profile = self._profile
        self.removed = profile.removed
        if profile.problem:
            self.remotes, self.problem = [], profile.problem
        elif profile.wants_password and not self._auth:
            self.remotes, self.problem = [], "the profile asks for a user name and password; set auth: for this hop"
        else:
            self.remotes, self.problem = resolve_remotes(profile.remotes, may_look_up, profile.random_hostname)

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def start(self) -> None:
        self.run_dir.mkdir(parents=True, exist_ok=True)
        config = self.run_dir / f"{self.hop.name}.ovpn"
        config.write_text(self._profile.render(self.hop.adapter, self.remotes, self._auth), encoding="utf-8")
        config.chmod(0o600)
        self.connected, self.started = False, time.monotonic()
        self.log.append(f"[gate] starting, remote {', '.join(f'{ip}:{port}/{proto}' for ip, port, proto in self.remotes)}")
        try:
            self.proc = subprocess.Popen(
                ["openvpn", "--cd", str(self._path.parent), "--config", str(config)],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
            )
        except OSError as exc:
            self.problem = f"could not start openvpn: {exc}"
            return
        threading.Thread(target=self._read, args=(self.proc,), daemon=True).start()

    def _read(self, proc: subprocess.Popen) -> None:
        for line in proc.stdout or []:
            line = line.rstrip()
            self.log.append(line[:300])
            if "Initialization Sequence Completed" in line:
                self.connected = True
            elif any(mark in line for mark in ("restarting", "SIGUSR1", "SIGTERM", "Inactivity timeout", "process exiting")):
                self.connected = False
        self.connected = False

    def stop(self) -> None:
        if self.alive():
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc, self.connected = None, False

    def overdue(self) -> bool:
        return self.alive() and not self.connected and time.monotonic() - self.started > self.RESTART_AFTER

    def poll(self) -> None:
        """Bring `connected` up to date. OpenVPN reports through its output, so nothing to do here."""


# -- WireGuard ---------------------------------------------------------------

# What the gate takes from a WireGuard profile (wg-quick format). Everything else is left
# out: the Pre/Post lines run programs, and the device, the routing table, the packet mark
# and the resolver are the gate's business.
_WG_INTERFACE = {"privatekey", "address", "mtu"}
_WG_PEER = {"publickey", "presharedkey", "endpoint", "allowedips", "persistentkeepalive"}
_WG_KEY = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$")  # 32 bytes in base64


class WireGuardProfile:
    """What a WireGuard client profile asks for, reduced to what the gate will set up."""

    def __init__(self, text: str) -> None:
        self.remotes: list[tuple[str, int, str]] = []
        self.removed: list[str] = []
        self.problem = ""
        self.addresses: list = []  # ip_interface values for the tunnel device
        self.allowed: list = []  # ip_network values routed into the tunnel
        self.mtu: int | None = None
        self.keepalive = 25  # always on: the handshake it causes is how the gate knows the tunnel is up
        self._private = self._public = self._preshared = ""
        problems: list[str] = []
        section, peers = "", 0
        for raw in text.replace("\r", "").split("\n"):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if line.startswith("["):
                section = line.strip("[] \t").lower()
                peers += section == "peer"
                continue
            name, _, value = line.partition("=")
            name, value = name.strip(), value.strip()
            key = name.lower()
            if section == "peer" and peers > 1:
                continue
            if section == "interface" and key in _WG_INTERFACE:
                if key == "privatekey":
                    self._private = value
                elif key == "address":
                    for item in filter(None, (part.strip() for part in value.split(","))):
                        try:
                            self.addresses.append(ipaddress.ip_interface(item))
                        except ValueError:
                            problems.append(f"Address {item[:40]!r} is not an address")
                elif value.isdigit() and 576 <= int(value) <= 9000:
                    self.mtu = int(value)
                else:
                    problems.append("MTU is not a number between 576 and 9000")
            elif section == "peer" and key in _WG_PEER:
                if key == "publickey":
                    self._public = value
                elif key == "presharedkey":
                    self._preshared = value
                elif key == "endpoint":
                    host, colon, port = value.rpartition(":")
                    host = host.strip("[]")
                    if colon and host and port.isdigit() and 0 < int(port) < 65536:
                        self.remotes = [(host, int(port), "udp")]
                    else:
                        problems.append("Endpoint must be address:port")
                elif key == "allowedips":
                    for item in filter(None, (part.strip() for part in value.split(","))):
                        try:
                            self.allowed.append(ipaddress.ip_network(item, strict=False))
                        except ValueError:
                            problems.append(f"AllowedIPs entry {item[:40]!r} is not a network")
                elif value.isdigit() and 0 < int(value) < 65536:
                    self.keepalive = int(value)
            elif name:
                self.removed.append(name)
        if not _WG_KEY.match(self._private):
            problems.append("no usable PrivateKey under [Interface]")
        if not self.addresses:
            problems.append("no Address for the tunnel under [Interface]")
        if peers != 1:
            problems.append(f"the gate handles exactly one [Peer]; this profile has {peers}")
        else:
            if not _WG_KEY.match(self._public):
                problems.append("no usable PublicKey under [Peer]")
            if self._preshared and not _WG_KEY.match(self._preshared):
                problems.append("PresharedKey is not a key")
            if not self.remotes:
                problems.append("the peer has no Endpoint")
            if not self.allowed:
                problems.append("the peer has no AllowedIPs, so nothing would be routed into the tunnel")
        if problems:
            self.remotes, self.problem = [], problems[0]

    def render(self, ip: str, port: int) -> str:
        """Input for `wg setconf`: the keys, the peer at the address the gate allowed, nothing else."""
        lines = ["[Interface]", f"PrivateKey = {self._private}", "[Peer]", f"PublicKey = {self._public}"]
        if self._preshared:
            lines.append(f"PresharedKey = {self._preshared}")
        lines += [
            f"Endpoint = {f'[{ip}]' if ':' in ip else ip}:{port}",
            f"AllowedIPs = {', '.join(str(net) for net in self.allowed)}",
            f"PersistentKeepalive = {self.keepalive}",
        ]
        return "\n".join(lines) + "\n"


class WireGuardTunnel(Tunnel):
    """A WireGuard hop. There is no client process: the kernel carries the tunnel and the gate
    sets it up. Connected means the peer answered a handshake recently.

    A peer that goes silent is noticed only when its last handshake is too old (up to three
    minutes). Nothing leaks in that time: packets still enter the tunnel device and die there.
    """

    HANDSHAKE_MAX_AGE = 180.0  # seconds; WireGuard itself gives a session up after this long
    RETRY_SETUP_AFTER = 30.0  # a failed set-up stays on show this long before the next attempt

    def __init__(self, hop: Hop, engagement_dir: Path, run_dir: Path) -> None:
        super().__init__(hop, engagement_dir, run_dir)
        self._up = False
        self._pinned: str | None = None  # host route that keeps the endpoint off its own tunnel
        self._setup_problem = ""
        self._setup_failed = 0.0

    def prepare(self, may_look_up: bool) -> None:
        self.problem = ""
        try:
            path = self._inside(self.hop.config)
            self._profile = WireGuardProfile(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError) as exc:
            self.remotes, self.problem = [], f"profile: {exc}"
            return
        self.removed = self._profile.removed
        if self._profile.problem:
            self.remotes, self.problem = [], self._profile.problem
            return
        remotes, self.problem = resolve_remotes(self._profile.remotes, may_look_up)
        self.remotes = remotes[:1]  # WireGuard dials one address
        if not self.problem and self._setup_problem and time.monotonic() - self._setup_failed < self.RETRY_SETUP_AFTER:
            self.problem = self._setup_problem

    def alive(self) -> bool:
        return self._up

    def start(self) -> None:
        ip, port, _ = self.remotes[0]
        self.connected, self.started = False, time.monotonic()
        self.log.append(f"[gate] starting, endpoint {ip}:{port}/udp")
        error = self._setup(ip, port)
        if error:
            self._teardown()
            self._setup_problem, self._setup_failed = error, time.monotonic()
            self.problem = error
            self.log.append(f"[gate] {error}")
            return
        self._setup_problem = ""
        self._up = True

    def _setup(self, ip: str, port: int) -> str:
        """Create the device, hand the keys to the kernel, add addresses and routes. Returns the problem, if any."""
        adapter, profile = self.hop.adapter, self._profile

        def step(*argv: str) -> str:
            code, _, error = _run(*argv)
            return "" if code == 0 else (error.strip() or f"{argv[0]} failed")[:200]

        _run("ip", "link", "del", adapter)  # left over from an earlier run
        if error := step("ip", "link", "add", adapter, "type", "wireguard"):
            return f"could not create {adapter} (does this kernel have WireGuard?): {error}"
        config = self.run_dir / f"{self.hop.name}.wg"
        try:
            self.run_dir.mkdir(parents=True, exist_ok=True)
            config.unlink(missing_ok=True)
            config.touch(mode=0o600)
            config.write_text(profile.render(ip, port), encoding="utf-8")
            refused = _run("wg", "setconf", adapter, str(config))[0] != 0
        except OSError:
            refused = True
        finally:
            with contextlib.suppress(OSError):
                config.unlink(missing_ok=True)  # the kernel has the keys now
        if refused:  # wg's own message may quote the profile, so it is not passed on
            return f"wg did not accept the profile for {adapter}"
        if profile.mtu and (error := step("ip", "link", "set", adapter, "mtu", str(profile.mtu))):
            return f"could not set the MTU of {adapter}: {error}"
        for address in profile.addresses:
            if error := step("ip", "addr", "add", str(address), "dev", adapter):
                return f"could not give {adapter} the address {address}: {error}"
        # The endpoint stays on the path it has now, whatever the tunnel's own routes cover.
        target = ipaddress.ip_address(ip)
        if any(target in net for net in profile.allowed if net.version == target.version):
            found = _json(_run("ip", "-j", "route", "get", ip)[1])
            path = found[0] if found else {}
            if not path.get("dev"):
                return f"no route to the endpoint {ip}"
            pinned = f"{ip}/{target.max_prefixlen}"
            via = ["via", str(path["gateway"])] if path.get("gateway") else []
            if error := step("ip", "route", "replace", pinned, *via, "dev", str(path["dev"])):
                return f"could not pin the route to the endpoint {ip}: {error}"
            self._pinned = pinned
        if error := step("ip", "link", "set", adapter, "up"):
            return f"could not bring {adapter} up: {error}"
        own = []  # networks this machine sits on directly: the control network, the plain network
        for route in _json(_run("ip", "-j", "route", "show")[1]) + _json(_run("ip", "-j", "-6", "route", "show")[1]):
            if route.get("protocol") == "kernel" and route.get("dev") != adapter:
                with contextlib.suppress(ValueError):
                    own.append(ipaddress.ip_network(str(route.get("dst")), strict=False))
        for net in profile.allowed:
            # "everything" goes in as two halves: they win over the default route without removing it
            for part in net.subnets() if net.prefixlen == 0 else [net]:
                if any(part.version == mine.version and part.subnet_of(mine) for mine in own):
                    self.log.append(f"[gate] {part} not routed into {adapter}: this machine sits on that network")
                    continue
                if error := step("ip", "route", "replace", str(part), "dev", adapter):
                    return f"could not route {part} into {adapter}: {error}"
        return ""

    def _teardown(self) -> None:
        _run("ip", "link", "del", self.hop.adapter)  # its routes go with it
        if self._pinned:
            _run("ip", "route", "del", self._pinned)
            self._pinned = None
        self._up = self.connected = False

    def stop(self) -> None:
        self._teardown()

    def poll(self) -> None:
        if not self._up:
            return
        code, out, _ = _run("wg", "show", self.hop.adapter, "latest-handshakes")
        if code != 0:
            self.log.append(f"[gate] {self.hop.adapter} is gone")
            self._teardown()
            self.restarts += 1  # the gate sets it up again on this same round
            return
        stamps = [int(words[1]) for line in out.splitlines() if len(words := line.split()) == 2 and words[1].isdigit()]
        latest = max(stamps, default=0)
        age = time.time() - latest
        connected = latest > 0 and age < self.HANDSHAKE_MAX_AGE
        if connected != self.connected:
            self.log.append(
                "[gate] handshake with the peer" if connected
                else f"[gate] no handshake for {int(age)} s" if latest else "[gate] no handshake yet"
            )
        self.connected = connected


class Gate:
    """Installs the ruleset, runs the VPN hops, and keeps both matching the active engagement file."""

    def __init__(self, settings: Settings, run_dir: Path = Path("/run/th-gate")) -> None:
        self.settings = settings
        self.engagement_dir = resolve_engagement_dir(settings)
        self.scope_path = self.engagement_dir / "scope.yaml"
        self.control_net = settings.control_net
        self.run_dir = run_dir
        self.state: dict = {"locked": False, "problem": "gate starting", "selected": None, "interface": None}
        self.tunnels: dict[str, Tunnel] = {}
        self._tunnel_sig: dict[str, tuple] = {}
        self._applied: str | None = None
        self._signature: tuple | None = None
        self._lock = threading.Lock()
        self._generation = 0  # goes up whenever the rules or a VPN connection changed
        self._blocked_before = 0  # packets stopped by rulesets that have since been replaced
        self.pivots = PivotManager(run_dir=run_dir, proxy_bin=settings.ligolo_proxy_bin)

    def refresh(self) -> dict:
        """Read the selection, (re)install the rules if needed, look after the VPNs, report. Never raises."""
        with self._lock:
            try:
                return self._refresh()
            except Exception as exc:  # whatever went wrong, say so; the installed rules stay as they are
                self.state = {**self.state, "problem": f"gate error: {exc}"}
                return self.state

    def _hop_signature(self, hop: Hop, eng_dir: Path) -> tuple:
        def mtime_ns(rel: str | None) -> int | None:
            if not rel:
                return None
            with contextlib.suppress(OSError):
                return (eng_dir / rel).stat().st_mtime_ns
            return None
        return (str(eng_dir), hop, mtime_ns(hop.config), mtime_ns(hop.auth))

    def _sync_tunnels(self, chain: list[Hop]) -> None:
        wanted = {hop.name: (hop, self._hop_signature(hop, self.engagement_dir)) for hop in chain}
        for name, tunnel in list(self.tunnels.items()):
            pair = wanted.get(name)
            if pair is None or self._tunnel_sig.get(name) != pair[1]:
                tunnel.stop()
                del self.tunnels[name]
                self._tunnel_sig.pop(name, None)
        for hop in chain:
            if hop.name not in self.tunnels:
                kind = WireGuardTunnel if hop.type == "wireguard" else Tunnel
                self.tunnels[hop.name] = kind(hop, self.engagement_dir, self.run_dir)
                self._tunnel_sig[hop.name] = wanted[hop.name][1]

    def _refresh(self) -> dict:
        self.engagement_dir = resolve_engagement_dir(self.settings)
        self.scope_path = self.engagement_dir / "scope.yaml"
        scope_engine: ScopeEngine | None = None
        try:
            scope_cfg = load_scope(self.scope_path)
            egress = scope_cfg.egress
            scope_engine = ScopeEngine(scope_cfg)
            scope_problem = ""
        except Exception as exc:  # unreadable engagement file: block everything
            egress, scope_problem = EgressConfig(), f"scope file unreadable: {exc}"
        selected = egress.adapter
        self._sync_tunnels(egress.chain)
        for tunnel in self.tunnels.values():
            tunnel.poll()
        interfaces = _json(_run("ip", "-s", "-j", "addr")[1])
        by_name = {i.get("ifname"): i for i in interfaces}

        def ready(tunnel: Tunnel) -> bool:
            return tunnel.connected and resolve_adapter(tunnel.hop.adapter, interfaces)[1] == ""

        # Where each hop connects to, and through what: the first through the plain network,
        # every later one only through the hop before it.
        carriers: list[tuple[str | None, str, int, str]] = []
        previous: Tunnel | None = None
        order = [self.tunnels[hop.name] for hop in egress.chain]
        for index, tunnel in enumerate(order):
            if not tunnel.alive() and (index == 0 or (previous is not None and ready(previous))):
                tunnel.prepare(may_look_up=index == 0)
            carriers += [(previous.hop.adapter if previous else None, ip, port, proto) for ip, port, proto in tunnel.remotes]
            previous = tunnel

        def describe(name: str | None) -> dict:
            link = by_name.get(name, {})
            stats = link.get("stats64", {})
            return {
                "addresses": [f"{a.get('local')}/{a.get('prefixlen')}" for a in link.get("addr_info", [])],
                "rx_bytes": stats.get("rx", {}).get("bytes"),
                "tx_bytes": stats.get("tx", {}).get("bytes"),
            }

        chain, chain_problem, carried = [], "", True
        for tunnel in order:
            if tunnel.problem:
                state = "failed"
            elif ready(tunnel):
                state = "connected"
            elif not carried:
                state = "waiting for the hop before it"
            else:
                state = "connecting"
            if state != "connected" and not chain_problem:  # the first hop that is not up is the cause
                chain_problem = f"VPN '{tunnel.hop.name}': {tunnel.problem or state}"
            chain.append({
                "name": tunnel.hop.name,
                "type": tunnel.hop.type,
                "adapter": tunnel.hop.adapter,
                "state": state,
                "problem": tunnel.problem,
                "remotes": [f"{ip}:{port}/{proto}" for ip, port, proto in tunnel.remotes],
                "removed_from_profile": sorted(set(tunnel.removed)),
                "restarts": tunnel.restarts,
                "log": list(tunnel.log)[-6:],
                **describe(tunnel.hop.adapter),
            })
            carried = ready(tunnel)

        interface, problem = resolve_adapter(selected, interfaces)
        problem = scope_problem or chain_problem or problem
        allowed = interface if not problem else None  # an adapter that is down gets no rule either
        by_network = None
        if allowed and selected:
            with contextlib.suppress(ValueError):
                by_network = str(ipaddress.ip_network(selected, strict=False))

        # Reconcile active pivots against lease TTL, proxy health, carrier state, and scope.yaml.
        # Pivot state is kept strictly out of primary `problem` so a dropped second hop never
        # freezes scans on the primary egress adapter.
        self.pivots.reconcile(scope_engine, interfaces, self.control_net)
        pivot_specs = self.pivots.rule_specs()

        wanted = ruleset(allowed, self.control_net, by_network, carriers, [t.hop.adapter for t in order], pivot_specs)
        code, listing, _ = _run("nft", "list", "table", "inet", TABLE)
        signature = (wanted, tuple(t.connected for t in order))
        if signature != self._signature:
            self._generation += 1
            self._signature = signature
        if wanted != self._applied or code != 0 or "policy drop" not in listing:
            self._blocked_before += _blocked_now()  # replacing the table resets its counter
            code, _, error = _run("nft", "-f", "-", stdin=wanted)
            if code != 0:
                self._applied = None
                for tunnel in order:  # no rules, no VPNs
                    tunnel.stop()
                self.pivots.stop_all()
                self.state = {
                    "locked": False, "selected": selected, "interface": interface, "generation": self._generation,
                    "problem": f"could not install the firewall rules: {error.strip()[:300]}",
                }
                return self.state
            self._applied = wanted

        # Rules first, then the VPNs: each one starts only when the hop that carries it is up.
        previous = None
        for tunnel in order:
            carried = previous is None or ready(previous)
            if tunnel.overdue() or (tunnel.alive() and not carried):
                tunnel.stop()
                tunnel.restarts += 1
            if carried and not tunnel.alive() and tunnel.remotes and not tunnel.problem:
                tunnel.start()
            previous = tunnel

        self.state = {
            "locked": True,  # the drop policy is in place, whatever else is wrong
            "selected": selected,
            "interface": interface,
            "addresses": describe(interface)["addresses"],
            "problem": problem,
            "chain": chain,
            "pivots": self.pivots.views(interfaces),
            "pivot_fingerprint": self.pivots.cert.fingerprint,
            "blocked_packets": self._blocked_before + _blocked_now(),
            "generation": self._generation,
            "checked": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        return self.state

    def pivot_info(self) -> dict:
        with self._lock:
            state = self._refresh()
            interfaces = _json(_run("ip", "-s", "-j", "addr")[1])
            carrier = state.get("interface") or ""
            listen_addr = carrier_ip_for(carrier, interfaces, family=4) if carrier else None
            return {
                "carrier": carrier,
                "listen_addr": listen_addr or "",
                "fingerprint": self.pivots.cert.fingerprint,
                "pivots": self.pivots.views(interfaces),
                # proxies told to end that have not: the operator is told, the gate keeps working
                "proxies_that_did_not_exit": list(self.pivots.stubborn),
            }

    def start_pivot(
        self,
        *,
        pivot_id: str,
        agent_addr: str,
        cidrs: list[str],
        listen_port: int = DEFAULT_PIVOT_PORT,
        lease_ttl_s: float = DEFAULT_LEASE_TTL_S,
        carrier: str | None = None,
        transport: str = "ligolo",
        via_pivot: str = "",
        agent_fingerprint: str = "",
    ) -> dict:
        with self._lock:
            state = self._refresh()
            if not state.get("locked") or state.get("problem") or not state.get("interface"):
                raise PivotGateError(f"primary egress lock is not ready: {state.get('problem') or 'not locked'}")
            scope_engine = ScopeEngine(load_scope(self.scope_path))
            interfaces = _json(_run("ip", "-s", "-j", "addr")[1])
            chosen_carrier = carrier or str(state["interface"])
            view = self.pivots.start_pivot(
                pivot_id=pivot_id,
                agent_addr=agent_addr,
                cidrs=cidrs,
                carrier=chosen_carrier,
                listen_port=listen_port,
                transport=transport,
                via_pivot=via_pivot,
                agent_fingerprint=agent_fingerprint,
                scope=scope_engine,
                interfaces=interfaces,
                control_net=self.control_net,
                lease_ttl_s=lease_ttl_s,
                on_before_start=self._refresh,
            )
            self._refresh()
            return view

    def renew_pivot(self, pivot_id: str, lease_ttl_s: float = DEFAULT_LEASE_TTL_S) -> dict:
        with self._lock:
            return self.pivots.renew_lease(pivot_id, lease_ttl_s=lease_ttl_s)

    def report_pivot_state(self, pivot_id: str, state: str) -> dict:
        with self._lock:
            out = self.pivots.set_state(pivot_id, state)
            self._refresh()
            return out

    def stop_pivot(self, pivot_id: str) -> dict:
        with self._lock:
            out = self.pivots.stop_pivot(pivot_id)
            self._refresh()
            return out

    def stop_all_pivots(self) -> dict:
        with self._lock:
            out = self.pivots.stop_all()
            self._refresh()
            return out

    def close(self) -> None:
        self.pivots.close()
        for tunnel in self.tunnels.values():
            tunnel.stop()


class _PivotListenerBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    listen_addr: str = Field(min_length=1, max_length=64)   # on the jump host, inside the pivot's CIDRs
    listen_port: int = Field(ge=1, le=65535)
    to: str = Field(min_length=3, max_length=64)             # attacker-side service: loopback or control net
    proto: str = Field(default="tcp", pattern=r"^(tcp|udp)$")


class _PivotStartBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # letters, digits, "-" and "_" only: an id becomes a directory name in the gate (run_dir /
    # "pivot-<id>", made world-writable for the proxy's uid), so it can carry no path at all
    pivot_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$")
    agent_addr: str
    cidrs: list[str] = Field(min_length=1, max_length=64)
    listen_port: int = Field(default=DEFAULT_PIVOT_PORT, ge=0, le=65535)  # 0: no listener (the ssh transport dials out)
    lease_ttl_s: float = Field(default=DEFAULT_LEASE_TTL_S, ge=15.0, le=300.0)
    carrier: str | None = None
    transport: str = Field(default="ligolo", pattern=r"^(ligolo|ssh)$")
    via_pivot: str = Field(default="", pattern=r"^(?:[A-Za-z0-9][A-Za-z0-9_-]{2,63})?$")  # a hop past the first: the pivot it rides
    # ... and, for a ligolo agent on such a hop, the fingerprint of the certificate `agent -bind`
    # printed where it started: the proxy takes the agent for that and nothing else
    agent_fingerprint: str = Field(default="", max_length=128)

    @field_validator("agent_fingerprint")
    @classmethod
    def _fingerprint(cls, value: str) -> str:
        value = value.strip().lower().replace(":", "")
        if value and not re.fullmatch(r"[0-9a-f]{64}", value):
            raise ValueError("agent_fingerprint: 64 hex characters, as the agent printed it (colons optional)")
        return value

    @model_validator(mode="after")
    def _port_for_the_transport(self) -> "_PivotStartBody":
        if self.transport == "ligolo":
            if not 1 <= self.listen_port <= 65535:
                raise ValueError(f"listen_port must be 1..65535 for a ligolo pivot, got {self.listen_port}")
            problem = pivot_port_problem(self.listen_port, "listen_port")
            if problem:
                raise ValueError(problem)
        return self


class _PivotStateBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    state: str = Field(pattern=r"^(active|lost)$")


class _PivotRenewBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lease_ttl_s: float = Field(default=DEFAULT_LEASE_TTL_S, ge=15.0, le=300.0)


def create_gate_ctl_app(gate: Gate) -> FastAPI:
    """Mutating pivot API bound strictly to the private core <-> gate Unix domain socket.

    NEVER exposed on loopback or on the control network interface (where runner's NET_RAW
    could sniff or reach it).
    """
    ctl = FastAPI(title="TurboHarness gate control", docs_url=None, redoc_url=None)

    @ctl.get("/info")
    async def info() -> dict:
        return await asyncio.to_thread(gate.pivot_info)

    @ctl.get("/pivots")
    async def list_pivots() -> dict:
        return {"pivots": (await asyncio.to_thread(gate.pivot_info))["pivots"]}

    @ctl.post("/pivots")
    async def start_pivot(body: _PivotStartBody) -> dict:
        try:
            return await asyncio.to_thread(
                gate.start_pivot,
                pivot_id=body.pivot_id,
                agent_addr=body.agent_addr,
                cidrs=body.cidrs,
                listen_port=body.listen_port,
                lease_ttl_s=body.lease_ttl_s,
                carrier=body.carrier,
                transport=body.transport,
                via_pivot=body.via_pivot,
                agent_fingerprint=body.agent_fingerprint,
            )
        except PivotGateError as exc:
            raise HTTPException(409, str(exc)) from exc

    @ctl.post("/pivots/{pivot_id}/state")
    async def report_state(pivot_id: str, body: _PivotStateBody) -> dict:
        try:
            return await asyncio.to_thread(gate.report_pivot_state, pivot_id, body.state)
        except PivotGateError as exc:
            raise HTTPException(409, str(exc)) from exc

    @ctl.post("/pivots/{pivot_id}/renew")
    async def renew_pivot(pivot_id: str, body: _PivotRenewBody | None = None) -> dict:
        ttl = body.lease_ttl_s if body else DEFAULT_LEASE_TTL_S
        try:
            return await asyncio.to_thread(gate.renew_pivot, pivot_id, ttl)
        except PivotGateError as exc:
            raise HTTPException(404, str(exc)) from exc

    @ctl.delete("/pivots/{pivot_id}")
    async def stop_pivot(pivot_id: str) -> dict:
        return await asyncio.to_thread(gate.stop_pivot, pivot_id)

    @ctl.post("/pivots/{pivot_id}/listeners")
    async def add_listener(pivot_id: str, body: _PivotListenerBody) -> dict:
        try:
            return await asyncio.to_thread(
                gate.pivots.add_listener, pivot_id, listen_addr=body.listen_addr,
                listen_port=body.listen_port, to=body.to, proto=body.proto,
                control_net=gate.control_net,
            )
        except PivotGateError as exc:
            raise HTTPException(409, str(exc)) from exc

    @ctl.delete("/pivots/{pivot_id}/listeners/{listener_id}")
    async def remove_listener(pivot_id: str, listener_id: int) -> dict:
        try:
            return await asyncio.to_thread(gate.pivots.remove_listener, pivot_id, listener_id)
        except PivotGateError as exc:
            raise HTTPException(409, str(exc)) from exc

    @ctl.post("/pivots/stop-all")
    async def stop_all() -> dict:
        return await asyncio.to_thread(gate.stop_all_pivots)

    return ctl


def create_gate_app(settings: Settings | None = None, interval: float = 3.0, gate: Gate | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    gate = gate or Gate(settings)

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI):
        gate.refresh()  # rules first, before anything is served

        async def watch() -> None:
            while True:
                await asyncio.sleep(interval)
                await asyncio.to_thread(gate.refresh)

        task = asyncio.get_running_loop().create_task(watch())
        try:
            yield
        finally:
            task.cancel()
            gate.close()

    app = FastAPI(title="TurboHarness egress gate", lifespan=lifespan, docs_url=None, redoc_url=None)
    app.state.gate = gate

    @app.get("/status")
    async def status() -> dict:
        return await asyncio.to_thread(gate.refresh)

    @app.post("/reload")
    async def reload_gate() -> dict:
        return await asyncio.to_thread(gate.refresh)

    return app
