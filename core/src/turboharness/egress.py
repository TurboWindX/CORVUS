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
- Hops do not take each other's routes. The routes of a WireGuard hop that carries
  another weigh more (a metric) the further it is from the last hop, so the last
  hop's win while it is up and the others are still there when it goes. A later
  hop's endpoint gets a host route through the hop before it, checked first: a hop
  whose endpoint the hop before it does not carry is refused with that reason,
  since the rules would drop its handshake and it would only ever say "connecting".
  Hops come down in the reverse of the order they came up in, and a hop that
  changed takes the hops it carries down with it.

Name lookups
- Left alone unless the engagement names resolvers (`egress.dns`: up to three
  addresses, or `profile` for the DNS = line of the last hop's WireGuard profile).
  The namespace then asks those and nothing else: no resolver of the host, no
  fallback. A resolver is asked only if it is in scope, is not on the control
  network, and is routed through the selected adapter.
- The resolver file (/etc/resolv.conf: one file for the gate, the runner and the
  pivot-ssh service, since they share this namespace) is the gate's while the
  engagement names resolvers. It lists the ones that can be asked now, or none.
  What it held before is kept, and written back when the engagement stops naming
  resolvers or the gate ends.
- The rules hold the same thing below the tools. On the selected adapter, port 53
  goes to the engagement's resolvers and to in-scope addresses (a scan of a
  target's own port 53 is a scan, not a lookup) and is dropped, and counted, to
  every other address. Nothing in the namespace answers on loopback port 53. The
  resolvers from before are dropped by address while the engagement's are in use;
  while they are not (the tunnel is down), the gate alone still asks them, by
  itself and not through the file, for the address of the first VPN. That works
  for Docker's resolver, which is reached on another port by the time the rules
  see the packet. A resolver that really listens on loopback port 53 is shut with
  the rest: with one of those, put the first VPN's address in its profile.
- Resolvers an OpenVPN server pushes are not read; name them in `egress.dns`.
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
import struct
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass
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
from .policy.scope import ActionClass, EgressConfig, Hop, ScopeEngine, Tier, load_scope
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


@dataclass(frozen=True)
class DnsRule:
    """What the rules do about name lookups while the engagement names its own resolvers.

    allowed: where port 53 may go on the egress adapter: the engagement's resolvers and the
    in-scope networks.
    closed: the resolvers the namespace had before, dropped by address for every process while
    the engagement's resolvers are active.
    closed_for_non_gate: the resolvers the namespace had before, dropped by address for every
    non-gate group (`meta skgid != 0`, i.e., `runner`, `pivot-ssh`, `ligolo-proxy`) while the
    engagement's resolvers are held but temporarily unavailable (tunnel down, off-route, or
    unreadable scope) — letting `gate` (gid 0) resolve a VPN remote hostname without reopening
    `127.0.0.11` to `runner`.
    """

    allowed: tuple[str, ...] = ()
    closed: tuple[str, ...] = ()
    closed_for_non_gate: tuple[str, ...] = ()


def _lookups_through(iface: str, allowed: tuple[str, ...]) -> list[str]:
    """Port 53 on the egress adapter: to the addresses in `allowed`, and dropped (and counted) to
    every other. With nothing allowed in a family, port 53 of that family is dropped whole.

    The tunnel processes are not held by these lines: a pivot's own connection may be to port 53
    of its jump host (a port firewalls pass), and what those processes may reach is decided by
    their own lines, which come next."""
    nets = [ipaddress.ip_network(item, strict=False) for item in allowed]
    others = _set([str(uid) for uid in sorted((SSH_PROXY_UID, PROXY_UID))])
    head = f'    oifname "{_ifname(iface)}" meta skuid != {others}'
    out: list[str] = []
    for version, family in ((4, "ip"), (6, "ip6")):
        # merged: a set with one network inside another is refused by nft
        mine = [str(net) for net in ipaddress.collapse_addresses(net for net in nets if net.version == version)]
        where = f"{family} daddr != {_set(mine)}" if mine else f"meta nfproto ipv{version}"
        for proto in ("udp", "tcp"):
            out.append(f"{head} {where} {proto} dport 53 counter name blocked drop")
    return out


def ruleset(
    interface: str | None,
    control_net: str | None,
    source_net: str | None = None,
    carriers: list[tuple[str | None, str, int, str]] | tuple = (),
    tunnels: list[str] | tuple = (),
    pivots: list[PivotRuleSpec] | tuple[PivotRuleSpec, ...] = (),
    *,
    dns: DnsRule | None = None,
) -> str:
    """The whole table, replaced in one transaction.

    source_net: when the adapter was chosen by its network, packets must also carry a
    source address from that network, so another adapter that later takes over the
    same interface name gets nothing through.
    carriers: (adapter or None, address, port, proto) for each VPN server a hop dials.
    None means the plain network: any adapter that is not one of the tunnels.
    pivots: governed pivot TUN rules (output locked to approved destination CIDRs, input
    locked to carrier + agent_addr -> listen_port, dropping all other peers on that port).
    dns: set while the engagement names its own resolvers (see DnsRule); None leaves name
    lookups as they are.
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
    if dns is not None:
        # Name lookups, while the engagement names its own resolvers. Nothing on this machine
        # answers them (a resolver file with no entry means "ask 127.0.0.1"), and the resolvers
        # from before are closed by address: Docker's is reached on a port that is no longer 53
        # by the time the packet gets here. Both BEFORE the line that takes loopback for everyone.
        for address in sorted(dns.closed):
            ip = ipaddress.ip_address(address)
            lines.append(f'    oifname "lo" {"ip" if ip.version == 4 else "ip6"} daddr {ip} counter name blocked drop')
        for address in sorted(set(dns.closed_for_non_gate) - set(dns.closed)):
            ip = ipaddress.ip_address(address)
            lines.append(
                f'    oifname "lo" meta skgid != 0 {"ip" if ip.version == 4 else "ip6"} daddr {ip} counter name blocked drop'
            )
        lines += [f'    oifname "lo" {proto} dport 53 counter name blocked drop' for proto in ("udp", "tcp")]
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
        if dns is not None:  # ... and before those, where a name lookup may go at all
            lines += _lookups_through(interface, dns.allowed)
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
    # Two routes for one network are one route and a spare: the kernel takes the one that weighs
    # least (the metric) and looks at the other only when that one is gone. The hops of a VPN chain
    # leave such spares under the last hop's routes, and they decide nothing while it is up.
    lightest: dict = {}
    for route in routes:
        dst = route.get("dst")
        try:
            if dst == "default":
                family = route.get("family")
                gw = str(route.get("gateway") or "")
                is_v6 = family == 6 or (family is None and ":" in gw)
                net = ipaddress.ip_network("::/0" if is_v6 else "0.0.0.0/0", strict=False)
            else:
                net = ipaddress.ip_network(str(dst), strict=False)
            weight = int(route.get("metric") or 0)
        except (TypeError, ValueError):
            continue
        if net not in lightest or weight < lightest[net][0]:
            lightest[net] = (weight, route.get("dev"), route.get("type", "unicast"))
    table = [(net, dev, kind) for net, (_, dev, kind) in lightest.items()]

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
# Directives an OpenVPN client profile may carry into `gate` (which runs as root with NET_ADMIN).
# Everything else -- including scripts, plugins, management sockets, proxies, file writers, and
# obfuscated forms like `--plugin` or `"plugin"` -- is stripped by default rather than relying on
# a blocklist. Inline certificate/key blocks are restricted to `_OVPN_INLINE_TAGS`.
_OVPN_ALLOWED = {
    "client", "tls-client", "nobind", "persist-key", "resolv-retry",
    "remote-cert-tls", "remote-cert-ku", "remote-cert-eku", "verify-x509-name", "x509-username-field",
    "cipher", "data-ciphers", "data-ciphers-fallback", "ncp-ciphers", "auth", "key-direction",
    "tls-version-min", "tls-version-max", "tls-cipher", "tls-ciphersuites", "peer-fingerprint",
    "comp-lzo", "compress", "allow-compression", "tun-mtu", "link-mtu", "mssfix", "fragment",
    "keepalive", "ping", "ping-restart", "ping-exit", "ping-timer-rem", "reneg-sec",
    "hand-window", "server-poll-timeout", "connect-timeout", "mute", "mute-replay-warnings", "verb",
    "float", "explicit-exit-notify", "route", "route-nopull", "route-metric", "route-delay",
    "redirect-gateway", "pull", "pull-filter", "dhcp-option", "ignore-unknown-option",
    "sndbuf", "rcvbuf", "fast-io", "inactive", "topology", "ifconfig", "ifconfig-ipv6", "route-ipv6",
}
_OVPN_INLINE_TAGS = {
    "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "dh", "extra-certs",
    "crl-verify", "secret", "peer-fingerprint",
}
_OVPN_HANDLED = {"remote", "proto", "port", "rport", "dev", "dev-type"}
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
        drop_block: str | None = None
        local = None  # [port, proto] inside a <connection> block
        for raw in text.replace("\r", "").split("\n"):
            line = raw.strip()
            tag = _TAG.match(line)
            if drop_block:
                if tag and tag.group(1) and tag.group(2).lower() == drop_block:
                    drop_block = None
                continue
            if block and block != "connection":  # inline certificate or key: data, kept verbatim
                self.kept.append(raw)
                if tag and tag.group(1) and tag.group(2).lower() == block:
                    block = None
                continue
            if tag:
                tag_name = tag.group(2).lower()
                if tag_name == "connection":
                    block, local = (None, None) if tag.group(1) else ("connection", [None, None])
                    continue
                if tag_name not in _OVPN_INLINE_TAGS:
                    if not tag.group(1):
                        drop_block = tag_name
                        self.removed.append(f"<{tag_name}>")
                    continue
                if not tag.group(1):
                    block = tag_name
                self.kept.append(raw)
                continue
            if not line or line.startswith(("#", ";")):
                continue
            words = line.split()
            raw_name = words[0]
            # OpenVPN accepts `--directive` and quoted directive names; strip both to classify
            # and never pass a leading-dash or quoted/escaped directive through verbatim.
            obfuscated = (
                raw_name.startswith("-")
                or any(ch in raw_name for ch in ("'", '"', "\\"))
            )
            name = raw_name.strip("\"'").lstrip("-").lower()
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
            if obfuscated or name not in _OVPN_ALLOWED:
                if name not in _OVPN_HANDLED:
                    self.removed.append(name or raw_name)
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


# -- name lookups ------------------------------------------------------------

RESOLV_MARK = "# written by the TurboHarness gate"
_DOCKER_RESOLVER = "127.0.0.11"


def _dns_question(name: str, ident: int) -> bytes:
    """One question for the IPv4 addresses of `name`, recursion asked for."""
    try:
        labels = [label.encode("ascii") for label in name.rstrip(".").split(".")]
    except UnicodeError as exc:
        raise OSError("not a name a resolver can be asked for") from exc
    if any(not 0 < len(label) < 64 for label in labels) or sum(len(label) + 1 for label in labels) > 254:
        raise OSError("not a name a resolver can be asked for")
    asked = b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"
    return struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + asked + struct.pack("!HH", 1, 1)


def _dns_answer(reply: bytes, ident: int) -> tuple[list[str], bool]:
    """(the IPv4 addresses in a reply, whether the reply was cut short). OSError for anything
    that is not an answer to the question with that number."""
    try:
        got, flags, questions, answers = struct.unpack("!HHHH", reply[:8])
        if got != ident or not flags & 0x8000:
            raise OSError("the resolver's reply is not an answer to the question")
        if flags & 0x000F:
            raise OSError(f"the resolver answered with error code {flags & 0x000F}")
        if flags & 0x0200:
            return [], True
        at = 12

        def past_name(at: int) -> int:
            while True:
                length = reply[at]
                if length & 0xC0:  # a pointer to an earlier name ends this one
                    return at + 2
                at += 1 + length
                if not length:
                    return at

        for _ in range(questions):
            at = past_name(at) + 4
        found: list[str] = []
        for _ in range(answers):
            at = past_name(at)
            kind, family, _, size = struct.unpack("!HHIH", reply[at:at + 10])
            at += 10
            if kind == 1 and family == 1 and size == 4:
                found.append(str(ipaddress.IPv4Address(reply[at:at + 4])))
            at += size
    except (IndexError, struct.error, ValueError) as exc:
        raise OSError("the resolver's reply cannot be read") from exc
    return found, False


def _dns_exchange(server: str, question: bytes, timeout: float, tcp: bool) -> bytes:
    kind = socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM
    with socket.socket(socket.AF_INET6 if ":" in server else socket.AF_INET, kind) as sock:
        sock.settimeout(timeout)
        sock.connect((server, 53))  # for a datagram socket: replies from that address only
        if not tcp:
            sock.send(question)
            return sock.recv(4096)
        sock.sendall(struct.pack("!H", len(question)) + question)
        data = b""
        while len(data) < 2 or len(data) < 2 + struct.unpack("!H", data[:2])[0]:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        return data[2:]


def ask_resolvers(name: str, servers: list[str], timeout: float = 2.0) -> list[str]:
    """IPv4 addresses of `name`, asked of `servers` in turn by the gate itself, without the
    resolver file. Raises OSError with the reason when none of them gives one."""
    if not servers:
        raise OSError("no resolver is known from before the gate took the resolver file")
    problem = OSError("no resolver answered")
    for server in servers:
        ident = secrets.randbelow(65536)
        question = _dns_question(name, ident)
        try:
            found, cut = _dns_answer(_dns_exchange(server, question, timeout, tcp=False), ident)
            if cut:  # too long for one datagram: the same question over TCP
                found, _ = _dns_answer(_dns_exchange(server, question, timeout, tcp=True), ident)
        except OSError as exc:
            problem = exc
            continue
        if found:
            return sorted(set(found))
        problem = OSError("the resolver knows no address for it")
    raise problem


class Resolver:
    """The namespace's resolver file, while the engagement names its own resolvers.

    The file is written in place, never replaced: in a container it is a file mounted from the
    host, and it is the one the runner and the pivot-ssh service read too. Every file the gate
    writes starts with RESOLV_MARK; a file that does not is someone else's (Docker's, as a rule)
    and is what the gate puts back. That text is also kept on disk, so a gate that starts again
    over its own file still knows what to put back.
    """

    def __init__(self, path: Path, keep: Path) -> None:
        self.path = path
        self.keep = keep  # the file as it was, for a gate that starts again
        self.before: str | None = None

    def _read(self) -> str | None:
        try:
            return self.path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def _write(self, text: str) -> str:
        try:
            self.path.write_text(text, encoding="utf-8", newline="\n")
        except OSError as exc:
            return f"could not write {self.path}: {exc}"
        return "" if self._read() == text else f"{self.path} did not take what the gate wrote"

    def _recall(self) -> None:
        if self.before is None:
            with contextlib.suppress(OSError):
                kept = self.keep.read_text(encoding="utf-8", errors="replace")
                if not kept.startswith(RESOLV_MARK):
                    self.before = kept

    def held(self) -> bool:
        """Is the file the gate's now?"""
        return (self._read() or "").startswith(RESOLV_MARK)

    def hold(self, servers: list[str], adapter: str) -> str:
        """Make the file name `servers` and nothing else; with none, no resolver at all. Returns
        the problem, if any."""
        if servers:
            lines = [f"{RESOLV_MARK}: the engagement's resolvers, asked through {adapter} and no other way"]
            lines += [f"nameserver {server}" for server in servers]
            lines.append("options timeout:2 attempts:2")
        else:
            lines = [
                f"{RESOLV_MARK}: the engagement's resolvers cannot be asked now, so no name is looked up",
                "options timeout:1 attempts:1",
            ]
        wanted = "\n".join(lines) + "\n"
        now = self._read()
        if now is None:
            return f"cannot read {self.path}"
        if now == wanted:
            return ""
        if now.startswith(RESOLV_MARK):
            self._recall()
        else:  # someone else's file, or theirs again after they rewrote it: that is what goes back
            self.before = now
            with contextlib.suppress(OSError):
                self.keep.parent.mkdir(parents=True, exist_ok=True)
                self.keep.write_text(now, encoding="utf-8", newline="\n")
        return self._write(wanted)

    def release(self) -> str:
        """Put the file back as it was before the gate wrote to it. Returns the problem, if any."""
        now = self._read()
        if now is None:
            # A missing mount is not proof that Docker restored the file. Keep
            # any saved original for retry. With no original there is nothing to release.
            self._recall()
            return f"cannot read {self.path}" if self.before is not None else ""
        if not now.startswith(RESOLV_MARK):
            self.before = None
            with contextlib.suppress(OSError):
                self.keep.unlink(missing_ok=True)
            return ""
        self._recall()
        if self.before is None:
            # nothing to put back: the file stays the gate's and names no resolver
            return self.hold([], "") or (
                f"what {self.path} held before the gate wrote to it is not known, so it names no resolver; "
                "start the gate's container again to get it back"
            )
        problem = self._write(self.before)
        if not problem:
            self.before = None
            with contextlib.suppress(OSError):
                self.keep.unlink(missing_ok=True)
        return problem

    def servers_before(self) -> list[str]:
        """The resolvers the file named before the gate wrote to it."""
        self._recall()
        out: list[str] = []
        for line in (self.before or "").splitlines():
            words = line.split()
            if len(words) >= 2 and words[0] == "nameserver":
                with contextlib.suppress(ValueError):
                    out.append(str(ipaddress.ip_address(words[1].split("%", 1)[0])))
        return out

    def protected_loopbacks(self) -> tuple[str, ...]:
        """Deny Docker's resolver even when the original file or its backup is lost.

        This fallback is only for blocking. Never bootstrap DNS from an assumed address.
        """
        addresses = {s for s in self.servers_before() if ipaddress.ip_address(s).is_loopback}
        addresses.add(_DOCKER_RESOLVER)
        return tuple(sorted(addresses))

    def lookup(self, name: str) -> list[str]:
        """For the gate's own question (where is the first VPN?): asked of the resolvers from
        before, since the file now names the engagement's or none."""
        return ask_resolvers(name, self.servers_before())

    def refuse(self, name: str) -> list[str]:
        """The same question while the rules drop the resolvers from before: not sent, since it
        would only wait for an answer that cannot come. The rules open on the round the
        engagement's resolvers go out of use, and the question is asked on the one after."""
        raise OSError("the resolvers from before are closed while the engagement's are in use; asked again shortly")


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
        self.carrier: Tunnel | None = None  # the hop this one is dialled through; None for the first
        self.rank = 0  # how many hops are dialled after this one

    def carries(self, address) -> bool:
        """Does this hop's own profile say it takes packets for `address`? An OpenVPN profile does
        not say (its server pushes the routes), so for one the routing table is the only answer."""
        return False

    def resolvers(self) -> list[str]:
        """The resolvers this hop's profile names. An OpenVPN profile names none the gate reads."""
        return []

    def _inside(self, relative: str) -> Path:
        path = (self.engagement_dir / relative).resolve()
        if not path.is_relative_to(self.engagement_dir.resolve()):
            raise ValueError(f"{relative} is outside the engagement folder")
        return path

    def prepare(self, may_look_up: bool, lookup=None) -> None:
        """Read the profile and work out where this hop connects to. Sets problem on failure.
        lookup: how a name is turned into addresses, when not through the resolver file."""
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
            self.remotes, self.problem = resolve_remotes(
                profile.remotes, may_look_up, profile.random_hostname, lookup=lookup
            )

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
# and the resolver are the gate's business. The addresses on a DNS = line are read and kept
# aside: they are asked only when the engagement file says so (egress.dns: profile), and then
# only under the checks every resolver gets.
WG_OVERHEAD = 80  # bytes WireGuard adds to a packet, at most (IPv6 outside)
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
        self.dns: list[str] = []  # addresses on the DNS = line (a search domain there is not one)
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
                if section == "interface" and key == "dns":
                    for item in filter(None, (part.strip() for part in value.split(","))):
                        with contextlib.suppress(ValueError):
                            address = str(ipaddress.ip_address(item))
                            if address not in self.dns:
                                self.dns.append(address)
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
        self._profile: WireGuardProfile | None = None

    def carries(self, address) -> bool:
        allowed = self._profile.allowed if self._profile else []
        return any(address.version == net.version and address in net for net in allowed)

    def resolvers(self) -> list[str]:
        return list(self._profile.dns) if self._profile else []

    def prepare(self, may_look_up: bool, lookup=None) -> None:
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
        remotes, self.problem = resolve_remotes(self._profile.remotes, may_look_up, lookup=lookup)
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
        carrier = self.carrier
        mtu = profile.mtu
        if mtu is None and carrier is not None:
            # A tunnel inside a tunnel: its packets must fit the one that carries it with room for
            # what WireGuard adds, or every full one is cut in two on the way.
            links = _json(_run("ip", "-j", "link", "show", "dev", carrier.hop.adapter)[1])
            outer = links[0].get("mtu") if links and isinstance(links[0], dict) else None
            if isinstance(outer, int) and outer >= 576:
                mtu = max(outer - WG_OVERHEAD, 1280)
                self.log.append(f"[gate] MTU {mtu}: {carrier.hop.adapter} carries this tunnel and takes {outer}")
        if mtu and (error := step("ip", "link", "set", adapter, "mtu", str(mtu))):
            return f"could not set the MTU of {adapter}: {error}"
        for address in profile.addresses:
            if error := step("ip", "addr", "add", str(address), "dev", adapter):
                return f"could not give {adapter} the address {address}: {error}"
        target = ipaddress.ip_address(ip)
        pinned = f"{ip}/{target.max_prefixlen}"
        if carrier is not None:
            # A later hop: its endpoint is reached through the hop before it and no other way (the
            # rules pass its handshake nowhere else). So that is where the host route goes, whatever
            # this tunnel's own routes or anyone else's cover; and a hop before that does not carry
            # the address is said here, not left to show as a hop that never connects.
            through = carrier.hop.adapter
            found = _json(_run("ip", "-j", "route", "get", ip)[1])
            path = found[0] if found and isinstance(found[0], dict) else {}
            via: list[str] = []
            if path.get("dev") == through:
                via = ["via", str(path["gateway"])] if path.get("gateway") else []
            elif not carrier.carries(target):
                return (
                    f"the endpoint {ip} is not reached through {through}, the VPN before this one "
                    f"('{carrier.hop.name}'): that VPN must carry the address (its AllowedIPs, or a route its server pushes)"
                )
            if error := step("ip", "route", "replace", pinned, *via, "dev", through):
                return f"could not pin the route to the endpoint {ip} through {through}: {error}"
            self._pinned = pinned
        elif any(target in net for net in profile.allowed if net.version == target.version):
            # The first hop: the endpoint stays on the path it has now, whatever the tunnel's own routes cover.
            found = _json(_run("ip", "-j", "route", "get", ip)[1])
            path = found[0] if found else {}
            if not path.get("dev"):
                return f"no route to the endpoint {ip}"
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
        # A hop that carries others keeps its routes under theirs: heavier the further it is from
        # the last hop, so `replace` (which matches the metric too) never takes another hop's route
        # away and the last hop's win for as long as it is up. The last hop's are plain.
        weight = ["metric", str(10 * self.rank)] if self.rank else []
        for net in profile.allowed:
            # "everything" goes in as two halves: they win over the default route without removing it
            for part in net.subnets() if net.prefixlen == 0 else [net]:
                if any(part.version == mine.version and part.subnet_of(mine) for mine in own):
                    self.log.append(f"[gate] {part} not routed into {adapter}: this machine sits on that network")
                    continue
                if str(part) == self._pinned:
                    # the peer's own address, listed by itself: this route would take the place of
                    # the host route above and send the tunnel's packets into the tunnel
                    self.log.append(f"[gate] {part} not routed into {adapter}: it is the endpoint")
                    continue
                if error := step("ip", "route", "replace", str(part), "dev", adapter, *weight):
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


_OUTPUT_DROP_RE = re.compile(r"chain\s+output\s*\{[^{}]*policy\s+drop\s*;", re.DOTALL)
_FORWARD_DROP_RE = re.compile(r"chain\s+forward\s*\{[^{}]*policy\s+drop\s*;", re.DOTALL)


def _in_place(listing: str, wanted: str) -> bool:
    """Does the table the kernel holds look like the one the gate last loaded? A table is loaded
    whole or not at all, so this is not a comparison line by line: both chain output and chain
    forward hold policy drop, and so is every adapter the rules name (each hop of a chain, each
    pivot). A table that fails this is one somebody else emptied or rewrote, and it is loaded again."""
    return (
        bool(_OUTPUT_DROP_RE.search(listing))
        and bool(_FORWARD_DROP_RE.search(listing))
        and all(f'"{name}"' in listing for name in set(re.findall(r'"([^"]+)"', wanted)))
    )


class Gate:
    """Installs the ruleset, runs the VPN hops, and keeps both matching the active engagement file."""

    def __init__(
        self, settings: Settings, run_dir: Path = Path("/run/th-gate"), resolv_conf: Path = Path("/etc/resolv.conf")
    ) -> None:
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
        self.resolver = Resolver(resolv_conf, run_dir / "resolv.conf.before")
        self._host_resolvers_closed = False  # the rules now installed drop the resolvers from before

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
        # What a hop is includes every hop before it: it is dialled through them, so when one of
        # them changes (or the order does) it is not the same tunnel any more and starts over.
        wanted: dict[str, tuple] = {}
        rides: tuple = ()
        for hop in chain:
            rides = (*rides, self._hop_signature(hop, self.engagement_dir))
            wanted[hop.name] = rides
        # self.tunnels is kept in the order the hops are dialled in; they come down last first
        for name, tunnel in reversed(list(self.tunnels.items())):
            if self._tunnel_sig.get(name) != wanted.get(name):
                tunnel.stop()
                del self.tunnels[name]
                self._tunnel_sig.pop(name, None)
        kept, self.tunnels = self.tunnels, {}
        for hop in chain:
            tunnel = kept.get(hop.name)
            if tunnel is None:
                kind = WireGuardTunnel if hop.type == "wireguard" else Tunnel
                tunnel = kind(hop, self.engagement_dir, self.run_dir)
                self._tunnel_sig[hop.name] = wanted[hop.name]
            self.tunnels[hop.name] = tunnel

    def _lookups(
        self, egress: EgressConfig, scope: ScopeEngine | None, order: list[Tunnel], interface: str | None
    ) -> tuple[DnsRule | None, dict]:
        """Which resolvers the namespace asks now: writes the resolver file to match and returns
        what the rules must do about port 53, with the account of it for the operator.

        interface: the egress adapter when it may be used, else None. Never a reason for nothing
        to leave: an engagement whose resolvers cannot be asked still works by address."""
        state: dict = {"servers": [], "applied": False, "source": "", "problem": "", "left_out": []}
        if scope is None:  # Unknown policy must also fail closed on the first refresh.
            state["problem"] = self.resolver.hold([], "") or "the scope file cannot be read, so no name is looked up"
            return DnsRule(closed_for_non_gate=self.resolver.protected_loopbacks()), state
        if not egress.dns:
            state["problem"] = self.resolver.release()
            if state["problem"]:
                return DnsRule(closed_for_non_gate=self.resolver.protected_loopbacks()), state
            return None, state
        if egress.dns == ["profile"]:
            last = order[-1]
            candidates = last.resolvers()
            state["source"] = f"the profile of '{last.hop.name}' (DNS =)"
        else:
            candidates, state["source"] = list(egress.dns), "scope.yaml (egress.dns)"
        left_out: list[str] = [f"{address}: three resolvers at most" for address in candidates[3:]]
        control = ipaddress.ip_network(self.control_net, strict=False) if self.control_net else None
        approved: list[str] = []
        for address in candidates[:3]:
            ip = ipaddress.ip_address(address)
            if control is not None and ip.version == control.version and ip in control:
                left_out.append(f"{address}: on the control network")
            elif scope.evaluate(address, ActionClass.passive).tier is not Tier.in_scope:
                left_out.append(f"{address}: not in scope (in_scope), so no name is sent to it")
            else:
                approved.append(address)
        usable: list[str] = []
        if interface and approved:
            v4_routes = [{**r, "family": 4} for r in _json(_run("ip", "-j", "route", "show")[1]) if isinstance(r, dict)]
            v6_routes = [{**r, "family": 6} for r in _json(_run("ip", "-j", "-6", "route", "show")[1]) if isinstance(r, dict)]
            routes = v4_routes + v6_routes
            for address in approved:
                wrong = route_problems([address], routes, interface)
                if wrong:
                    left_out.append(wrong[0])
                else:
                    usable.append(address)
        problem = self.resolver.hold(usable, interface or "")
        if problem:
            usable = []
        elif not interface:
            problem = "the egress adapter is not up, so no name is looked up"
        elif not candidates:
            problem = f"{state['source']} names no resolver address"
        elif not approved:
            problem = "no resolver may be asked"
        elif not usable:
            problem = f"no resolver is routed through {interface}"
        state.update(servers=usable, applied=bool(usable), problem=problem, left_out=left_out)
        loopback_before = self.resolver.protected_loopbacks()
        closed = loopback_before if usable else ()
        closed_for_non_gate = () if usable else loopback_before
        return DnsRule(
            allowed=(*scope.config.in_scope.cidrs, *approved),
            closed=closed,
            closed_for_non_gate=closed_for_non_gate,
        ), state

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
        # While the resolver file is the gate's it names the engagement's resolvers or none, and
        # neither is to be asked where the first VPN is: the gate asks the resolvers from before
        # itself. While the rules drop those too, the question waits for the round that opens them.
        lookup = None
        if self.resolver.held():
            lookup = self.resolver.refuse if self._host_resolvers_closed else self.resolver.lookup
        for index, tunnel in enumerate(order):
            tunnel.carrier = previous
            tunnel.rank = len(order) - 1 - index
            if not tunnel.alive() and (index == 0 or (previous is not None and ready(previous))):
                tunnel.prepare(may_look_up=index == 0, lookup=lookup)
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
            elif carried and ready(tunnel):
                state = "connected"
            elif not carried:  # also a hop that still answers while the one before it is down: it is on its way down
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
                # a DNS = line the engagement file asked for (egress.dns: profile) is not left out
                "removed_from_profile": sorted(
                    set(tunnel.removed)
                    - ({"DNS"} if egress.dns == ["profile"] and tunnel is order[-1] and tunnel.resolvers() else set())
                ),
                "restarts": tunnel.restarts,
                "log": list(tunnel.log)[-6:],
                **describe(tunnel.hop.adapter),
            })
            carried = carried and ready(tunnel)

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

        # The resolver file before the rules: a name asked in between goes to a resolver the
        # engagement named or to none, under either set of rules.
        dns_rule, dns_state = self._lookups(egress, scope_engine, order, allowed)

        wanted = ruleset(
            allowed, self.control_net, by_network, carriers, [t.hop.adapter for t in order], pivot_specs, dns=dns_rule
        )
        code, listing, _ = _run("nft", "list", "table", "inet", TABLE)
        signature = (wanted, tuple(t.connected for t in order), tuple(dns_state["servers"]))
        if signature != self._signature:
            self._generation += 1
            self._signature = signature
        if wanted != self._applied or code != 0 or not _in_place(listing, wanted):
            self._blocked_before += _blocked_now()  # replacing the table resets its counter
            code, _, error = _run("nft", "-f", "-", stdin=wanted)
            if code != 0:
                self._applied = None
                for tunnel in reversed(order):  # no rules, no VPNs: the last hop first
                    tunnel.stop()
                self.pivots.stop_all()
                if self.resolver.held():  # ... and no resolver
                    self.resolver.hold([], "")
                self.state = {
                    "locked": False, "selected": selected, "interface": interface, "generation": self._generation,
                    "problem": f"could not install the firewall rules: {error.strip()[:300]}",
                }
                return self.state
            self._applied = wanted
        self._host_resolvers_closed = bool(dns_rule and dns_rule.closed)

        # Rules first, then the VPNs. A hop that is overdue, or whose carrier is not up, comes down,
        # and so does every hop it carries: the last one first, so none is left dialling through a
        # tunnel that is already gone.
        ending: list[Tunnel] = []
        carried = True
        for tunnel in order:
            if tunnel.overdue() or (tunnel.alive() and not carried):
                ending.append(tunnel)
            carried = ready(tunnel) and tunnel not in ending
        for tunnel in reversed(ending):
            tunnel.stop()
            tunnel.restarts += 1
        # ... and each one starts only when the hop that carries it is up.
        previous = None
        for tunnel in order:
            carried = previous is None or ready(previous)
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
            "dns": dns_state,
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
        for tunnel in reversed(list(self.tunnels.values())):  # the last hop first
            tunnel.stop()
        self.resolver.release()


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
