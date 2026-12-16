"""DNS-rebinding-proof outbound SSRF and redirect guard for AUGUR provider HTTP requests.

Rules:
- Only `http` and `https` schemes are permitted.
- Every A/AAAA record returned by DNS is checked before connecting; IPv4-mapped IPv6
  addresses (`::ffff:a.b.c.d`) are unwrapped to IPv4 before comparison.
- Cloud metadata / link-local / multicast / unspecified ranges AND every caller-supplied
  `denied_cidrs` entry (control net, brain net, active engagement scope CIDRs) are ALWAYS
  refused — even for local providers.
- Non-local providers (`allow_local=False`) additionally refuse loopback, RFC1918 private,
  CGNAT, and IPv6 ULA ranges.
- The outbound request is pinned to the verified resolved IP address while preserving the
  original `Host` header and TLS `sni_hostname` extension, and `follow_redirects=False` is
  enforced so redirects or second DNS lookups cannot bounce API keys to another address.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from .types import NetGuardConfig, NetGuardError

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
Resolver = Callable[[str, int], list[tuple]]

# Ranges that are NEVER legitimate LLM provider endpoints, even for local Ollama/LM Studio.
_ALWAYS_DENIED: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),  # link-local / cloud metadata
    ipaddress.ip_network("198.18.0.0/15"),   # RFC 2544 benchmark / SSH pivot TUN
    ipaddress.ip_network("224.0.0.0/4"),     # multicast
    ipaddress.ip_network("240.0.0.0/4"),     # reserved
    ipaddress.ip_network("::/128"),          # unspecified
    ipaddress.ip_network("64:ff9b::/96"),    # NAT64 well-known prefix
    ipaddress.ip_network("64:ff9b:1::/48"),  # NAT64 local-use prefix
    ipaddress.ip_network("2001::/32"),       # Teredo
    ipaddress.ip_network("2002::/16"),       # 6to4
    ipaddress.ip_network("fe80::/10"),       # IPv6 link-local
    ipaddress.ip_network("fec0::/10"),       # IPv6 deprecated site-local
    ipaddress.ip_network("ff00::/8"),        # IPv6 multicast
    ipaddress.ip_network("::ffff:0:0:0/96"), # IPv4-translated
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS IPv6 IMDS
)

# Private / local ranges denied for remote providers (`allow_local=False`).
_LOCAL_AND_PRIVATE: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),   # CGNAT
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),        # IPv6 ULA
)


def _normalize_ip(raw: str) -> IPAddress:
    # Strip IPv6 zone identifier if present (e.g. fe80::1%eth0)
    clean = raw.split("%", 1)[0].strip()
    addr = ipaddress.ip_address(clean)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _parse_denied_cidrs(cidrs: tuple[str, ...]) -> list[IPNetwork]:
    nets: list[IPNetwork] = []
    for raw in cidrs:
        text = (raw or "").strip()
        if not text:
            continue
        try:
            nets.append(ipaddress.ip_network(text, strict=False))
        except ValueError as exc:
            raise NetGuardError(f"invalid denied_cidrs entry {text!r}: {exc}") from exc
    return nets


def _default_resolver(host: str, port: int) -> list[tuple]:
    return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)


@dataclass(frozen=True)
class PinnedTarget:
    """Verified outbound endpoint pinned to one resolved IP (no second DNS lookup)."""

    original_url: str
    pinned_url: str
    host_header: str
    sni_hostname: str | None
    pinned_ip: str
    scheme: str


def check_and_pin_url(
    url: str,
    config: NetGuardConfig | None = None,
    *,
    resolver: Resolver | None = None,
) -> PinnedTarget:
    """Resolve `url`, validate every returned IP against `config`, and return a pinned target."""
    cfg = config or NetGuardConfig()
    raw = (url or "").strip()
    try:
        parsed = urlsplit(raw)
        explicit_port = parsed.port
    except ValueError as exc:
        raise NetGuardError(f"invalid provider URL: {exc}") from exc
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise NetGuardError(f"provider URL must use http or https, not {scheme!r}")
    port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)
    if not 1 <= port <= 65535:
        raise NetGuardError(f"provider URL port out of range: {port}")
    if parsed.username or parsed.password:
        raise NetGuardError("provider URL must not embed credentials in userinfo")
    hostname = parsed.hostname
    if not hostname:
        raise NetGuardError("provider URL is missing a hostname")

    denied_custom = _parse_denied_cidrs(cfg.denied_cidrs)

    # Direct IP literal or DNS resolution
    resolved_ips: list[IPAddress] = []
    is_ip_literal = False
    try:
        resolved_ips.append(_normalize_ip(hostname))
        is_ip_literal = True
    except ValueError:
        fn = resolver or _default_resolver
        try:
            infos = fn(hostname, port)
        except OSError as exc:
            raise NetGuardError(f"could not resolve provider host {hostname!r}: {exc}") from exc
        seen: set[str] = set()
        for info in infos:
            sockaddr = info[4]
            if not sockaddr:
                continue
            ip = _normalize_ip(str(sockaddr[0]))
            key = str(ip)
            if key not in seen:
                seen.add(key)
                resolved_ips.append(ip)

    if not resolved_ips:
        raise NetGuardError(f"provider host {hostname!r} resolved to no IP addresses")

    # Every single A/AAAA record must pass policy (prevents round-robin SSRF bypasses).
    for ip in resolved_ips:
        for net in _ALWAYS_DENIED:
            if ip.version == net.version and ip in net:
                raise NetGuardError(f"provider host {hostname!r} resolved to forbidden address {ip} ({net})")
        for net in denied_custom:
            if ip.version == net.version and ip in net:
                raise NetGuardError(
                    f"provider host {hostname!r} resolved to denied network address {ip} ({net})"
                )
        if not cfg.allow_local:
            for net in _LOCAL_AND_PRIVATE:
                if ip.version == net.version and ip in net:
                    raise NetGuardError(
                        f"remote provider host {hostname!r} resolved to private/local address {ip} ({net})"
                    )

    chosen = resolved_ips[0]
    ip_host = f"[{chosen}]" if chosen.version == 6 else str(chosen)
    default_port = 443 if scheme == "https" else 80
    pinned_netloc = f"{ip_host}:{port}" if port != default_port else ip_host
    orig_host_fmt = f"[{hostname}]" if ":" in hostname else hostname
    host_header = f"{orig_host_fmt}:{port}" if port != default_port else orig_host_fmt
    pinned_url = urlunsplit((scheme, pinned_netloc, parsed.path or "", parsed.query, ""))

    return PinnedTarget(
        original_url=raw,
        pinned_url=pinned_url,
        host_header=host_header,
        sni_hostname=None if (scheme != "https" or is_ip_literal) else hostname,
        pinned_ip=str(chosen),
        scheme=scheme,
    )
