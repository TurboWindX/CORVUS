"""Scope policy engine.

One question, answered outside the model: may this action class be used against
this target right now?  The answer is allow / ask / deny plus the rule that fired.

Targets fall into tiers (in scope, auth dependency, third-party infrastructure,
excluded, unknown) and every tool declares an action class.  A matrix of
tier x action class gives the verdict.  Exclusions, the engagement time window
and the kill switch override everything else.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path

import yaml
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def _subnet_of(child: IPNetwork, parent: IPNetwork) -> bool:
    if isinstance(child, ipaddress.IPv4Network):
        return isinstance(parent, ipaddress.IPv4Network) and child.subnet_of(parent)
    return isinstance(parent, ipaddress.IPv6Network) and child.subnet_of(parent)

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?"
    r"(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$"
)
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class ActionClass(str, Enum):
    passive = "passive"  # lookups that send nothing unusual to the target
    auth_traverse = "auth_traverse"  # normal login with issued credentials
    active_safe = "active_safe"  # scanning / enumeration, no state change
    intrusive = "intrusive"  # exploitation, credential attacks, state change
    destructive = "destructive"  # may break or erase things


class EngagementKind(str, Enum):
    """What is at stake. Decides how much autonomy can be switched on."""

    client = "client"  # someone else's production network (the default)
    lab = "lab"  # your own range
    ctf = "ctf"  # a competition or training target


class Tier(str, Enum):
    excluded = "excluded"
    in_scope = "in_scope"
    auth_dependency = "auth_dependency"
    third_party_infra = "third_party_infra"
    unknown = "unknown"


class Verdict(str, Enum):
    allow = "allow"
    ask = "ask"
    deny = "deny"


_SEVERITY = {Verdict.allow: 0, Verdict.ask: 1, Verdict.deny: 2}

# When two tiers match a target equally specifically, the more restrictive wins.
_RESTRICTIVE_FIRST = [Tier.third_party_infra, Tier.auth_dependency, Tier.in_scope]

A, K, D = Verdict.allow, Verdict.ask, Verdict.deny
DEFAULT_MATRIX: dict[Tier, dict[ActionClass, Verdict]] = {
    Tier.in_scope: {
        ActionClass.passive: A,
        ActionClass.auth_traverse: A,
        ActionClass.active_safe: A,
        ActionClass.intrusive: K,
        ActionClass.destructive: D,
    },
    Tier.auth_dependency: {
        ActionClass.passive: A,
        ActionClass.auth_traverse: A,
        ActionClass.active_safe: D,
        ActionClass.intrusive: D,
        ActionClass.destructive: D,
    },
    Tier.third_party_infra: {
        ActionClass.passive: A,
        ActionClass.auth_traverse: D,
        ActionClass.active_safe: D,
        ActionClass.intrusive: D,
        ActionClass.destructive: D,
    },
    Tier.unknown: {
        ActionClass.passive: A,
        ActionClass.auth_traverse: K,
        ActionClass.active_safe: K,
        ActionClass.intrusive: D,
        ActionClass.destructive: D,
    },
    Tier.excluded: {a: D for a in ActionClass},
}


_IPV4_MAPPED = ipaddress.IPv6Network("::ffff:0:0/96")


def _canonical_net(net: IPNetwork) -> IPNetwork:
    """Canonicalize IPv4-mapped IPv6 networks (::ffff:0:0/96) to IPv4 so they cannot bypass IPv4 rules."""
    if isinstance(net, ipaddress.IPv6Network) and net.subnet_of(_IPV4_MAPPED):
        v4 = net.network_address.ipv4_mapped
        assert v4 is not None
        return ipaddress.IPv4Network((v4, net.prefixlen - 96), strict=False)
    return net


def parse_target(value: str) -> IPNetwork | str:
    """Return an IP network for addresses / CIDRs, or a normalized hostname."""
    text = value.strip().lower().rstrip(".")
    try:
        return _canonical_net(ipaddress.ip_network(text, strict=False))
    except ValueError:
        pass
    # A name whose last label starts with a digit is a mistyped address or an
    # address range ("10.0.0.1-50"), not a hostname.
    if _HOSTNAME_RE.match(text) and not text.rsplit(".", 1)[-1][0].isdigit():
        return text
    raise ValueError(f"not an IP address, CIDR or hostname: {value!r}")


class TargetList(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cidrs: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)

    @field_validator("cidrs")
    @classmethod
    def _norm_cidrs(cls, values: list[str]) -> list[str]:
        return [str(_canonical_net(ipaddress.ip_network(v.strip(), strict=False))) for v in values]

    @field_validator("domains")
    @classmethod
    def _norm_domains(cls, values: list[str]) -> list[str]:
        out = []
        for raw in values:
            pattern = raw.strip().lower().rstrip(".")
            host = pattern[2:] if pattern.startswith("*.") else pattern
            if not _HOSTNAME_RE.match(host):
                raise ValueError(f"invalid domain pattern: {raw!r} (use host or *.suffix)")
            out.append(pattern)
        return out


class Window(BaseModel):
    model_config = ConfigDict(extra="forbid")

    not_before: datetime | None = None
    not_after: datetime | None = None

    @field_validator("not_before", "not_after")
    @classmethod
    def _utc(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value


class Hop(BaseModel):
    """One VPN the gate brings up. Hops are dialled in order, each through the one before."""

    model_config = ConfigDict(extra="forbid")

    name: str
    type: Literal["openvpn", "wireguard"] = "openvpn"
    config: str  # client profile, path inside the engagement folder
    adapter: str  # tunnel device the gate creates for it: tun0, tun1, ... (OpenVPN) or wg0, wg1, ... (WireGuard)
    auth: str | None = None  # OpenVPN only: file with user name and password on two lines, inside the engagement folder

    @field_validator("name")
    @classmethod
    def _hop_name(cls, value: str) -> str:
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$", value):
            raise ValueError("hop name: letters, digits, '_' and '-' only")
        return value

    @field_validator("adapter")
    @classmethod
    def _tun(cls, value: str) -> str:
        if not re.match(r"^(tun|wg)\d{1,3}$", value):
            raise ValueError("hop adapter: tun0, tun1, ... for OpenVPN; wg0, wg1, ... for WireGuard")
        return value

    @model_validator(mode="after")
    def _kind(self) -> Hop:
        prefix = "wg" if self.type == "wireguard" else "tun"
        if not self.adapter.startswith(prefix):
            raise ValueError(f"hop '{self.name}': a {self.type} hop needs an adapter named {prefix}0, {prefix}1, ...")
        if self.type == "wireguard" and self.auth:
            raise ValueError(f"hop '{self.name}': auth is for OpenVPN; a WireGuard profile carries its own keys")
        return self

    @field_validator("config", "auth")
    @classmethod
    def _inside(cls, value: str | None) -> str | None:
        if value is None:
            return None
        parts = value.replace("\\", "/").split("/")
        if value.startswith(("/", "\\")) or ":" in value or ".." in parts or not value.strip():
            raise ValueError("path must be inside the engagement folder (vpn/work.ovpn)")
        return value


class EgressConfig(BaseModel):
    """The one network adapter tool traffic may leave through (see egress.py)."""

    model_config = ConfigDict(extra="forbid")

    adapter: str | None = None  # interface name ("tun0") or a network the adapter has an address in
    chain: list[Hop] = Field(default_factory=list)  # VPNs the gate runs; tools use the last one
    # Resolvers inside the engagement, asked through the adapter and no other way: up to three
    # addresses, or the one word "profile" (the DNS = line of the last hop's WireGuard profile).
    # Left out: the resolver file is not touched.
    dns: list[str] = Field(default_factory=list)

    @field_validator("dns", mode="before")
    @classmethod
    def _one_or_many(cls, value: object) -> object:
        if value is None:
            return []
        return [value] if isinstance(value, str) else value

    @field_validator("dns")
    @classmethod
    def _resolvers(cls, values: list[str]) -> list[str]:
        values = [value.strip() for value in values if value.strip()]
        if [value.lower() for value in values] == ["profile"]:
            return ["profile"]
        out: list[str] = []
        for value in values:
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                raise ValueError(
                    "egress.dns: addresses of resolvers (10.0.0.53), or the one word 'profile'"
                ) from None
            if address.is_loopback or address.is_unspecified or address.is_multicast or address.is_link_local:
                raise ValueError(f"egress.dns: {address} is not the address of a resolver inside the engagement")
            if str(address) not in out:
                out.append(str(address))
        if len(out) > 3:
            raise ValueError("egress.dns: three resolvers at most (a resolver file takes no more)")
        return out

    @model_validator(mode="after")
    def _chain(self) -> EgressConfig:
        if self.dns == ["profile"] and (not self.chain or self.chain[-1].type != "wireguard"):
            raise ValueError("egress.dns: 'profile' needs a chain whose last hop is WireGuard (its profile's DNS = line)")
        if not self.chain:
            return self
        if len(self.chain) > 4:
            raise ValueError("egress.chain: four hops at most")
        for field in ("name", "adapter"):
            values = [getattr(hop, field) for hop in self.chain]
            if len(set(values)) != len(values):
                raise ValueError(f"egress.chain: every hop needs its own {field}")
        last = self.chain[-1].adapter
        if self.adapter not in (None, last):
            raise ValueError(f"egress.adapter must be the last hop's adapter ({last}), or left out")
        self.adapter = last
        return self

    @field_validator("adapter")
    @classmethod
    def _adapter(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        value = value.strip()
        try:
            return str(ipaddress.ip_network(value, strict=False))
        except ValueError:
            pass
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$", value) or value == "lo":
            raise ValueError("egress.adapter: an interface name (tun0) or a network (10.8.0.0/24)")
        return value


_PLAIN_LINE = re.compile(r"^[^\x00-\x1f\x7f]{0,300}$")


class Authorization(BaseModel):
    """What this work is and who allowed it, as the operator recorded it in the engagement file.

    It is for the record, the report and the assistant's brief. It allows nothing by
    itself: what may be done to which target is decided by the scope tiers and the
    action matrix, exactly as without it.
    """

    model_config = ConfigDict(extra="forbid")

    purpose: str = ""  # what the work is, in a sentence or two
    authorized_by: str = ""  # the person or organisation that allowed it
    reference: str = ""  # contract or rules-of-engagement reference
    contact: str = ""  # who to reach if something goes wrong

    @field_validator("purpose", "authorized_by", "reference", "contact")
    @classmethod
    def _plain(cls, value: str) -> str:
        value = value.strip()
        if not _PLAIN_LINE.match(value):
            raise ValueError("one line of plain text, 300 characters at most")
        return value

    @property
    def recorded(self) -> bool:
        return bool(self.purpose and self.authorized_by)


class LockoutLimit(BaseModel):
    """An account-lockout limit the operator declares, as the client gave it: how many wrong
    passwords lock an account, and how long the domain keeps counting them.

    It is for a domain whose policy the harness cannot read. Where the policy can be read too,
    the stricter of the two applies (the lower threshold, the longer window). A declaration can
    make the harness send less and never more: it cannot say that lockout is off (a threshold of
    0). "Off" is believed only when the domain itself says so.
    """

    model_config = ConfigDict(extra="forbid")

    threshold: int = Field(ge=1, le=999)
    window_minutes: int = Field(ge=1, le=99999)


class DomainLockout(LockoutLimit):
    # The domain's short (NetBIOS) name, so a login given as SHORT\user is counted on this domain.
    netbios: str | None = None

    @field_validator("netbios")
    @classmethod
    def _short(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,15}", value):
            raise ValueError("netbios: the domain's short name, 15 characters at most")
        return value


class LockoutConfig(BaseModel):
    """`lockout:` in scope.yaml. Read by the runner itself, from the file; no request carries it,
    and no assistant tool writes it."""

    model_config = ConfigDict(extra="forbid")

    domains: dict[str, DomainLockout] = Field(default_factory=dict)  # by DNS name
    local_accounts: LockoutLimit | None = None  # accounts that live on one machine, and web logins by bare name

    @field_validator("domains")
    @classmethod
    def _dns_names(cls, value: dict[str, DomainLockout]) -> dict[str, DomainLockout]:
        out: dict[str, DomainLockout] = {}
        for raw, entry in value.items():
            name = str(raw).strip().rstrip(".").lower()
            if "." not in name or not re.fullmatch(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?", name):
                raise ValueError(f"lockout.domains: {raw!r} is not a DNS domain name (corp.example)")
            if name in out:
                raise ValueError(f"lockout.domains: {name} is declared twice")
            out[name] = entry
        return out


class ScopeConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement: str
    kind: EngagementKind = EngagementKind.client
    authorization: Authorization = Field(default_factory=Authorization)
    window: Window = Field(default_factory=Window)
    egress: EgressConfig = Field(default_factory=EgressConfig)
    in_scope: TargetList = Field(default_factory=TargetList)
    auth_dependency: TargetList = Field(default_factory=TargetList)
    third_party_infra: TargetList = Field(default_factory=TargetList)
    excluded: TargetList = Field(default_factory=TargetList)
    lockout: LockoutConfig = Field(default_factory=LockoutConfig)
    matrix: dict[Tier, dict[ActionClass, Verdict]] = Field(default_factory=dict)

    @field_validator("engagement")
    @classmethod
    def _name(cls, value: str) -> str:
        if not _NAME_RE.match(value):
            raise ValueError("engagement name: letters, digits, '_', '.', '-' only")
        return value

    @model_validator(mode="after")
    def _merge_matrix(self) -> ScopeConfig:
        merged = {tier: dict(row) for tier, row in DEFAULT_MATRIX.items()}
        for tier, row in self.matrix.items():
            if tier is Tier.excluded:
                raise ValueError("the excluded tier is always deny and cannot be overridden")
            for action, verdict in row.items():
                if action is ActionClass.destructive and verdict is Verdict.allow:
                    raise ValueError("destructive actions can never be set to allow")
                merged[tier][action] = verdict
        self.matrix = merged
        return self


def load_scope(path: Path) -> ScopeConfig:
    with open(path, encoding="utf-8") as handle:
        return ScopeConfig.model_validate(yaml.safe_load(handle) or {})


class Decision(BaseModel):
    target: str
    action: ActionClass
    tier: Tier
    verdict: Verdict
    rule: str
    reason: str


class Piece(BaseModel):
    network: str
    tier: Tier
    verdict: Verdict
    rule: str


class Partition(BaseModel):
    """A requested range split into parts that each fall under one rule."""

    target: str
    action: ActionClass
    pieces: list[Piece]

    def networks(self, verdict: Verdict) -> list[str]:
        return [p.network for p in self.pieces if p.verdict is verdict]

    @property
    def worst(self) -> Piece:
        return max(self.pieces, key=lambda p: _SEVERITY[p.verdict])


class ScopeEngine:
    def __init__(
        self,
        config: ScopeConfig,
        kill_switch: Callable[[], bool] = lambda: False,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self.config = config
        self._kill_switch = kill_switch
        self._clock = clock
        self._nets: list[tuple[IPNetwork, Tier]] = []
        self._domains: list[tuple[str, Tier]] = []
        for tier in (
            Tier.excluded,
            Tier.in_scope,
            Tier.auth_dependency,
            Tier.third_party_infra,
        ):
            targets: TargetList = getattr(config, tier.value)
            self._nets += [(ipaddress.ip_network(c), tier) for c in targets.cidrs]
            self._domains += [(d, tier) for d in targets.domains]

    # -- overrides -----------------------------------------------------------

    def _gate(self, action: ActionClass, now: datetime | None) -> tuple[str, str] | None:
        """Kill switch and time window beat every other rule."""
        if self._kill_switch():
            return "kill_switch", "kill switch is engaged"
        if action is ActionClass.passive:
            return None
        now = now or self._clock()
        window = self.config.window
        if window.not_before and now < window.not_before:
            return "window", f"engagement window opens {window.not_before.isoformat()}"
        if window.not_after and now > window.not_after:
            return "window", f"engagement window closed {window.not_after.isoformat()}"
        return None

    # -- classification ------------------------------------------------------

    def _classify_net(self, net: IPNetwork) -> tuple[Tier, str]:
        """Tier of a network that no scope entry splits."""
        covering = [
            (n, t) for n, t in self._nets if _subnet_of(net, n)
        ]
        for n, tier in covering:
            if tier is Tier.excluded:
                return Tier.excluded, f"excluded:{n}"
        if not covering:
            return Tier.unknown, "no scope entry matches"
        longest = max(n.prefixlen for n, _ in covering)
        best = [(n, t) for n, t in covering if n.prefixlen == longest]
        for tier in _RESTRICTIVE_FIRST:
            for n, t in best:
                if t is tier:
                    return tier, f"{tier.value}:{n}"
        raise AssertionError("unreachable")

    def _split(self, net: IPNetwork) -> list[tuple[IPNetwork, Tier, str]]:
        """Cut a network along scope-entry boundaries."""
        splits = any(
            n.prefixlen > net.prefixlen and _subnet_of(n, net)
            for n, _ in self._nets
        )
        if not splits:
            tier, rule = self._classify_net(net)
            return [(net, tier, rule)]
        out: list[tuple[IPNetwork, Tier, str]] = []
        for half in net.subnets(prefixlen_diff=1):
            out += self._split(half)
        return out

    def _classify_host(self, host: str) -> tuple[Tier, str]:
        matches: list[tuple[int, str, Tier]] = []
        for pattern, tier in self._domains:
            if pattern.startswith("*."):
                if host.endswith(pattern[1:]):
                    matches.append((len(pattern) - 1, pattern, tier))
            elif host == pattern:
                matches.append((1000 + len(pattern), pattern, tier))
        for _, pattern, tier in matches:
            if tier is Tier.excluded:
                return Tier.excluded, f"excluded:{pattern}"
        if not matches:
            return Tier.unknown, "no scope entry matches"
        top = max(m[0] for m in matches)
        best = [m for m in matches if m[0] == top]
        for tier in _RESTRICTIVE_FIRST:
            for _, pattern, t in best:
                if t is tier:
                    return tier, f"{tier.value}:{pattern}"
        raise AssertionError("unreachable")

    # -- public API ----------------------------------------------------------

    def partition(
        self, target: str, action: ActionClass, now: datetime | None = None
    ) -> Partition:
        """Split an address or CIDR into parts with one verdict each."""
        net = parse_target(target)
        if isinstance(net, str):
            raise ValueError("partition() takes an IP address or CIDR, not a hostname")
        gate = self._gate(action, now)
        grouped: dict[tuple[Tier, str], list[IPNetwork]] = {}
        for piece, tier, rule in self._split(net):
            grouped.setdefault((tier, rule), []).append(piece)
        pieces: list[tuple[IPNetwork, Piece]] = []
        for (tier, rule), nets in grouped.items():
            # All pieces descend from the single input network, hence one family.
            for merged in ipaddress.collapse_addresses(nets):  # type: ignore[type-var]
                if gate:
                    verdict, why = Verdict.deny, gate[0]
                else:
                    verdict, why = self.config.matrix[tier][action], rule
                pieces.append(
                    (merged, Piece(network=str(merged), tier=tier, verdict=verdict, rule=why))
                )
        pieces.sort(key=lambda item: (int(item[0].network_address), item[0].prefixlen))
        return Partition(target=str(net), action=action, pieces=[p for _, p in pieces])

    def evaluate(
        self, target: str, action: ActionClass, now: datetime | None = None
    ) -> Decision:
        """Single verdict for a target. For a range this is the worst part."""
        parsed = parse_target(target)
        if isinstance(parsed, str):
            tier, rule = self._classify_host(parsed)
            gate = self._gate(action, now)
            if gate:
                return Decision(
                    target=parsed, action=action, tier=tier, verdict=Verdict.deny,
                    rule=gate[0], reason=gate[1],
                )
            verdict = self.config.matrix[tier][action]
            return Decision(
                target=parsed, action=action, tier=tier, verdict=verdict, rule=rule,
                reason=f"{tier.value} + {action.value} -> {verdict.value}",
            )
        part = self.partition(target, action, now)
        worst = part.worst
        mixed = len({p.verdict for p in part.pieces}) > 1
        gate = self._gate(action, now)
        if gate:
            reason = gate[1]
        elif mixed:
            reason = (
                f"range is mixed; worst part {worst.network} is "
                f"{worst.tier.value} -> {worst.verdict.value}"
            )
        else:
            reason = f"{worst.tier.value} + {action.value} -> {worst.verdict.value}"
        return Decision(
            target=part.target, action=action, tier=worst.tier, verdict=worst.verdict,
            rule=worst.rule, reason=reason,
        )
