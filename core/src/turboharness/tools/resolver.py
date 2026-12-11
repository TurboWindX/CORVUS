"""Resolve the names the directory knows to addresses, against the domain controller's DNS.

The Hacker Recipes ad/movement/recon/dns; MITRE ATT&CK T1018 (Remote System Discovery). The first
credential often fails for a plain reason: not every host was found. A scan covers the ranges in
scope; the directory knows every computer by name, in every subnet of the domain. This asks the
DC's DNS for each of those names, so that what was collected can be compared with what was scanned.

It is done with nmap's list scan, `nmap -sL --dns-servers <dc> <names>`: nmap resolves each name
with the nameserver it is given and sends nothing to the hosts themselves. The runner does it (the
core never touches a target network); the only thing asked is the DC, on port 53, which is the
plan's policy target.

HYGIENE: nothing here is a secret. The names come from the directory (the client's data) and are
validated hard before they reach a command line: an nmap target can be a range, a wildcard or a
list, and none of those is a name. What comes back is addresses.

INTERFACE VERIFIED in the runner image (nmap 7.95), against a public resolver:

  Failed to resolve "no-such-host.invalid".
  Nmap scan report for example.com (172.66.147.243)
  Other addresses for example.com (not scanned): 104.20.23.154
  Nmap scan report for www.github.com (140.82.112.4)
  Other addresses for www.github.com (not scanned): 140.82.112.4
  rDNS record for 140.82.112.4: lb-140-82-112-iad.github.com
  Nmap scan report for localhost (127.0.0.1)
  Other addresses for localhost (not scanned): ::1
  Nmap done: 3 IP addresses (0 hosts up) scanned in 0.19 seconds

  The exit status is 0 whether or not names resolved. When the nameserver does not answer, nmap
  waits (13 seconds, measured) and then asks the system's resolvers, which know nothing of a lab's
  names: every name then comes back unresolved, and that is reported as "nothing answered".
"""

from __future__ import annotations

import ipaddress
import re

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..policy.scope import ActionClass

ACTION_CLASS = ActionClass.active_safe  # a lookup against the DC: enumeration, no state change
TOOL = "nmap"

MAX_NAMES = 5000
MAX_SHOWN = 5

# A host name, and nothing an nmap target could be: labels of letters, digits and dashes, at least
# one dot, and at least one letter somewhere (so "10" or "127.1" is refused: nmap would take those
# for addresses). No slash, no asterisk, no comma, no bracket, no colon, no leading dash.
_NAME = re.compile(r"(?=[^:]*[A-Za-z])([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
                   r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")   # \Z, not $: a name is one line
_REPORT = re.compile(r"^Nmap scan report for (?P<name>\S+) \((?P<address>[0-9A-Fa-f.:]+)\)$", re.M)
_OTHER = re.compile(r"^Other addresses for (?P<name>\S+) \(not scanned\): (?P<addresses>.+)$", re.M)
_FAILED = re.compile(r'^Failed to resolve "(?P<name>[^"]+)"\.$', re.M)


def _check_name(cls, value: str) -> str:
    if len(value) > 253 or not _NAME.fullmatch(value):
        raise ValueError("computer names as the directory holds them (name.domain.tld), nothing else")
    return value.lower()


def valid_name(value: str) -> bool:
    """Whether this is a name that may be asked for (the rule of `_check_name`, without raising)."""
    return len(value) <= 253 and bool(_NAME.fullmatch(value))


def _check_nameserver(cls, value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise ValueError("the domain controller's IP address: the runner resolves nothing") from None


def _check_names(cls, value: list[str]) -> list[str]:
    checked = [_check_name(cls, name) for name in value]
    if len(set(checked)) != len(checked):
        raise ValueError("each name once")
    return checked


class ResolveRequest(BaseModel):
    """A runnable resolution: the nameserver to ask, and the names. Validated hard: each name
    becomes an nmap target, and an nmap target can be much more than a name."""

    model_config = ConfigDict(extra="forbid")

    nameserver: str
    names: list[str] = Field(min_length=1, max_length=MAX_NAMES)

    _nameserver = field_validator("nameserver")(classmethod(_check_nameserver))
    _names = field_validator("names")(classmethod(_check_names))


class ResolveSpec(BaseModel):
    """What a resolve plan is created with, and what is stored on it."""

    model_config = ConfigDict(extra="forbid")

    dc_ip: str
    names: list[str] = Field(min_length=1, max_length=MAX_NAMES)

    _nameserver = field_validator("dc_ip")(classmethod(_check_nameserver))
    _names = field_validator("names")(classmethod(_check_names))

    def action_class(self) -> ActionClass:
        return ACTION_CLASS

    def to_request(self) -> ResolveRequest:
        return ResolveRequest(nameserver=self.dc_ip, names=self.names)


def build_argv(request: ResolveRequest) -> list[str]:
    """nmap's command line: the list scan, which resolves and sends nothing to the hosts."""
    return [TOOL, "-sL", "--dns-servers", request.nameserver, *request.names]


def render_command(request: ResolveRequest) -> str:
    """The command the plan shows. A domain has thousands of computers: the first few, then a count."""
    names = list(request.names)
    shown = " ".join(names[:MAX_SHOWN]) + (f" ... ({len(names)} names)" if len(names) > MAX_SHOWN else "")
    return f"nmap -sL --dns-servers {request.nameserver} {shown}"


def parse_output(stdout: str, names: list[str]) -> dict:
    """What nmap resolved, for the names that were asked. `addresses` is {name: [IPv4 addresses]},
    the first being the one nmap reports the name by; `unresolved` the names that got no address;
    `nothing_answered` says that not one name resolved, which is a nameserver that was not reached
    at least as often as a domain that has lost every computer."""
    found: dict[str, list[str]] = {}
    for pattern, field in ((_REPORT, "address"), (_OTHER, "addresses")):
        for match in pattern.finditer(stdout):
            for address in match[field].split():
                if address not in found.setdefault(match["name"], []):
                    found[match["name"]].append(address)
    addresses = {
        name: [address for address in found.get(name, []) if _is_ipv4(address)]
        for name in names
    }
    unresolved = [name for name in names if not addresses[name]]
    failed = set(_FAILED.findall(stdout))
    return {
        "addresses": {name: rows for name, rows in addresses.items() if rows},
        "unresolved": unresolved,
        "not_found": sorted(set(unresolved) & failed),
        "nothing_answered": bool(unresolved) and len(unresolved) == len(names),
    }


def _is_ipv4(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).version == 4
    except ValueError:
        return False


def safe_addresses(raw) -> dict[str, list[str]]:
    """The addresses of a result, as the core will trust them: the runner's answer crossed a
    network, and an address that is not one is dropped rather than stored."""
    out: dict[str, list[str]] = {}
    for name, rows in (raw or {}).items():
        if not isinstance(name, str) or not _NAME.match(name) or not isinstance(rows, list):
            continue
        kept = [row for row in rows if isinstance(row, str) and _is_ipv4(row)]
        if kept:
            out[name.lower()] = kept
    return out
