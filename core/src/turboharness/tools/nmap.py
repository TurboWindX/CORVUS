"""Typed nmap wrapper.

The request model is the allowlist: only the modes and options defined here can
ever reach the command line.  There is no free-form argument field, so a caller
(human or model) cannot pass a flag that does not exist.

Two transports share this one definition:
  execute - the runner starts nmap with build_argv()
  render  - render_command() gives the operator the same command to run by hand
Both produce XML that parse_xml() reads.
"""

from __future__ import annotations

import ipaddress
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..policy.scope import ActionClass

ACTION_CLASS = ActionClass.active_safe
MAX_TARGETS = 1024
MAX_PORTS = 1000
MAX_XML_BYTES = 64 * 1024 * 1024
_SAFE_ARG = re.compile(r"^[A-Za-z0-9_.,:/=-]+$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class NmapMode(str, Enum):
    host_discovery = "host_discovery"
    port_scan = "port_scan"
    service_detection = "service_detection"


class PortRange(str, Enum):
    top = "top"            # the profile's most common ports (--top-ports)
    internal = "internal"  # curated enterprise/AD/DB/mgmt/web TCP port list (incl. 6379, 5985/5986, 88, 389/636, 9389, 1433, 5432, 6443, 9200, 11211, 27017)
    all = "all"            # every TCP port; slow, but nothing is missed


# Curated internal assessment TCP port set: fast like `top`, without missing high-signal internal
# services that nmap's internet-biased top-1000 skips (Redis 6379, WinRM 5985/5986/47001, ADWS
# 9389, K8s 6443/10250, Docker 2375/2376, Elasticsearch 9200/9300, Memcached 11211, etc.).
INTERNAL_PORTS: tuple[int, ...] = tuple(
    sorted(
        {
            # Core / remote / file / mail
            21, 22, 23, 25, 53, 69, 110, 111, 143, 161, 443, 512, 513, 514, 587,
            873, 993, 995, 2049, 3128, 5900, 5901, 5902,
            # Active Directory / Windows / SMB / RPC / WinRM
            88, 135, 139, 389, 445, 464, 593, 636, 3268, 3269, 3389, 5985, 5986, 9389, 47001,
            # Databases & caches
            1433, 1434, 1521, 3306, 5432, 5984, 6379, 6380, 9042, 9200, 9300, 11211, 27017, 27018, 28015,
            # Web / app / CI-CD / containers / orchestration / mgmt
            80, 81, 444, 500, 1080, 1099, 2181, 2375, 2376, 3000, 4443, 4505, 4506,
            4848, 5000, 5001, 5601, 5672, 6443, 7001, 7002, 7474, 8000, 8008, 8080,
            8081, 8088, 8090, 8161, 8200, 8443, 8500, 8888, 9000, 9001, 9090, 9443,
            10000, 10250, 15672, 50000,
        }
    )
)


class Profile(str, Enum):
    careful = "careful"
    normal = "normal"
    fast = "fast"


@dataclass(frozen=True)
class _ProfileSpec:
    timing: int
    top_ports: int
    version_intensity: int


PROFILES = {
    Profile.careful: _ProfileSpec(timing=2, top_ports=100, version_intensity=2),
    Profile.normal: _ProfileSpec(timing=3, top_ports=1000, version_intensity=5),
    Profile.fast: _ProfileSpec(timing=4, top_ports=1000, version_intensity=7),
}


class NmapRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: NmapMode
    targets: list[str] = Field(min_length=1, max_length=MAX_TARGETS)
    ports: list[int] = Field(default_factory=list, max_length=MAX_PORTS)
    profile: Profile = Profile.fast
    port_range: PortRange = PortRange.top

    @field_validator("targets")
    @classmethod
    def _targets(cls, values: list[str]) -> list[str]:
        nets = [ipaddress.ip_network(v.strip(), strict=False) for v in values]
        if len({n.version for n in nets}) > 1:
            raise ValueError("IPv4 and IPv6 targets cannot be mixed in one request")
        return [str(n) if n.prefixlen < n.max_prefixlen else str(n.network_address) for n in nets]

    @field_validator("ports")
    @classmethod
    def _ports(cls, values: list[int]) -> list[int]:
        for port in values:
            if not 1 <= port <= 65535:
                raise ValueError(f"port out of range: {port}")
        return sorted(set(values))

    @model_validator(mode="after")
    def _mode_rules(self) -> NmapRequest:
        if self.mode is NmapMode.host_discovery and self.ports:
            raise ValueError("host_discovery takes no ports")
        if self.mode is NmapMode.service_detection and not self.ports:
            raise ValueError("service_detection needs the ports to probe")
        if self.port_range in (PortRange.all, PortRange.internal) and (
            self.mode is not NmapMode.port_scan or self.ports
        ):
            raise ValueError(
                f"port_range '{self.port_range.value}' applies to port_scan without an explicit port list"
            )
        return self

    def port_label(self) -> str:
        """What was covered, for the coverage ledger."""
        if self.ports:
            return ",".join(str(p) for p in self.ports)
        if self.mode is not NmapMode.port_scan:
            return ""
        if self.port_range is PortRange.all:
            return "all"
        if self.port_range is PortRange.internal:
            return "internal"
        return f"top-{PROFILES[self.profile].top_ports}"


def build_argv(req: NmapRequest, output: str = "-", *, unprivileged: bool = False) -> list[str]:
    spec = PROFILES[req.profile]
    argv = ["nmap", *(["--unprivileged"] if unprivileged else []), "-n", "-oX", output, f"-T{spec.timing}"]
    if ipaddress.ip_network(req.targets[0], strict=False).version == 6:
        argv.append("-6")
    ports = ",".join(str(p) for p in req.ports)
    scan_flag = "-sT" if unprivileged else "-sS"
    if req.mode is NmapMode.host_discovery:
        argv += ["-sn"]
    elif req.mode is NmapMode.port_scan:
        argv += ["-Pn", scan_flag, "--open"]
        if ports:
            argv += ["-p", ports]
        elif req.port_range is PortRange.all:
            argv += ["-p-"]
        elif req.port_range is PortRange.internal:
            argv += ["-p", ",".join(str(p) for p in INTERNAL_PORTS)]
        else:
            argv += ["--top-ports", str(spec.top_ports)]
    else:
        argv += ["-Pn", scan_flag, "-sV", "--version-intensity", str(spec.version_intensity)]
        argv += ["--open", "-p", ports]
    argv += req.targets
    for arg in argv:
        if not _SAFE_ARG.match(arg):
            raise ValueError(f"refusing unsafe argument: {arg!r}")
    return argv


# -- progress while a scan runs ------------------------------------------------
#
# The result of a scan is its XML, read when the run ends. Until then the operator would
# look at a still picture, so the runner also reads nmap's own running commentary. From it
# come numbers and addresses only (a percentage, a port number, an address checked with
# ipaddress): nothing a target can choose is kept as text. What is shown from here is
# provisional; the XML decides what is stored.

LIVE_MAX_HOSTS = 4096
LIVE_MAX_PORTS = 1000
_LIVE_PORT = re.compile(r"^Discovered open port (\d{1,5})/(tcp|udp) on (\S{1,45})$")
_LIVE_PERCENT = re.compile(r"^([A-Za-z ]{1,40}) Timing: About (\d{1,3}(?:\.\d{1,2})?)% done")
_LIVE_HOST_DONE = re.compile(r"^Completed [A-Za-z ]{1,40} against (\S{1,45}) in ")


def live_flags(req: NmapRequest) -> list[str]:
    """Extra arguments that make nmap report as it goes. Discovery stays quiet: with -v a
    sweep lists every address that did not answer, and a large range would bury the result."""
    flags = ["--stats-every", "2s"]
    return flags if req.mode is NmapMode.host_discovery else ["-v", *flags]


def new_live() -> dict:
    return {"percent": None, "task": "", "open": {}, "finished": []}


def read_live(line: str, live: dict) -> None:
    """One line of nmap's interactive output -> the progress record. Unknown lines are ignored."""
    line = line.strip()
    if found := _LIVE_PORT.match(line):
        try:
            address = str(ipaddress.ip_address(found.group(3)))
        except ValueError:
            return
        port = int(found.group(1))
        ports = live["open"].get(address)
        if ports is None:
            if len(live["open"]) >= LIVE_MAX_HOSTS:
                return
            ports = live["open"][address] = []
        if 0 < port < 65536 and port not in ports and len(ports) < LIVE_MAX_PORTS:
            ports.append(port)
    elif found := _LIVE_PERCENT.match(line):
        live["task"], live["percent"] = found.group(1).strip(), min(100.0, float(found.group(2)))
    elif found := _LIVE_HOST_DONE.match(line):
        try:
            address = str(ipaddress.ip_address(found.group(1)))
        except ValueError:
            return
        if address not in live["finished"] and len(live["finished"]) < LIVE_MAX_HOSTS:
            live["finished"].append(address)


# -- a sweep in parts ----------------------------------------------------------
#
# nmap reports the live hosts of a sweep when the whole host group is done, which for
# anything up to a /20 means at the very end. So that live hosts are known while the
# sweep is still going, the engine runs it as several nmap runs over parts of the range.
# Each part is a complete run with its own untouched output.

SWEEP_PARTS = 16  # about this many runs per sweep ...
SWEEP_MIN_PART = 16  # ... but no part smaller than this many addresses


def sweep_parts(targets: list[str]) -> list[list[str]]:
    """Target lists for the runs of one sweep, in address order, of similar size."""
    nets = [ipaddress.ip_network(target, strict=False) for target in targets]
    size = SWEEP_MIN_PART
    while size * SWEEP_PARTS < sum(net.num_addresses for net in nets if net.version == 4):
        size *= 2
    pieces = []
    for net in nets:
        if net.version == 4 and net.num_addresses > size:
            pieces += net.subnets(new_prefix=32 - (size.bit_length() - 1))
        else:
            pieces.append(net)
    parts: list[list[str]] = []
    held = 0
    for piece in pieces:
        if not parts or held + piece.num_addresses > size:
            parts.append([])
            held = 0
        parts[-1].append(str(piece))
        held += piece.num_addresses
    return parts


_HOST_BLOCK = re.compile(r"<host[ >].*?</host>", re.S)


def join_xml(texts: list[str]) -> str:
    """The outputs of the runs of one sweep as one document: the first run's, with the host
    elements of the others added character for character, and the run statistics replaced
    by a line saying what this is. Each run's own output is kept beside it by the engine."""
    if len(texts) == 1:
        return texts[0]
    up = sum(len(parse_xml(text).alive_hosts()) for text in texts)  # each must be nmap output by itself
    first = texts[0]
    end = first.rfind("</nmaprun>")
    cut = first.find("<runstats")
    cut = end if cut < 0 else cut
    extra = [block for text in texts[1:] for block in _HOST_BLOCK.findall(text)]
    summary = f"{len(texts)} nmap runs of one sweep, joined by TurboHarness; {up} hosts up"
    return first[:cut] + "\n".join(extra) + f'\n<runstats><finished summary="{summary}"/></runstats>\n</nmaprun>\n'


def render_command(req: NmapRequest, outfile: str) -> str:
    """Command line for the operator to run by hand; output goes to outfile."""
    return " ".join(build_argv(req, output=outfile))


# -- output ------------------------------------------------------------------


class PortResult(BaseModel):
    port: int
    protocol: str
    state: str
    reason: str = ""  # why nmap decided on that state (syn-ack, reset, ...)
    service: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    ostype: str = ""
    devicetype: str = ""
    tunnel: str = ""  # "ssl" when the service sits behind TLS
    method: str = ""  # table (guessed from the port number) | probed
    confidence: int | None = None
    cpe: list[str] = Field(default_factory=list)
    scripts: dict[str, str] = Field(default_factory=dict)


class HostResult(BaseModel):
    address: str
    state: str
    reason: str = ""
    mac: str = ""
    mac_vendor: str = ""
    hostnames: list[str] = Field(default_factory=list)
    rtt_ms: float | None = None
    distance: int | None = None
    uptime_seconds: int | None = None
    os_guesses: list[str] = Field(default_factory=list)
    ports: list[PortResult] = Field(default_factory=list)


class NmapResult(BaseModel):
    hosts: list[HostResult]
    command: str = ""
    summary: str = ""

    def alive_hosts(self) -> list[str]:
        return [h.address for h in self.hosts if h.state == "up"]

    def hosts_with_open_ports(self) -> list[str]:
        return [
            h.address
            for h in self.hosts
            if h.state == "up" and any(p.state == "open" for p in h.ports)
        ]

    def open_ports(self) -> list[int]:
        return sorted({p.port for h in self.hosts for p in h.ports if p.state == "open"})


class NmapParseError(ValueError):
    pass


def _clean(value: str | None, limit: int = 200) -> str:
    """Target-controlled text (banners, names): strip control chars, cap length."""
    return _CONTROL.sub(" ", value or "")[:limit].strip()


def _int(value: str | None) -> int | None:
    try:
        return int(value) if value not in (None, "") else None
    except ValueError:
        return None


def _port(port: ET.Element) -> PortResult | None:
    number = _int(port.get("portid"))
    if number is None or not 1 <= number <= 65535:
        return None
    state = port.find("state")
    service = port.find("service")
    state_get = (lambda key, n: _clean(state.get(key), n)) if state is not None else (lambda key, n: "")
    get = (lambda key: _clean(service.get(key))) if service is not None else (lambda key: "")
    return PortResult(
        port=number,
        protocol=_clean(port.get("protocol"), 8),
        state=state_get("state", 16),
        reason=state_get("reason", 32),
        service=get("name"),
        product=get("product"),
        version=get("version"),
        extrainfo=get("extrainfo"),
        ostype=get("ostype"),
        devicetype=get("devicetype"),
        tunnel=get("tunnel"),
        method=get("method"),
        confidence=_int(service.get("conf")) if service is not None else None,
        cpe=[_clean(c.text) for c in service.findall("cpe") if c.text][:10] if service is not None else [],
        scripts={
            _clean(script.get("id"), 80): _clean(script.get("output"), 2000)
            for script in port.findall("script")[:20]
            if script.get("id")
        },
    )


def _host(node: ET.Element) -> HostResult | None:
    address, mac, vendor = "", "", ""
    for addr in node.findall("address"):
        if addr.get("addrtype") in ("ipv4", "ipv6") and not address:
            address = addr.get("addr", "")
        elif addr.get("addrtype") == "mac":
            mac, vendor = _clean(addr.get("addr"), 32), _clean(addr.get("vendor"), 100)
    try:
        address = str(ipaddress.ip_address(address))
    except ValueError:
        return None
    status, times = node.find("status"), node.find("times")
    distance, uptime = node.find("distance"), node.find("uptime")
    srtt = _int(times.get("srtt")) if times is not None else None  # microseconds
    return HostResult(
        address=address,
        state=_clean(status.get("state") if status is not None else "", 16),
        reason=_clean(status.get("reason") if status is not None else "", 32),
        mac=mac,
        mac_vendor=vendor,
        hostnames=[
            _clean(h.get("name"), 253) for h in node.findall("hostnames/hostname") if h.get("name")
        ],
        rtt_ms=round(srtt / 1000, 2) if srtt is not None and srtt >= 0 else None,
        distance=_int(distance.get("value")) if distance is not None else None,
        uptime_seconds=_int(uptime.get("seconds")) if uptime is not None else None,
        os_guesses=[
            f"{_clean(m.get('name'), 120)} ({_clean(m.get('accuracy'), 3)}%)"
            for m in node.findall("os/osmatch")[:5]
            if m.get("name")
        ],
        ports=[p for p in (_port(x) for x in node.findall("ports/port")) if p is not None],
    )


def parse_xml(text: str) -> NmapResult:
    if len(text.encode("utf-8", errors="ignore")) > MAX_XML_BYTES:
        raise NmapParseError("output too large")
    if "<!ENTITY" in text.upper():
        raise NmapParseError("XML entity declarations are not accepted")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise NmapParseError(f"not valid XML (truncated paste?): {exc}") from exc
    if root.tag != "nmaprun":
        raise NmapParseError("not nmap XML output (expected <nmaprun>)")

    hosts = [h for h in (_host(node) for node in root.findall("host")) if h is not None]
    finished = root.find("runstats/finished")
    return NmapResult(
        hosts=hosts,
        command=_clean(root.get("args"), 500),
        summary=_clean(finished.get("summary") if finished is not None else "", 300),
    )
