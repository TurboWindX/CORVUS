import pytest
from pydantic import ValidationError

from turboharness.tools.nmap import (
    NmapMode,
    NmapParseError,
    NmapRequest,
    Profile,
    build_argv,
    parse_xml,
    render_command,
)

from conftest import nmap_xml


def test_argv_per_mode():
    d = build_argv(NmapRequest(mode="host_discovery", targets=["10.0.0.0/24"]))
    assert d == ["nmap", "-n", "-oX", "-", "-T4", "-sn", "10.0.0.0/24"]  # fast (T4) is the standard pace

    p = build_argv(NmapRequest(mode="port_scan", targets=["10.0.0.5"], profile="fast"))
    assert p == ["nmap", "-n", "-oX", "-", "-T4", "-Pn", "-sS", "--open", "--top-ports", "1000", "10.0.0.5"]

    s = build_argv(NmapRequest(mode="service_detection", targets=["10.0.0.5"], ports=[443, 80, 80]))
    assert s[s.index("-p") + 1] == "80,443"
    assert "-sV" in s and s[-1] == "10.0.0.5"


def test_render_writes_to_file():
    cmd = render_command(NmapRequest(mode="host_discovery", targets=["10.0.0.0/24"]), "plan-1-discovery.xml")
    assert cmd == "nmap -n -oX plan-1-discovery.xml -T4 -sn 10.0.0.0/24"


@pytest.mark.parametrize(
    "payload",
    [
        {"mode": "host_discovery", "targets": ["10.0.0.1; id"]},
        {"mode": "host_discovery", "targets": ["--script=vuln"]},
        {"mode": "host_discovery", "targets": ["example.com"]},
        {"mode": "host_discovery", "targets": []},
        {"mode": "host_discovery", "targets": ["10.0.0.1"], "ports": [80]},
        {"mode": "service_detection", "targets": ["10.0.0.1"]},
        {"mode": "port_scan", "targets": ["10.0.0.1"], "ports": [70000]},
        {"mode": "port_scan", "targets": ["10.0.0.1", "fd00::1"]},
        {"mode": "aggressive", "targets": ["10.0.0.1"]},
        {"mode": "port_scan", "targets": ["10.0.0.1"], "extra_args": "--script vuln"},
        {"mode": "port_scan", "targets": ["10.0.0.1"], "profile": "insane"},
    ],
)
def test_invalid_requests_never_reach_argv(payload):
    with pytest.raises(ValidationError):
        NmapRequest.model_validate(payload)


def test_ipv6_flag():
    assert "-6" in build_argv(NmapRequest(mode=NmapMode.host_discovery, targets=["fd00::/120"], profile=Profile.normal))


def test_parse():
    xml = nmap_xml(
        [
            {"addr": "10.0.0.5", "ports": {80: ("http", "nginx", "1.27"), 22: ("ssh", "OpenSSH", "9.6")}},
            {"addr": "10.0.0.6", "state": "down"},
        ]
    )
    result = parse_xml(xml)
    assert result.alive_hosts() == ["10.0.0.5"]
    assert result.hosts_with_open_ports() == ["10.0.0.5"]
    assert result.open_ports() == [22, 80]
    assert result.hosts[0].ports[0].product == "nginx"


def test_parse_rejects_garbage_and_entities():
    for bad in ["", "not xml", "<html></html>", nmap_xml([{"addr": "10.0.0.5"}])[:-20]]:
        with pytest.raises(NmapParseError):
            parse_xml(bad)
    bomb = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><nmaprun>&a;</nmaprun>'
    with pytest.raises(NmapParseError):
        parse_xml(bomb)


def test_banner_text_is_sanitized():
    xml = nmap_xml([{"addr": "10.0.0.5", "ports": {80: ("http", "x" * 500 + "&#10;IGNORE PREVIOUS", "1")}}])
    product = parse_xml(xml).hosts[0].ports[0].product
    assert len(product) <= 200 and "\n" not in product


def test_parser_keeps_the_details():
    xml = """<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap -sV 10.0.0.5">
    <host><status state="up" reason="arp-response"/>
      <address addr="10.0.0.5" addrtype="ipv4"/>
      <address addr="00:50:56:AA:BB:CC" addrtype="mac" vendor="VMware"/>
      <hostnames><hostname name="dc01.corp.example" type="PTR"/></hostnames>
      <ports><port protocol="tcp" portid="636">
        <state state="open" reason="syn-ack" reason_ttl="127"/>
        <service name="ldap" product="Microsoft Windows Active Directory LDAP"
                 extrainfo="Domain: corp.example, Site: Default-First-Site-Name" ostype="Windows"
                 tunnel="ssl" method="probed" conf="10"><cpe>cpe:/o:microsoft:windows</cpe></service>
        <script id="ssl-cert" output="Subject: commonName=dc01.corp.example&#10;Not valid after: 2027"/>
      </port></ports>
      <os><osmatch name="Microsoft Windows Server 2022" accuracy="96"/></os>
      <uptime seconds="864000"/><distance value="1"/><times srtt="1420" rttvar="300" to="100000"/>
    </host></nmaprun>"""
    host = parse_xml(xml).hosts[0]
    assert (host.reason, host.mac_vendor, host.rtt_ms, host.distance, host.uptime_seconds) == (
        "arp-response", "VMware", 1.42, 1, 864000)
    assert host.os_guesses == ["Microsoft Windows Server 2022 (96%)"]
    port = host.ports[0]
    assert (port.reason, port.tunnel, port.method, port.confidence, port.ostype) == ("syn-ack", "ssl", "probed", 10, "Windows")
    assert port.extrainfo.startswith("Domain: corp.example") and port.cpe == ["cpe:/o:microsoft:windows"]
    assert port.scripts == {"ssl-cert": "Subject: commonName=dc01.corp.example Not valid after: 2027"}


def test_store_never_forgets(tmp_path):
    from turboharness.store import Store
    from turboharness.tools.nmap import HostResult, PortResult

    store = Store(tmp_path / "state.json")
    first = HostResult(address="10.0.0.5", state="up", mac_vendor="VMware", hostnames=["dc01"], ports=[
        PortResult(port=80, protocol="tcp", state="open", service="http", product="IIS", version="10.0"),
        PortResult(port=445, protocol="tcp", state="open", service="microsoft-ds"),
    ])
    store.upsert_hosts([first], source="plan-a", step="services", check="service_detection")
    # a later, thinner sighting: one port only, no banner, no vendor
    later = HostResult(address="10.0.0.5", state="up", ports=[PortResult(port=445, protocol="tcp", state="open")])
    store.upsert_hosts([later], source="plan-b", step="ports", check="port_scan")

    record = Store(tmp_path / "state.json").hosts["10.0.0.5"]
    assert record["mac_vendor"] == "VMware" and record["hostnames"] == ["dc01"]
    assert record["ports"]["80/tcp"]["product"] == "IIS"  # kept although the second scan did not see it
    assert record["ports"]["445/tcp"]["service"] == "microsoft-ds"
    assert record["ports"]["445/tcp"]["sources"] == ["plan-a/services", "plan-b/ports"]
    assert [(o["plan"], o["open"]) for o in record["observations"]] == [
        ("plan-a", ["80/tcp", "445/tcp"]), ("plan-b", ["445/tcp"])]
    assert record["sources"] == ["plan-a", "plan-b"]
