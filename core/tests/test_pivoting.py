"""Unit & integration tests for Phase 1 governed pivoting (ligolo-ng TUN)."""

from __future__ import annotations

import asyncio
import json
import os
import struct
import sys
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from turboharness.api.app import create_app
from turboharness.autonomy import AutonomyError, MandateRequest
from turboharness.egress import classify_target_routes, egress_problem, route_problems, ruleset
from turboharness.gate_client import GateClientError
from turboharness.murder import CrowLease
from turboharness.pivot_gate import (
    PivotGateError,
    LigoloProcess,
    PivotManager,
    PivotRuleSpec,
    check_pivot_collisions,
    filter_scope_cidrs,
)
from turboharness.pivot_models import (
    MAX_HOPS,
    PivotKind,
    PivotSession,
    PivotStatus,
    agent_fingerprint_problem,
    pivot_port_problem,
    render_agent_commands,
)
from turboharness.pivot_ssh import HostKey, KeyscanRequest, StartBody, fingerprint, keyscan_argv, parse_keyscan
from pydantic import ValidationError
from turboharness.playbooks import pivot_session
from turboharness.policy.scope import ActionClass, ScopeEngine, load_scope
from turboharness.runner import create_runner_app
from turboharness.service import Harness
from turboharness.settings import Settings
from turboharness.tools import nmap
from turboharness.workers import CROW_NEVER


SCOPE_YAML = """\
engagement: pivot-test
kind: lab
authorization:
  reference: LAB-PIVOT-01
egress:
  adapter: eth1
in_scope:
  cidrs:
    - 10.213.77.0/24
    - 10.220.2.0/24
  domains: []
excluded:
  cidrs:
    - 10.220.2.99/32
    - 10.220.9.0/24
  domains: []
"""


class FakeGateClient:
    """In-memory stand-in for UnixGateClient during core unit tests."""

    def __init__(self, *, fingerprint: str = "a" * 64, listen_addr: str = "10.213.77.2", carrier: str = "eth1") -> None:
        self.fingerprint = fingerprint
        self.listen_addr = listen_addr
        self.carrier = carrier
        self.live: dict[str, dict] = {}
        self.renews: list[str] = []
        self.stop_all_calls = 0
        self.starts: list[dict] = []
        self.stops: list[str] = []  # the ids stop_pivot was asked for, in order
        self.hop_state = "waiting_agent"  # what a later hop's proxy has found when its pivot is started
        self.on_start = ""  # a refusal the gate makes when a pivot is started
        self.reports: list[tuple[str, str]] = []

    async def report_state(self, pivot_id: str, state: str) -> dict:
        if pivot_id not in self.live:
            raise GateClientError(f"unknown pivot: {pivot_id}")
        self.reports.append((pivot_id, state))
        if state == "lost":
            self.live.pop(pivot_id, None)
            return {"id": pivot_id, "state": "lost"}
        self.live[pivot_id]["state"] = "active"
        return self.live[pivot_id]

    async def info(self) -> dict:
        return {
            "carrier": self.carrier,
            "listen_addr": self.listen_addr,
            "fingerprint": self.fingerprint,
            "pivots": list(self.live.values()),
        }

    async def list_pivots(self) -> list[dict]:
        return list(self.live.values())

    async def start_pivot(
        self,
        *,
        pivot_id: str,
        agent_addr: str,
        cidrs: list[str],
        listen_port: int = 443,
        lease_ttl_s: float = 60.0,
        carrier: str | None = None,
        transport: str = "ligolo",
        via_pivot: str = "",
        agent_fingerprint: str = "",
    ) -> dict:
        if via_pivot and (via_pivot not in self.live or self.live[via_pivot]["state"] != "active"):
            raise GateClientError(f"pivot {via_pivot} is not carrying: a hop rides a pivot whose tunnel is carrying")
        if self.on_start:
            raise GateClientError(self.on_start)
        self.starts.append({"id": pivot_id, "transport": transport, "via_pivot": via_pivot})
        rec = {
            "id": pivot_id,
            "interface": "pivot0",
            "carrier": carrier or self.carrier,
            "agent_addr": agent_addr,
            "listen_addr": self.listen_addr,
            "listen_port": listen_port,
            "fingerprint": self.fingerprint,
            "cidrs": list(cidrs),
            "excluded_cidrs": [],
            "state": "waiting_agent",
            "agent_info": {},
            "transport": transport,
            "socks_port": 10800 if transport == "ssh" else None,
            "hop": 2 if via_pivot else 1,
            "via_pivot": via_pivot or None,
            **({"state": self.hop_state} if via_pivot else {}),
        }
        if not (via_pivot and self.hop_state == "refused"):
            self.live[pivot_id] = rec  # a refused agent: the proxy ends the tunnel, and the gate drops the pivot
        return rec

    async def renew_pivot(self, pivot_id: str, *, lease_ttl_s: float = 60.0) -> dict:
        if pivot_id not in self.live:
            raise GateClientError(f"unknown pivot: {pivot_id}")
        self.renews.append(pivot_id)
        return self.live[pivot_id]

    async def stop_pivot(self, pivot_id: str) -> dict:
        self.stops.append(pivot_id)
        existed = pivot_id in self.live
        self.live.pop(pivot_id, None)
        return {"id": pivot_id, "stopped": existed}

    async def stop_all(self) -> dict:
        self.stop_all_calls += 1
        stopped = list(self.live.keys())
        self.live.clear()
        return {"stopped": stopped}


class FakeLigoloProc:
    def __init__(self, **kwargs) -> None:
        self.kwargs = kwargs
        self.state = "waiting_agent"
        self.agent_info: dict = {}
        self.log: list[str] = []
        self._alive = False
        self.stopped = False
        self.listeners: list[tuple[str, int, str, str]] = []
        self._next_listener = 0

    def start(self) -> None:
        self._alive = True
        self.state = "active"

    def alive(self) -> bool:
        return self._alive

    def stop(self) -> None:
        self._alive = False
        self.stopped = True
        self.state = "stopped"

    def listener_add(self, listen_addr: str, listen_port: int, to: str, proto: str = "tcp") -> int:
        if self.state != "active":
            raise PivotGateError(f"the pivot's tunnel is {self.state}")
        self._next_listener += 1
        self.listeners.append((listen_addr, listen_port, to, proto))
        self.log.append(f"Listener {self._next_listener} created on remote agent!")
        return self._next_listener

    def listener_del(self, listener_id: int, listen_addr: str, listen_port: int, timeout: float = 10.0) -> None:
        self.log.append(f"Listener stopped: [#{listener_id}] (tcp) [Agent] {listen_addr}:{listen_port} => [Proxy] x")


def _make_harness(tmp_path: Path, scope_text: str = SCOPE_YAML) -> tuple[Harness, FakeGateClient]:
    eng_dir = tmp_path / "eng"
    eng_dir.mkdir(parents=True, exist_ok=True)
    (eng_dir / "scope.yaml").write_text(scope_text, encoding="utf-8")
    settings = Settings(engagement_dir=eng_dir, data_dir=tmp_path / "data")
    fake_gate = FakeGateClient()
    harness = Harness(settings, gate=fake_gate)
    return harness, fake_gate


# -- 1. Governance: operator-only & crow locks --------------------------------


def test_pivot_never_auto_approved_even_under_l3_unattended(tmp_path: Path):
    harness, _ = _make_harness(tmp_path)
    harness.autonomy.set_level(3, "op")
    mandate = harness.autonomy.create_unattended("op")
    assert all(not p.startswith("pivot") for p in mandate.playbooks)

    approver, note = harness.autonomy.decide_for(
        ActionClass.intrusive, "pivot:ligolo", ["10.220.2.0/24"]
    )
    assert approver is None
    assert "direct operator approval" in note

    with pytest.raises(AutonomyError, match="direct operator approval"):
        harness.autonomy.create(
            MandateRequest(
                name="bad-pivot-mandate",
                targets=["10.220.2.0/24"],
                playbooks=["pivot"],
                ceiling=ActionClass.intrusive,
                hours=1,
                max_plans=5,
            ),
            "op",
        )


def test_crow_cannot_propose_or_stop_pivots():
    assert "pivot_propose" in CROW_NEVER
    assert "pivot_stop" in CROW_NEVER
    lease = CrowLease(
        crow_id="c1",
        murder_id="m1",
        name="scout",
        addresses=("10.220.2.0/24",),
        tools=frozenset({"pivot_propose", "pivot_stop", "pivot_status"}),
        created_at="2026-12-11T00:00:00Z",
    )
    assert not lease.allows_tool("pivot_propose")
    assert not lease.allows_tool("pivot_stop")
    assert lease.allows_tool("pivot_status")


def test_agent_command_renders_reconnect_false_by_default():
    cmds = render_agent_commands("10.213.77.2", 443, "AABBCC", reconnect=False)
    assert "-connect 10.213.77.2:443" in cmds["linux"]
    assert "-accept-fingerprint aabbcc" in cmds["linux"]
    assert "-reconnect=false" in cmds["linux"]
    assert cmds["windows"].startswith(".\\agent.exe ")

    cmds_rec = render_agent_commands("10.213.77.2", 443, "aabbcc", reconnect=True)
    assert "-reconnect=false" not in cmds_rec["linux"]


# -- 2. Collision refusals & nftables ruleset ---------------------------------


def test_four_route_collision_refusals():
    # 1. Control net overlap
    assert check_pivot_collisions(
        ["10.213.250.0/24"], "10.213.77.20", "10.213.250.0/29", ["10.213.77.0/24"], {}
    )
    # 2. Namespace-local net overlap
    assert check_pivot_collisions(
        ["10.213.77.0/24"], "10.213.77.20", "10.213.250.0/29", ["10.213.77.0/24"], {}
    )
    # 3. CIDR contains agent_addr itself
    assert check_pivot_collisions(
        ["10.220.2.0/24"], "10.220.2.20", "10.213.250.0/29", ["10.213.77.0/24"], {}
    )
    # 4. Overlaps another active pivot
    assert check_pivot_collisions(
        ["10.220.2.128/25"], "10.213.77.21", "10.213.250.0/29", ["10.213.77.0/24"],
        {"pivot-1": ["10.220.2.0/24"]},
    )
    # 5. Contains the jump host of another active pivot: its carrier would be routed into this one
    assert "contains the jump host of active pivot pivot-1" in check_pivot_collisions(
        ["10.220.2.20/32"], "10.213.77.21", "10.213.250.0/29", ["10.213.77.0/24"], {"pivot-1": ["10.220.3.0/24"]},
        {"pivot-1": "10.220.2.20"},  # a rider reaches deeper, over an address the first hop is carried by
    )
    assert check_pivot_collisions(
        ["10.220.2.20/32"], "10.213.77.21", "10.213.250.0/29", ["10.213.77.0/24"], {"pivot-1": ["10.220.3.0/24"]},
        {"pivot-1": "10.220.2.21"},
    ) is None
    # Clean non-overlapping CIDR passes
    assert (
        check_pivot_collisions(
            ["10.220.2.0/24"], "10.213.77.20", "10.213.250.0/29", ["10.213.77.0/24"], {}
        )
        is None
    )


def test_nftables_ruleset_with_and_without_pivots():
    plain = ruleset("eth1", "10.213.250.0/29")
    assert "chain input" not in plain

    spec = PivotRuleSpec(
        interface="pivot0",
        carrier="eth1",
        agent_addr="10.213.77.20",
        listen_port=443,
        cidrs=("10.220.2.0/25", "10.220.2.128/25"),
    )
    with_pivot = ruleset("eth1", "10.213.250.0/29", pivots=[spec])
    assert 'oifname "pivot0" ip daddr { 10.220.2.0/25, 10.220.2.128/25 } accept' in with_pivot
    assert "chain input {" in with_pivot
    assert "type filter hook input priority filter; policy accept;" in with_pivot
    assert 'iifname "eth1" ip saddr 10.213.77.20 tcp dport 443 accept' in with_pivot
    assert "tcp dport 443 drop" in with_pivot


# -- 3. Gate PivotManager: scope trim, route+rule removal, lease expiry -------


def test_pivot_manager_scope_trim_reconcile_and_lease_expiry(tmp_path: Path):
    eng_dir = tmp_path / "eng"
    eng_dir.mkdir()
    scope_file = eng_dir / "scope.yaml"
    scope_file.write_text(SCOPE_YAML, encoding="utf-8")
    scope = ScopeEngine(load_scope(scope_file))

    cmds: list[tuple[str, ...]] = []

    def fake_run(*argv: str, stdin: str | None = None):
        cmds.append(argv)
        if argv[0] == "openssl" and "x509" in argv:
            return 0, "sha256 Fingerprint=AA:BB:CC:DD", ""
        if argv[0] == "openssl" and "req" in argv:
            # Create dummy cert/key files
            for i, a in enumerate(argv):
                if a in ("-keyout", "-out"):
                    Path(argv[i + 1]).write_text("dummy", encoding="utf-8")
            return 0, "", ""
        return 0, "", ""

    now = [100.0]
    procs: list[FakeLigoloProc] = []

    def make_proc(**kwargs):
        p = FakeLigoloProc(**kwargs)
        procs.append(p)
        return p

    mgr = PivotManager(
        run_dir=tmp_path / "run",
        proxy_bin="/fake/proxy",
        run_fn=fake_run,
        process_factory=make_proc,
        low_port_start=0,
        clock=lambda: now[0],
    )
    interfaces = [
        {"ifname": "eth1", "addr_info": [{"family": "inet", "scope": "global", "local": "10.213.77.2", "prefixlen": 24}]},
        {"ifname": "eth0", "addr_info": [{"family": "inet", "scope": "global", "local": "10.213.250.3", "prefixlen": 29}]},
    ]

    view = mgr.start_pivot(
        pivot_id="pivot-1",
        agent_addr="10.213.77.20",
        cidrs=["10.220.2.0/24"],
        carrier="eth1",
        listen_port=443,
        scope=scope,
        interfaces=interfaces,
        control_net="10.213.250.0/29",
        lease_ttl_s=60.0,
    )
    assert view["interface"] == "pivot0"
    assert view["fingerprint"] == "aabbccdd"
    # 10.220.2.99/32 was trimmed out!
    assert "10.220.2.99/32" in view["excluded_cidrs"]
    assert all("10.220.2.99" not in c for c in view["cidrs"])

    # a port no firewall passes is refused for a pivot's own traffic
    with pytest.raises(PivotGateError, match="ports firewalls pass"):
        mgr.start_pivot(
            pivot_id="pivot-2",
            agent_addr="10.213.77.21",
            cidrs=["10.220.2.128/26"],
            carrier="eth1",
            listen_port=11602,
            scope=scope,
            interfaces=interfaces,
            control_net="10.213.250.0/29",
        )

    # Scope tightens to exclude 10.220.2.0/25 -> route AND rule must be removed together!
    tighter = SCOPE_YAML.replace("- 10.220.9.0/24", "- 10.220.2.0/25")
    scope_file.write_text(tighter, encoding="utf-8")
    scope2 = ScopeEngine(load_scope(scope_file))
    cmds.clear()
    changed = mgr.reconcile(scope2, interfaces, "10.213.250.0/29")
    assert changed is True
    assert any(c[:3] == ("ip", "route", "del") for c in cmds)
    assert mgr.views()[0]["cidrs"] == ["10.220.2.128/25"]

    # Lease expires -> tears down proxy + routes + TUN
    now[0] += 65.0
    cmds.clear()
    changed = mgr.reconcile(scope2, interfaces, "10.213.250.0/29")
    assert changed is True
    assert procs[0].stopped is True
    assert mgr.views() == []
    assert ("ip", "link", "del", "pivot0") in cmds


# -- 4. Multi-adapter route checks & derived nmap --unprivileged --------------


def test_route_checks_and_nmap_derived_unprivileged():
    routes = [
        {"dst": "10.213.77.0/24", "dev": "eth1", "type": "unicast"},
        {"dst": "10.220.2.0/25", "dev": "pivot0", "type": "unicast"},
        {"dst": "10.220.2.128/25", "dev": "pivot0", "type": "unicast"},
    ]
    pivots = {"pivot0": ["10.220.2.0/25"]}

    # Approved pivot CIDR passes and classifies as pivot0
    problems, matched = classify_target_routes(["10.220.2.10"], routes, "eth1", pivot_adapters=pivots)
    assert problems == []
    assert matched == {"pivot0"}

    # Witness host in 10.220.2.128/25 (not in pivot0's approved CIDRs) is REFUSED
    problems_w, _ = classify_target_routes(["10.220.2.200"], routes, "eth1", pivot_adapters=pivots)
    assert len(problems_w) == 1
    assert "routed through pivot0" in problems_w[0]

    # Primary adapter target still passes and classifies as eth1
    problems_p, matched_p = classify_target_routes(["10.213.77.10"], routes, "eth1", pivot_adapters=pivots)
    assert problems_p == []
    assert matched_p == {"eth1"}

    # Derived nmap flags
    req_disc = nmap.NmapRequest(mode=nmap.NmapMode.host_discovery, targets=["10.220.2.10"])
    argv_priv = nmap.build_argv(req_disc, unprivileged=False)
    argv_unpriv = nmap.build_argv(req_disc, unprivileged=True)
    assert "--unprivileged" not in argv_priv
    assert "--unprivileged" in argv_unpriv
    assert "-sn" in argv_unpriv

    req_scan = nmap.NmapRequest(mode=nmap.NmapMode.port_scan, targets=["10.220.2.10"], ports=[80])
    assert "-sS" in nmap.build_argv(req_scan, unprivileged=False)
    argv_scan_pivot = nmap.build_argv(req_scan, unprivileged=True)
    assert "--unprivileged" in argv_scan_pivot
    assert "-sT" in argv_scan_pivot
    assert "-sS" not in argv_scan_pivot


def test_dead_pivot_does_not_break_primary_egress_problem():
    info = {
        "reachable": True,
        "egress": {
            "locked": True,
            "selected": "eth1",
            "interface": "eth1",
            "problem": "",
            "pivots": [],
        },
    }
    assert egress_problem("eth1", info) is None


# -- 5. Core lifecycle, REST API, Graph hop node, Kill switch, Gate restart ---


def test_full_pivot_lifecycle_api_graph_kill_and_restart(tmp_path: Path):
    harness, fake_gate = _make_harness(tmp_path)
    app = create_app(harness.settings, runner=harness.runner, gate=fake_gate)
    # Bind test client on localhost (TrustedHostMiddleware) and sign in via /api/setup + /api/login
    client = TestClient(app, base_url="http://localhost:8787")
    setup_tok = app.state.harness.auth.setup_token
    assert client.post("/api/setup", json={"setup_token": setup_tok, "passphrase": "corvus-pivot-test-pass"}).status_code == 200
    login = client.post("/api/login", json={"passphrase": "corvus-pivot-test-pass"})
    assert login.status_code == 200
    headers = {"X-Operator-Token": login.json()["token"]}

    # Propose pivot with partially excluded CIDR (10.220.2.99/32 trimmed out)
    prop = client.post(
        "/api/pivots",
        json={"agent_addr": "10.213.77.20", "cidrs": ["10.220.2.0/24"], "agent_path": "/tmp/agent"},
        headers=headers,
    )
    assert prop.status_code == 200, prop.text
    p = prop.json()
    pid = p["id"]
    assert p["status"] == "pending_approval"
    assert "10.220.2.99/32" in p["excluded_cidrs"]
    assert p["fingerprint"] == "a" * 64
    assert "-reconnect=false" in p["agent_commands"]["linux"]

    # Operator explicitly approves pivot -> waiting_agent
    appr = client.post(f"/api/pivots/{pid}/approve", json={}, headers=headers)
    assert appr.status_code == 200, appr.text
    assert appr.json()["status"] == "waiting_agent"
    assert appr.json()["interface"] == "pivot0"

    # Simulate agent joining on gate -> sync marks active + Graph shows pivot hop node
    fake_gate.live[pid]["state"] = "active"
    fake_gate.live[pid]["agent_info"] = {"agent_id": "abc123", "remote": "10.213.77.20:44444"}
    app.state.harness.store.hosts["10.213.77.20"] = {"address": "10.213.77.20", "state": "up", "ports": {}}
    app.state.harness.store.hosts["10.220.2.10"] = {"address": "10.220.2.10", "state": "up", "ports": {}}
    listed = client.get("/api/pivots", headers=headers).json()["pivots"]
    assert listed[0]["status"] == "active"

    graph = client.get("/api/graph", headers=headers).json()
    vantage_node = next(n for n in graph["nodes"] if n["id"] == "vantage:runner")
    assert vantage_node["label"] == "Nest"
    pivot_nodes = [n for n in graph["nodes"] if n["kind"] == "pivot"]
    assert len(pivot_nodes) == 1
    assert pivot_nodes[0]["label"] == "Perch · 10.213.77.20"
    pnode_id = pivot_nodes[0]["id"]
    assert {"source": "host:10.213.77.20", "target": pnode_id} in graph["edges"]
    assert {"source": pnode_id, "target": "host:10.220.2.10"} in graph["edges"]

    # Simulate gate restart (live pivot vanishes from gate) -> reconciles as `lost`
    fake_gate.live.clear()
    listed_after_restart = client.get("/api/pivots", headers=headers).json()["pivots"]
    assert listed_after_restart[0]["status"] == "lost"

    # Mark binary removed closes Left open entry
    rem = client.post(f"/api/pivots/{pid}/agent-removed", headers=headers)
    assert rem.status_code == 200
    assert rem.json()["agent_removed"] is True

    # Start a fresh pivot, then fire kill switch -> tears down pivot on gate!
    prop2 = client.post(
        "/api/pivots",
        json={"agent_addr": "10.213.77.20", "cidrs": ["10.220.2.0/28"]},
        headers=headers,
    )
    pid2 = prop2.json()["id"]
    assert client.post(f"/api/pivots/{pid2}/approve", json={}, headers=headers).status_code == 200
    assert pid2 in fake_gate.live
    kill = client.post("/api/killswitch", json={"engaged": True}, headers=headers)
    assert kill.status_code == 200
    assert fake_gate.stop_all_calls >= 1
    assert pid2 not in fake_gate.live
    assert app.state.harness.pivots.get(pid2).status is PivotStatus.stopped


def test_runner_derives_unprivileged_nmap_on_pivot_and_refuses_witness_host(tmp_path: Path, monkeypatch):
    eng_dir = tmp_path / "eng"
    eng_dir.mkdir()
    (eng_dir / "scope.yaml").write_text(SCOPE_YAML, encoding="utf-8")
    settings = Settings(engagement_dir=eng_dir, data_dir=tmp_path / "data")

    async def fake_gate():
        return {
            "locked": True,
            "selected": "eth1",
            "interface": "eth1",
            "problem": "",
            "generation": 1,
            "pivots": [
                {
                    "id": "pivot-1",
                    "interface": "pivot0",
                    "cidrs": ["10.220.2.0/25"],
                    "state": "active",
                }
            ],
        }

    async def fake_routes():
        return [
            {"dst": "10.213.77.0/24", "dev": "eth1", "type": "unicast"},
            {"dst": "10.220.2.0/25", "dev": "pivot0", "type": "unicast"},
            {"dst": "10.220.2.128/25", "dev": "pivot0", "type": "unicast"},
        ]

    # Stub subprocess exec so we inspect exact argv without actually invoking nmap
    class _DummyProc:
        returncode = 0
        pid = None

        class _EOF:
            async def readline(self):
                return b""

            async def read(self):
                return b""

        stdout = _EOF()
        stderr = _EOF()

        async def wait(self):
            return 0

        def kill(self):
            pass

    async def fake_exec(*args, **kwargs):
        return _DummyProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    runner_app = create_runner_app(settings, gate=fake_gate, routes=fake_routes)
    rc = TestClient(runner_app)

    # 1. Target inside pivot0's approved CIDR -> --unprivileged + -sT, NO -e eth1, NO -sS
    r_piv = rc.post("/jobs", json={"mode": "port_scan", "targets": ["10.220.2.10"], "ports": [80]})
    assert r_piv.status_code == 200, r_piv.text
    argv_piv = r_piv.json()["argv"]
    assert "--unprivileged" in argv_piv
    assert "-sT" in argv_piv
    assert "-sS" not in argv_piv
    assert "-e" not in argv_piv

    # 2. Out-of-slice witness host routed through pivot0 -> 409 refusal
    r_wit = rc.post("/jobs", json={"mode": "port_scan", "targets": ["10.220.2.200"], "ports": [80]})
    assert r_wit.status_code == 409
    assert "egress lock" in r_wit.text

    # 3. Primary adapter target -> privileged -sS + -e eth1
    r_pri = rc.post("/jobs", json={"mode": "port_scan", "targets": ["10.213.77.10"], "ports": [80]})
    assert r_pri.status_code == 200, r_pri.text
    argv_pri = r_pri.json()["argv"]
    assert "--unprivileged" not in argv_pri
    assert "-sS" in argv_pri
    assert "-e" in argv_pri and "eth1" in argv_pri



# -- 6. Ending the proxy without a signal --------------------------------------------------------------


@pytest.mark.skipif(sys.platform == "win32", reason="a POSIX terminal: the gate runs on Linux")
def test_stop_ends_the_proxy_through_its_terminal_and_never_blocks():
    """The proxy runs as another uid and the gate has no CAP_KILL, so stop() sends it nothing: it
    closes the terminal the proxy leads a session on, which hangs it up, and waits in bounded
    time. (The first version killed and then waited without a limit; on a demoted proxy the kill
    was refused and the gate hung with its lock held -- found by lab/pivot/selftest.py.)"""
    import pty
    import time as _time
    from collections import deque

    pid, fd = pty.fork()
    if pid == 0:  # pragma: no cover - the child
        os.execv("/bin/sh", ["/bin/sh", "-c", "exec sleep 60"])
    proxy = object.__new__(LigoloProcess)
    proxy.binary, proxy.pid, proxy.fd = "/bin/sh", pid, fd
    proxy.state, proxy.problem, proxy.agent_info, proxy.log = "active", "", {}, deque(maxlen=40)
    proxy._stop_event, proxy._thread, proxy._attached = threading.Event(), None, False

    started = _time.monotonic()
    proxy.stop()
    assert _time.monotonic() - started < LigoloProcess.STOP_GRACE_S
    assert proxy.pid is None and proxy.fd is None and proxy.state == "stopped"
    with pytest.raises(ChildProcessError):
        os.waitpid(pid, os.WNOHANG)  # reaped: it is gone


def test_a_proxy_that_will_not_end_stays_on_show(tmp_path: Path):
    """If the proxy outlived its terminal, its pid stays on the manager's list until it is gone, so
    the gate can say so and go on working."""
    manager = PivotManager(run_dir=tmp_path, proxy_bin="/fake/proxy", process_factory=FakeLigoloProc)
    process = FakeLigoloProc()
    process.pid = os.getpid()  # never this test's child: nothing can make it "end" here
    manager._note_stubborn(process)
    assert manager.stubborn == [os.getpid()]


def test_a_route_into_a_pivot_that_is_not_up_says_so(tmp_path: Path):
    from turboharness.runner import _not_up

    problem = "10.220.2.10: routed through pivot0 (10.220.2.0/25), not eth1"
    assert "whose tunnel is not up (gate: waiting agent)" in _not_up(problem, {"pivot0": "waiting_agent"})
    assert _not_up(problem, {"pivot0": "active"}) == problem            # a live pivot: the message stands
    assert _not_up("10.220.2.10: no route", {"pivot0": "waiting_agent"}) == "10.220.2.10: no route"


# -- 7. the ssh transport --------------------------------------------------------------------------------

KEY = "AAAAC3NzaC1lZDI1NTE5AAAAIJ19i2EUkVoGR9gIlptspIpWP6raVfT6uYFzLCruvWmw"  # ssh-keygen -t ed25519, 2026-12-12
FP = "SHA256:96z78iVQ2Amw1c1IO9Mk/dgbcCIDqY2MWbVdc5LEt1I"                    # what `ssh-keygen -lf` printed for it
PASSWORD = "Jump-P@ss-9"


class FakePivotSsh:
    """The pivot-ssh service for the core's tests: tunnels it is told to carry."""

    def __init__(self) -> None:
        self.tunnels: dict[str, dict] = {}
        self.started: list[dict] = []
        self.stopped: list[str] = []
        self.fail_with = ""

    async def start(self, **body) -> dict:
        if self.fail_with:
            raise GateClientError(self.fail_with)
        self.started.append(body)
        self.tunnels[body["pivot_id"]] = {"id": body["pivot_id"], "state": "connected", "method": "publickey" if body.get("key") else "password",
                                          "user": body["user"], "problem": "", "log": []}
        return self.tunnels[body["pivot_id"]]

    async def list_tunnels(self) -> list[dict]:
        return list(self.tunnels.values())

    async def stop(self, pivot_id: str) -> dict:
        self.stopped.append(pivot_id)
        self.tunnels.pop(pivot_id, None)
        return {"id": pivot_id, "stopped": True}

    async def stop_all(self) -> dict:
        for pivot_id in list(self.tunnels):
            await self.stop(pivot_id)
        return {"stopped": True}


def _ssh_harness(tmp_path: Path, runner) -> tuple[Harness, FakeGateClient, FakePivotSsh]:
    harness, gate = _make_harness(tmp_path)
    harness.runner = runner
    harness.pivot_ssh = FakePivotSsh()
    harness.settings = harness.settings.model_copy(update={"pivot_ctl_sock": "/run/corvus-pivot/ctl.sock"})
    return harness, gate, harness.pivot_ssh


def _sign_in(c) -> dict:
    setup_tok = c.app.state.harness.auth.setup_token
    assert c.post("/api/setup", json={"setup_token": setup_tok, "passphrase": "corvus-pivot-test-pass"}).status_code == 200
    login = c.post("/api/login", json={"passphrase": "corvus-pivot-test-pass"})
    return {"X-Operator-Token": login.json()["token"]}


def test_the_host_key_scan_is_read_as_ssh_keyscan_writes_it():
    # the line ssh-keyscan prints: `<host> <type> <key>`, comments first, a [host]:port for a non-22 port
    text = f"# 10.213.77.20:22 SSH-2.0-OpenSSH_9.2\n10.213.77.20 ssh-ed25519 {KEY}\n10.213.77.20 ssh-rsa AAAAB3NzaC1yc2Ebad\n"
    (found,) = parse_keyscan(text, "10.213.77.20")
    assert found == {"type": "ssh-ed25519", "key": KEY, "fingerprint": FP}
    assert found["fingerprint"] == fingerprint("ssh-ed25519", KEY) == FP  # pinned against ssh-keygen -lf
    assert parse_keyscan(f"[10.213.77.20]:2222 ssh-ed25519 {KEY}", "10.213.77.20", 22) == []
    assert parse_keyscan(f"[10.213.77.20]:2222 ssh-ed25519 {KEY}", "10.213.77.20", 2222)[0]["key"] == KEY
    assert parse_keyscan("10.213.77.20 ssh-ed25519 not!base64", "10.213.77.20") == []
    assert keyscan_argv(KeyscanRequest(host="10.213.77.20 ", port=2222)) == [
        "ssh-keyscan", "-T", "5", "-p", "2222", "-t", "ed25519,ecdsa,rsa", "10.213.77.20"]


def test_the_tunnel_request_refuses_what_it_must():
    good = dict(pivot_id="pivot-1", interface="pivot0", socks_port=10800, host="10.213.77.20", user="jdoe",
                password=PASSWORD, host_key={"type": "ssh-ed25519", "key": KEY})
    assert StartBody(**good).host_key.fingerprint() == FP
    key_login = StartBody(**{**good, "password": None, "key": "-----BEGIN OPENSSH PRIVATE KEY-----\n"})
    assert key_login.method if hasattr(key_login, "method") else key_login.key.startswith("-----")  # a key is a login too
    for change in ({"password": None},
                   {"interface": "tun0"}, {"host": "ws01.corp.example"}, {"host_key": {"type": "ssh-ed25519", "key": "AAAA"}},
                   {"host_key": {"type": "ssh-dss", "key": KEY}}, {"user": "-oProxyCommand=x"}, {"password": ""}):
        with pytest.raises(ValidationError):
            StartBody(**{**good, **change})
    with pytest.raises(ValidationError):
        HostKey(type="ssh-ed25519", key=KEY + "!")  # not base64


def test_the_rules_of_an_ssh_pivot_close_the_socks_port_to_every_other_uid():
    ssh = PivotRuleSpec(interface="pivot0", carrier="eth1", agent_addr="10.213.77.20", listen_port=22,
                        cidrs=("10.220.2.0/25",), transport="ssh", socks_port=10800)
    text = ruleset("eth1", "10.213.250.0/29", "10.213.77.0/24", (), (), [ssh])
    lines = [line.strip() for line in text.splitlines()]
    # before the line that takes loopback for everyone, and before the one that takes the adapter
    at = {line: n for n, line in enumerate(lines)}
    assert at['oifname "lo" tcp dport 10800 meta skuid 65533 accept'] < at['oifname "lo" tcp dport 10800 drop'] < at['oifname "lo" accept']
    only = at['oifname "eth1" meta skuid 65533 ip daddr != 10.213.77.20 drop']
    assert only < at['oifname "eth1" meta skuid 65533 meta nfproto ipv6 drop'] < at['oifname "eth1" meta skuid 65533 meta l4proto != tcp drop']
    assert at['oifname "eth1" meta skuid 65533 tcp dport != 22 drop'] < at['oifname "eth1" ip saddr 10.213.77.0/24 accept']
    assert 'oifname "pivot0" meta skuid 65533 drop' in lines  # the ssh client sends nothing into the segment it opened
    assert 'oifname "pivot0" ip daddr 10.220.2.0/25 accept' in lines
    assert "chain input" not in text  # nothing calls in: the harness dials the jump host
    assert lines.index('counter name blocked drop') > only
    # with no pivot at all, both tunnel uids are still dropped on the adapter: a transport not in
    # use, or a tunnel process that outlived its pivot, never falls through to the line for everyone
    idle = [line.strip() for line in ruleset("eth1", "10.213.250.0/29", "10.213.77.0/24").splitlines()]
    assert 'oifname "eth1" meta skuid 65533 drop' in idle and 'oifname "eth1" meta skuid 65534 drop' in idle
    assert idle.index('oifname "eth1" meta skuid 65533 drop') < idle.index('oifname "eth1" ip saddr 10.213.77.0/24 accept')


def test_the_gate_makes_an_ssh_pivots_tun_and_starts_nothing(tmp_path: Path):
    cmds: list[tuple[str, ...]] = []

    def fake_run(*argv: str, stdin: str | None = None):
        cmds.append(argv)
        return 0, "", ""

    procs: list[FakeLigoloProc] = []
    mgr = PivotManager(run_dir=tmp_path, proxy_bin="/fake/proxy", run_fn=fake_run, process_factory=lambda **kw: procs.append(FakeLigoloProc(**kw)) or procs[-1], low_port_start=0)
    scope = ScopeEngine(load_scope(_scope_file(tmp_path)))
    interfaces = [{"ifname": "eth1", "addr_info": [{"family": "inet", "scope": "global", "local": "10.213.77.2", "prefixlen": 24}]}]
    view = mgr.start_pivot(pivot_id="pivot-1", agent_addr="10.213.77.20", cidrs=["10.220.2.0/24"], carrier="eth1", listen_port=0,
                           transport="ssh", scope=scope, interfaces=interfaces, control_net="10.213.250.0/29")
    assert view["transport"] == "ssh" and view["socks_port"] == 10800 and view["state"] == "waiting_agent"
    assert procs == []  # no proxy: the tunnel is carried elsewhere
    # the TUN is the pivot-ssh uid's, plain (no vnet_hdr: pivot-tun reads it itself), with a large MTU and an address
    assert ("ip", "tuntap", "add", "dev", "pivot0", "mode", "tun", "user", "65533") in cmds
    assert ("ip", "link", "set", "pivot0", "mtu", "60000") in cmds
    assert ("ip", "addr", "add", "198.18.0.1/30", "dev", "pivot0") in cmds
    assert any(cmd[:3] == ("ip", "route", "replace") and cmd[-2:] == ("dev", "pivot0") for cmd in cmds)
    assert all("10.220.2.99" not in " ".join(cmd) or len(cmd[3].split(".")) == 4 and cmd[3].endswith("/32") is False for cmd in cmds if cmd[:3] == ("ip", "route", "replace"))
    # until the core reports the login, a job into it is refused; then it is active; lost takes it down
    assert mgr.rule_specs()[0].transport == "ssh" and mgr.rule_specs()[0].socks_port == 10800
    assert mgr.set_state("pivot-1", "active")["state"] == "active"
    cmds.clear()
    assert mgr.set_state("pivot-1", "lost")["state"] == "lost" and mgr.views() == []
    assert ("ip", "link", "del", "pivot0") in cmds
    with pytest.raises(PivotGateError, match="one of"):
        mgr.start_pivot(pivot_id="pivot-2", agent_addr="10.213.77.20", cidrs=["10.220.2.0/24"], carrier="eth1", listen_port=0,
                        transport="wireguard", scope=scope, interfaces=interfaces, control_net="10.213.250.0/29")


def _scope_file(tmp_path: Path) -> Path:
    eng = tmp_path / "eng"
    eng.mkdir(exist_ok=True)
    path = eng / "scope.yaml"
    path.write_text(SCOPE_YAML, encoding="utf-8")
    return path


def test_an_ssh_pivot_needs_the_operator_to_confirm_a_host_key_and_keeps_the_login_off_every_record(settings, runner):
    harness, gate, service = _ssh_harness(settings.data_dir.parent, runner)
    app = create_app(harness.settings, runner=harness.runner, gate=gate)
    app.state.harness.pivot_ssh = service
    harness = app.state.harness
    client = TestClient(app, base_url="http://localhost:8787")
    headers = _sign_in(client)
    harness.loot.unlock("corvus-pivot-test-pass")
    good = harness.loot.add_manual("password", PASSWORD, account="jdoe")["id"]
    node = harness.loot.add_manual("key", "not-a-private-key", account="jdoe")["id"]

    def propose(credential: str, **more):
        return client.post("/api/pivots", headers=headers, json={
            "agent_addr": "10.213.77.20", "cidrs": ["10.220.2.0/24"], "transport": "ssh", "ssh_user": "jdoe",
            "credential_id": credential, **more})

    refused = propose(node)                 # a key the depot holds that is no private key: said now, not after approval
    assert refused.status_code == 200 and refused.json()["status"] == "pending_approval"  # the kind is right; the value is checked at the login
    assert propose("loot-nope").status_code == 422 and "unknown depot item" in propose("loot-nope").json()["detail"]
    assert propose(good, ssh_user="").status_code == 422
    card = propose(good).json()
    assert card["kind"] == "ssh" and card["status"] == "pending_approval" and card["agent_commands"] == {}
    assert [(k["type"], k["fingerprint"]) for k in card["host_keys"]] == [("ssh-ed25519", FP)]
    assert PASSWORD not in str(card) and harness.pivots.get(card["id"]).credential_id == good
    pid = card["id"]

    no_key = client.post(f"/api/pivots/{pid}/approve", headers=headers, json={})
    assert no_key.status_code == 409 and "host_key" in no_key.json()["detail"]
    other = client.post(f"/api/pivots/{pid}/approve", headers=headers, json={"host_key": "SHA256:" + "A" * 43})
    assert other.status_code == 409 and service.started == [] and gate.starts == []

    approved = client.post(f"/api/pivots/{pid}/approve", headers=headers, json={"host_key": FP})
    assert approved.status_code == 200, approved.text
    body = approved.json()
    assert body["status"] == "active" and body["interface"] == "pivot0" and body["host_key"]["fingerprint"] == FP
    # the gate made the TUN and was told the tunnel is up; pivot-ssh got the login once, over its own socket
    assert gate.starts == [{"id": pid, "transport": "ssh", "via_pivot": ""}] and gate.reports == [(pid, "active")]
    (sent,) = service.started
    assert sent["password"] == PASSWORD and sent["key"] is None and sent["interface"] == "pivot0" and sent["socks_port"] == 10800
    assert sent["host"] == "10.213.77.20" and sent["user"] == "jdoe" and sent["port"] == 22
    assert sent["host_key"] == {"type": "ssh-ed25519", "key": KEY}
    # the login is in no record: not the session, the plan store, the evidence log, the answer
    everything = json.dumps(body) + (harness.dir / "evidence.jsonl").read_text(encoding="utf-8") + (harness.dir / "pivots.json").read_text(encoding="utf-8")
    assert PASSWORD not in everything and KEY in everything  # the host's public key is public; the login is not
    assert harness.pivots.get(pid).agent_removed is True and harness.pivots.leftovers() == []  # nothing was put on the jump host
    reads = [row for row in harness.evidence.read() if row["kind"] == "loot_read"]
    assert [row["payload"]["items"] for row in reads][-1] == [good]

    # the tunnel ends on the jump host: the next sync takes the pivot down on the gate and says why
    service.tunnels[pid] = {**service.tunnels[pid], "state": "lost", "problem": "the ssh connection ended: Permission denied"}
    listed = client.get("/api/pivots", headers=headers).json()["pivots"]
    this = next(p for p in listed if p["id"] == pid)
    assert this["status"] == "lost" and "Permission denied" in this["note"] and pid not in gate.live


def test_a_failed_login_leaves_no_tunnel_and_the_stop_ends_the_session_first(settings, runner):
    harness, gate, service = _ssh_harness(settings.data_dir.parent, runner)
    app = create_app(harness.settings, runner=harness.runner, gate=gate)
    harness = app.state.harness
    harness.pivot_ssh = service = FakePivotSsh()
    client = TestClient(app, base_url="http://localhost:8787")
    headers = _sign_in(client)
    harness.loot.unlock("corvus-pivot-test-pass")
    good = harness.loot.add_manual("password", PASSWORD, account="jdoe")["id"]

    def propose() -> dict:
        return client.post("/api/pivots", headers=headers, json={
            "agent_addr": "10.213.77.20", "cidrs": ["10.220.2.0/24"], "transport": "ssh", "ssh_user": "jdoe",
            "credential_id": good}).json()

    service.fail_with = "ssh is not in this image"
    pid = propose()["id"]
    failed = client.post(f"/api/pivots/{pid}/approve", headers=headers, json={"host_key": FP})
    assert failed.status_code == 409 and "could not be started" in failed.json()["detail"]
    assert harness.pivots.get(pid).status is PivotStatus.failed and gate.live == {} and pid in service.stopped

    service.fail_with = ""
    pid = propose()["id"]

    async def start_then_lose(**body):  # the tunnel is accepted, and ends before the login
        await FakePivotSsh.start(service, **body)
        service.tunnels[body["pivot_id"]].update(state="lost", problem="ssh ended before the login: Permission denied (password)")

    service.start = start_then_lose
    failed = client.post(f"/api/pivots/{pid}/approve", headers=headers, json={"host_key": FP})
    assert failed.status_code == 409 and "Permission denied" in failed.json()["detail"]
    assert "did not come up" in failed.json()["detail"] and gate.live == {} and harness.pivots.get(pid).status is PivotStatus.failed

    service.start = FakePivotSsh.start.__get__(service)
    pid = propose()["id"]
    assert client.post(f"/api/pivots/{pid}/approve", headers=headers, json={"host_key": FP}).json()["status"] == "active"
    events: list[str] = []
    service.stop = lambda pivot_id: (events.append(f"ssh {pivot_id}"), FakePivotSsh.stop(service, pivot_id))[1]
    original = gate.stop_pivot

    async def gate_stop(pivot_id):
        events.append(f"gate {pivot_id}")
        return await original(pivot_id)

    gate.stop_pivot = gate_stop
    assert client.post(f"/api/pivots/{pid}/stop", headers=headers).json()["status"] == "stopped"
    assert events == [f"ssh {pid}", f"gate {pid}"]  # the session on the jump host ends before its TUN goes
    assert PASSWORD not in (harness.dir / "evidence.jsonl").read_text(encoding="utf-8")


def test_without_the_pivot_ssh_service_only_ligolo_pivots_can_be_made(settings, runner):
    harness, gate = _make_harness(settings.data_dir.parent)
    app = create_app(harness.settings, runner=runner, gate=gate)
    client = TestClient(app, base_url="http://localhost:8787")
    headers = _sign_in(client)
    refused = client.post("/api/pivots", headers=headers, json={
        "agent_addr": "10.213.77.20", "cidrs": ["10.220.2.0/24"], "transport": "ssh", "ssh_user": "jdoe", "credential_id": "loot-1"})
    assert refused.status_code == 422 and "pivot-ssh service is not configured" in refused.json()["detail"]


def test_the_runner_reads_the_host_keys_with_one_keyscan_and_nothing_else(tmp_path: Path, monkeypatch):
    import turboharness.runner as runner_module

    (tmp_path / "scope.yaml").write_text(SCOPE_YAML, encoding="utf-8")
    settings = Settings(engagement_dir=tmp_path, data_dir=tmp_path / "data")
    spawns: list[list[str]] = []

    async def fake_gate():
        return {"locked": True, "selected": "eth1", "interface": "eth1", "problem": "", "generation": 1, "pivots": []}

    async def fake_routes():
        return [{"dst": "10.213.77.0/24", "dev": "eth1"}]

    class Proc:
        returncode = 0

        def __init__(self, out: str) -> None:
            self.out = out.encode()

        async def communicate(self):
            return self.out, b""

    async def fake_exec(*argv, **kwargs):
        spawns.append(list(argv))
        return Proc(f"# 10.213.77.20:22 SSH-2.0-OpenSSH_9.2\r\n10.213.77.20 ssh-ed25519 {KEY}\r\n")

    monkeypatch.setattr(runner_module.asyncio, "create_subprocess_exec", fake_exec)
    rc = TestClient(create_runner_app(settings, gate=fake_gate, routes=fake_routes))

    started = rc.post("/keyscan", json={"host": "10.213.77.20"})
    assert started.status_code == 200, started.text
    state = rc.get(f"/jobs/{started.json()['id']}").json()
    assert state["status"] == "done", state.get("stderr")
    assert state["keyscan"]["host_keys"] == [{"type": "ssh-ed25519", "key": KEY, "fingerprint": FP}]
    assert spawns == [["ssh-keyscan", "-T", "5", "-p", "22", "-t", "ed25519,ecdsa,rsa", "10.213.77.20"]]
    assert rc.post("/keyscan", json={"host": "10.9.9.9"}).status_code == 403  # a passive lookup: allowed outright, or not run
    assert rc.post("/keyscan", json={"host": "ws01.corp.example"}).status_code == 422


# -- 8. the TUN stack: honest about the handshake --------------------------------------------------------

CLIENT, SERVER = "198.18.0.1", "10.0.0.5"



def test_the_runner_refuses_when_the_gate_locks_another_adapter_than_the_scope_names(tmp_path: Path, monkeypatch):
    """The core compares the two when a plan is made. The runner did not, and it holds the scope
    as it is now while the gate read it a moment ago: in the seconds after an engagement is
    switched, a target of the new one could have left through the old one's tunnel."""
    import turboharness.runner as runner_module

    (tmp_path / "scope.yaml").write_text(SCOPE_YAML, encoding="utf-8")  # the adapter is eth1
    settings = Settings(engagement_dir=tmp_path, data_dir=tmp_path / "data")

    async def other_tunnel():
        return {"locked": True, "selected": "tun0", "interface": "eth1", "problem": "", "generation": 1, "pivots": []}

    async def routes():
        return [{"dst": "10.213.77.0/24", "dev": "eth1"}]

    rc = TestClient(create_runner_app(settings, gate=other_tunnel, routes=routes))
    started = rc.post("/keyscan", json={"host": "10.213.77.20"})
    assert started.status_code == 409 and "the scope says 'eth1'" in started.json()["detail"], started.text

def _ip(text: str) -> bytes:
    return __import__("socket").inet_aton(text)


class _FakeProxy:
    """The ssh client's SOCKS5 listener, as the stack talks to it: an asyncio reader/writer pair."""

    def __init__(self, reply_code: int = 0, stream: bytes = b"") -> None:
        bound = b"\x7f\x00\x00\x01\x00\x00"  # the address and port the proxy reports: 4 and 2 bytes
        self.to_read = asyncio.StreamReader()
        self.to_read.feed_data(b"\x05\x00" + bytes([5, reply_code, 0, 1]) + bound + stream)
        self.to_read.feed_eof()
        self.sent = bytearray()

    def writer(self):
        stack = self

        class Writer:
            def write(self, data): stack.sent += data

            async def drain(self): await asyncio.sleep(0)

            def write_eof(self): pass

            def close(self): pass

        return Writer()

    async def open(self, host, port):
        await asyncio.sleep(0)
        return self.to_read, self.writer()


def _stack(written: list) -> "PivotTun":
    from turboharness import pivot_tun

    stack = pivot_tun.TunStack("pivot0", ("127.0.0.1", 10800), fd=-1)
    stack.write = written.append
    return stack


def _segment(stack, port: int, seq: int, flags: int, payload: bytes = b"", ack: int = 0, win: int = 65535):
    from turboharness import pivot_tun

    stack.handle(pivot_tun.build(_ip(CLIENT), _ip(SERVER), 40000, port, seq, ack, flags, win, payload, mss=1460))


def test_the_stack_answers_a_syn_with_what_the_proxy_found(monkeypatch):
    """The whole point of pivot-tun: a SYN is answered only after the proxy connected, and a
    refusal reaches the application as one (as RST|ACK: a bare RST is ignored in SYN-SENT)."""
    from turboharness import pivot_tun

    async def scenario():
        written: list = []
        stack = _stack(written)
        proxies: list[_FakeProxy] = []

        async def open_connection(host, port):
            proxies.append(_FakeProxy(0, b"hello"))
            return await proxies[-1].open(host, port)

        monkeypatch.setattr(pivot_tun.asyncio, "open_connection", open_connection)
        _segment(stack, 445, 1000, 0x02)
        await asyncio.sleep(0.01)
        # nothing was answered before the proxy did; what went to the proxy is one SOCKS5 CONNECT
        (synack,) = written
        reply = pivot_tun.Packet(synack)
        assert reply.flags == 0x12 and reply.ack == 1001 and reply.window == pivot_tun.RCV_WINDOW
        assert reply.src == _ip(SERVER) and reply.dst == _ip(CLIENT) and reply.sport == 445
        assert bytes(proxies[0].sent) == b"\x05\x01\x00" + b"\x05\x01\x00\x01" + _ip(SERVER) + b"\x01\xbd"
        # the application completes the handshake (nothing is sent to it before it has a window)
        _segment(stack, 445, 1001, 0x10, ack=reply.seq + 1, win=50000)
        # the proxy's stream reaches the application as data; the six bytes of its reply do not
        await asyncio.sleep(0.01)
        data = b"".join(pivot_tun.Packet(p).payload for p in written[1:])
        assert data == b"hello"
        flow = stack.flows[(_ip(CLIENT), _ip(SERVER), 40000, 445)]
        assert flow.rcv_nxt == 1001 and flow.joined

        # the proxy could not connect: RST|ACK, with the application's own sequence plus one
        written.clear()
        stack.flows.clear()

        async def refused(host, port):
            proxies.append(_FakeProxy(5))
            return await proxies[-1].open(host, port)

        monkeypatch.setattr(pivot_tun.asyncio, "open_connection", refused)
        _segment(stack, 3389, 2000, 0x02)
        await asyncio.sleep(0.01)
        (rst,) = written
        reset = pivot_tun.Packet(rst)
        assert reset.flags == 0x14 and reset.seq == 0 and reset.ack == 2001
        assert stack.flows == {}  # a retransmitted SYN asks again: it is answered the same way

        # the proxy's listener itself is gone (the ssh client died): that says nothing about the
        # port on the target, so the application gets silence ("filtered"), not "closed"
        async def dead(host, port):
            raise ConnectionRefusedError(111, "Connection refused")

        monkeypatch.setattr(pivot_tun.asyncio, "open_connection", dead)
        written.clear()
        _segment(stack, 22, 3000, 0x02)
        await asyncio.sleep(0.01)
        assert written == []

        # a segment of a connection the stack does not have: said so, not ignored
        written.clear()
        _segment(stack, 445, 9000, 0x18, b"late", ack=7000)
        (rst,) = written
        assert pivot_tun.Packet(rst).flags == 0x14 and pivot_tun.Packet(rst).seq == 7000 and pivot_tun.Packet(rst).ack == 9004

    asyncio.run(scenario())


def test_the_stack_carries_data_both_ways_with_backpressure_and_passes_a_fin(monkeypatch):
    from turboharness import pivot_tun

    async def scenario():
        written: list = []
        stack = _stack(written)
        remote = asyncio.StreamReader()
        sent = bytearray()

        class Writer:
            def write(self, data): sent.extend(data)

            async def drain(self): await asyncio.sleep(0)

            def write_eof(self): sent.extend(b"<EOF>")

            def close(self): pass

        async def open_connection(host, port):
            await asyncio.sleep(0)
            reader = asyncio.StreamReader()
            reader.feed_data(b"\x05\x00\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            return reader, Writer()

        monkeypatch.setattr(pivot_tun.asyncio, "open_connection", open_connection)
        _segment(stack, 445, 1000, 0x02)
        await asyncio.sleep(0.01)
        flow = stack.flows[(_ip(CLIENT), _ip(SERVER), 40000, 445)]
        flow.reader = remote  # from here the proxy says what `remote` says
        # the application's handshake ACK, then a request in two segments
        _segment(stack, 445, 1001, 0x10, ack=flow.snd_nxt, win=50000)
        _segment(stack, 445, 1001, 0x18, b"GET / ", ack=flow.snd_nxt, win=50000)
        _segment(stack, 445, 1007, 0x18, b"x HTTP/1.0", ack=flow.snd_nxt, win=50000)
        await asyncio.sleep(0.02)
        socks = b"\x05\x01\x00\x05\x01\x00\x01" + _ip(SERVER) + b"\x01\xbd"  # the handshake, then the stream
        assert bytes(sent) == socks + b"GET / x HTTP/1.0" and flow.rcv_nxt == 1017
        # the window shrank by what was queued, and is whole again once the proxy took it
        acks = [pivot_tun.Packet(p) for p in written[1:]]
        # each segment is acknowledged as it is queued, and once more when the proxy has taken it
        assert [a.ack for a in acks] == [1001, 1007, 1017, 1017] and acks[-1].window == pivot_tun.RCV_WINDOW
        # the proxy answers more than one segment's worth: it arrives in MSS-sized pieces, in order
        written.clear()
        body = bytes(range(256)) * 20  # 5120 bytes: four segments of 1460 or less
        remote.feed_data(body)
        await asyncio.sleep(0.02)
        pieces = [pivot_tun.Packet(p) for p in written if pivot_tun.Packet(p).payload]
        assert b"".join(p.payload for p in pieces) == body and all(len(p.payload) <= 1460 for p in pieces)
        assert all(p.flags & 0x10 for p in pieces) and pieces[0].seq == flow.snd_una
        # the application acknowledges it, then closes: the proxy's side is closed after it
        _segment(stack, 445, 1017, 0x11, ack=pieces[-1].seq + len(pieces[-1].payload), win=50000)  # FIN|ACK
        await asyncio.sleep(0.02)
        assert bytes(sent).endswith(b"<EOF>") and flow.fin_seen
        # the proxy closes too: the application gets a FIN, acknowledges it, and the flow is done
        remote.feed_eof()
        await asyncio.sleep(0.02)
        fins = [pivot_tun.Packet(p) for p in written if pivot_tun.Packet(p).flags & 0x01]
        assert len(fins) == 1 and fins[0].flags & 0x10
        _segment(stack, 445, 1017, 0x10, ack=fins[0].seq + 1, win=50000)
        assert flow.fin_acked and flow.closed_at is not None
        # a retransmitted FIN after that is still acknowledged, and then the flow is forgotten
        written.clear()
        _segment(stack, 445, 1017, 0x11, ack=fins[0].seq + 1, win=50000)
        assert [pivot_tun.Packet(p).flags for p in written] == [0x10]
        stack.sweep()
        assert len(stack.flows) == 1
        flow.closed_at = 0
        stack.sweep()
        assert stack.flows == {}

    asyncio.run(scenario())


def test_what_the_stack_does_not_carry_is_dropped_and_never_answered():
    from turboharness import pivot_tun

    stack = _stack([])
    udp = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 29, 1, 0, 64, 17, 0, _ip(CLIENT), _ip(SERVER)) + b"\x00" * 9
    stack.handle(udp)                         # UDP: the ssh client's -D carries TCP only
    stack.handle(b"\x45\x00\x00\x14")     # too short to be anything
    stack.handle(b"")                         # nothing
    assert stack.flows == {}


def test_the_stack_forgets_a_connection_one_side_never_closes_and_keeps_answering_a_lost_handshake(monkeypatch):
    """Three things a lab's happy path never meets: the proxy closes and the application never
    does (the flow must not stay for good); the first SYN-ACK is lost (the application's
    retransmitted SYN must get it again); and a port scan of a host nothing answers (it must not
    hold one proxy session per port open)."""
    from turboharness import pivot_tun

    async def scenario():
        written: list = []
        stack = _stack(written)

        async def open_connection(host, port):
            await asyncio.sleep(0)
            reader = asyncio.StreamReader()
            reader.feed_data(b"\x05\x00\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            return reader, _FakeProxy().writer()

        monkeypatch.setattr(pivot_tun.asyncio, "open_connection", open_connection)
        _segment(stack, 445, 1000, 0x02)
        await asyncio.sleep(0.01)
        (key,) = list(stack.flows)
        flow = stack.flows[key]
        # the application never got our SYN-ACK and asks again: it is answered again, not ignored
        written.clear()
        _segment(stack, 445, 1000, 0x02)
        (again,) = written
        assert pivot_tun.Packet(again).flags == 0x12 and len(stack.flows) == 1
        # the application takes the handshake (so the proxy's side is read), then the proxy closes
        # and the application never does: after the limit the flow is forgotten
        _segment(stack, 445, 1001, 0x10, ack=pivot_tun.Packet(again).seq + 1, win=50000)
        flow.reader.feed_eof()
        await asyncio.sleep(0.01)
        assert flow.fin_sent and flow.closed_at is None
        flow.half_closed_at = 0
        stack.sweep()
        assert stack.flows == {}
        # too many connections waiting for the proxy: a new SYN is left unanswered
        async def never_answers(host, port):
            await asyncio.sleep(3600)

        monkeypatch.setattr(pivot_tun.asyncio, "open_connection", never_answers)
        stack.flows.clear()
        written.clear()
        for port in range(445, 445 + pivot_tun.CONNECTING_MAX + 3):
            _segment(stack, port, 1, 0x02)
        await asyncio.sleep(0.01)
        assert stack.connecting() == pivot_tun.CONNECTING_MAX
        assert written == []  # nothing was told "connected" or "refused"

    asyncio.run(scenario())


# -- 9. several pivots at once, and the port allowlist ----------------------------------------------------


def test_several_pivots_at_once_each_on_its_own_tun_and_the_fifth_refused(tmp_path: Path):
    from turboharness.pivot_gate import MAX_PIVOTS

    def fake_run(*argv, stdin=None):
        if argv[0] == "openssl" and "x509" in argv:
            return 0, "sha256 Fingerprint=AA:BB:CC:DD", ""
        if argv[0] == "openssl" and "req" in argv:
            for i, a in enumerate(argv):
                if a in ("-keyout", "-out"):
                    Path(argv[i + 1]).write_text("dummy", encoding="utf-8")
            return 0, "", ""
        return 0, "", ""

    mgr = PivotManager(run_dir=tmp_path, proxy_bin="/fake/proxy", run_fn=fake_run, process_factory=FakeLigoloProc, low_port_start=0)
    scope = ScopeEngine(load_scope(_scope_file(tmp_path)))
    interfaces = [{"ifname": "eth1", "addr_info": [{"family": "inet", "scope": "global", "local": "10.213.77.2", "prefixlen": 24}]}]
    assert MAX_PIVOTS == 4
    made = []
    for number in range(MAX_PIVOTS):
        view = mgr.start_pivot(
            pivot_id=f"pivot-{number}", agent_addr=f"10.213.77.{20 + number}", carrier="eth1", listen_port=443,
            cidrs=[f"10.220.2.{64 * number}/26"], scope=scope, interfaces=interfaces, control_net="10.213.250.0/29")
        made.append(view["interface"])
    assert made == ["pivot0", "pivot1", "pivot2", "pivot3"]
    with pytest.raises(PivotGateError, match="maximum active pivots"):
        mgr.start_pivot(
            pivot_id="pivot-5", agent_addr="10.213.77.99", carrier="eth1", listen_port=443, cidrs=["10.220.3.0/24"],
            scope=scope, interfaces=interfaces, control_net="10.213.250.0/29")
    # the gate holds the ssh transport to the same ports
    with pytest.raises(PivotGateError, match="ports firewalls pass"):
        mgr.stop_pivot("pivot-0")
        mgr.start_pivot(pivot_id="pivot-ssh", agent_addr="10.213.77.99", carrier="eth1", transport="ssh", listen_port=2222,
                        cidrs=["10.220.3.0/24"], scope=scope, interfaces=interfaces, control_net="10.213.250.0/29")
    # the ports a pivot's own traffic may use: the usual services, and nothing chosen at random
    assert pivot_port_problem(443, "listen_port") == "" and pivot_port_problem(22, "listen_port") == ""
    assert "not a port chosen at random" in pivot_port_problem(11601, "listen_port")
    assert pivot_port_problem(3389, "listen_port") == "" and pivot_port_problem(9999, "listen_port")
    # the list is enforced where a pivot is asked for, not on a stored session: the ones stored
    # before it existed say 11601, and a record that no longer validates would stop the core starting
    assert PivotSession.model_validate({"kind": "ligolo", "agent_addr": "10.0.0.5", "listen_port": 11601}).listen_port == 11601
    assert agent_fingerprint_problem("AB" * 32) == "" and agent_fingerprint_problem("ab:" * 31 + "ab") == ""
    assert "64 hex" in agent_fingerprint_problem("TLS Certificate fingerprint is: " + "ab" * 32)
    assert render_agent_commands("10.213.77.2", 443, "aabbcc", reconnect=False)["linux"].endswith(
        "-connect 10.213.77.2:443 -accept-fingerprint aabbcc -reconnect=false")


def test_a_listening_proxy_sends_only_the_other_half_of_its_agents_connections():
    """The proxy of a first hop listens for its agent: it may send the replies to the connections
    the agent opens, and nothing else. The SYN-ACK is not `established` yet -- the lab's trace
    showed `ct state != established,related drop` throwing it away, so the reply DIRECTION admits
    it, and everything else of that uid on that adapter is dropped."""
    text = ruleset("wg0", "10.213.250.0/29", (), (), (), [PivotRuleSpec(
        interface="pivot0", carrier="wg0", agent_addr="10.213.77.20", listen_port=443, cidrs=("10.220.2.0/24",))])
    lines = [line.strip() for line in text.splitlines()]
    order = [lines.index(l) for l in (
        'oifname "wg0" meta skuid 65534 ct state established,related accept',
        'oifname "wg0" meta skuid 65534 ct direction reply accept',
        'oifname "wg0" meta skuid 65534 drop',
        'oifname "wg0" accept',
    )]
    assert order == sorted(order)  # in this order, and all before the adapter is taken for everyone
    assert 'oifname "pivot0" meta skuid 65534 drop' in lines  # and nothing of it into the segment it serves
    assert lines.index('iifname "wg0" ip saddr 10.213.77.20 tcp dport 443 accept') < lines.index("tcp dport 443 drop")


def test_a_tunnel_process_is_dropped_on_every_interface_it_has_no_pivot_on():
    """The lines that admit a tunnel process's one jump host were written per interface, for the
    pivots on it. A uid with no pivot on an interface then met only the line that takes the
    interface for everyone: a proxy calling a later agent, riding an ssh pivot, could open a
    connection from the engagement's own address to any host of the client segment, and any tunnel
    process could send into a sibling's or a deeper pivot's segment. Every tunnel uid now gets one
    line on every other interface: drop."""
    first_ssh = PivotRuleSpec(interface="pivot0", carrier="eth1", agent_addr="10.213.77.20", listen_port=22,
                              cidrs=("10.220.2.0/25",), transport="ssh", socks_port=10800)
    rider = dict(interface="pivot1", carrier="pivot0", agent_addr="10.220.2.5", listen_port=8443, dial_port=12000,
                 cidrs=("10.220.2.128/26",), parent_interface="pivot0")
    lines = [line.strip() for line in ruleset("eth1", "10.213.250.0/29", (), (), (), [first_ssh, PivotRuleSpec(**rider)]).splitlines()]
    at = {line: n for n, line in enumerate(lines)}
    # the proxy that calls the later agent: its one address and port through the first pivot ...
    assert at['oifname "pivot0" meta skuid 65534 ip daddr != 10.220.2.5 drop'] < at['oifname "pivot0" meta skuid 65534 tcp dport != 8443 drop']
    assert at['oifname "pivot0" meta skuid 65534 tcp dport != 8443 drop'] < at['oifname "pivot0" ip daddr 10.220.2.0/25 accept']
    # ... and the engagement's own adapter closed to it
    assert at['oifname "eth1" meta skuid 65534 drop'] < at['oifname "eth1" accept']
    # the ssh client: the jump host alone on the adapter, and nothing into the deeper segment
    assert at['oifname "pivot1" meta skuid 65533 drop'] < at['oifname "pivot1" ip daddr 10.220.2.128/26 accept']
    assert not any("skuid 65534 ip daddr !=" in line and line.startswith('oifname "pivot1"') for line in lines)
    # the other way round: a listening proxy on the adapter is closed to both TUNs
    first_ligolo = PivotRuleSpec(interface="pivot0", carrier="eth1", agent_addr="10.213.77.20", listen_port=443,
                                 cidrs=("10.220.2.0/25",))
    ssh_rider = PivotRuleSpec(interface="pivot1", carrier="pivot0", agent_addr="10.220.2.5", listen_port=22, cidrs=("10.220.2.128/26",),
                              transport="ssh", socks_port=10801, parent_interface="pivot0")
    lines = [line.strip() for line in ruleset("eth1", "10.213.250.0/29", (), (), (), [first_ligolo, ssh_rider]).splitlines()]
    assert 'oifname "eth1" meta skuid 65533 drop' in lines and 'oifname "eth1" meta skuid 65533 accept' not in lines
    assert 'oifname "pivot0" meta skuid 65534 drop' in lines and 'oifname "pivot1" meta skuid 65534 drop' in lines
    # the same uid twice over one interface: one set, and the other family and protocol are closed
    both = PivotRuleSpec(**{**rider, "interface": "pivot2", "carrier": "pivot0", "agent_addr": "10.220.2.6", "listen_port": 443})
    lines = [line.strip() for line in ruleset("eth1", "10.213.250.0/29", (), (), (), [first_ssh, PivotRuleSpec(**rider), both]).splitlines()]
    assert 'oifname "pivot0" meta skuid 65534 ip daddr != { 10.220.2.5, 10.220.2.6 } drop' in lines
    assert 'oifname "pivot0" meta skuid 65534 tcp dport != { 443, 8443 } drop' in lines
    assert 'oifname "pivot2" meta skuid 65534 drop' in lines and 'oifname "pivot2" meta skuid 65533 drop' in lines
    # a listening proxy's port is not one any proxy of that uid may dial: with a first hop that
    # listens on 443, a rider on 8443 reaches its jump host on 8443 alone
    under_listener = PivotRuleSpec(**{**rider, "agent_addr": "10.220.2.5", "listen_port": 8443})
    lines = [line.strip() for line in ruleset("eth1", "10.213.250.0/29", (), (), (), [first_ligolo, under_listener]).splitlines()]
    assert 'oifname "pivot0" meta skuid 65534 tcp dport != 8443 drop' in lines


# -- 10. a hop past the first, in the core's lifecycle ---------------------------------------------------


def _keyscan_ready(runner):
    """The fake runner's keyscan answers for the second jump host (it only knows the first)."""
    original = runner.keyscan

    async def keyscan(host, port=22):
        return await original("10.213.77.20", port)

    runner.keyscan = keyscan
    return original


def test_a_hop_rides_only_a_pivot_that_is_carrying_and_reaches_its_jump_host(settings, runner):
    harness, gate = _make_harness(settings.data_dir.parent)
    app = create_app(harness.settings, runner=runner, gate=gate)
    harness = app.state.harness
    harness.pivot_ssh = FakePivotSsh()
    client = TestClient(app, base_url="http://localhost:8787")
    headers = _sign_in(client)
    harness.loot.unlock("corvus-pivot-test-pass")
    password = harness.loot.add_manual("password", PASSWORD, account="jdoe")["id"]
    JUMP, JUMP2, INNER, DEEP = "10.213.77.20", "10.220.2.5", "10.220.2.0/25", "10.220.2.128/26"

    first = client.post("/api/pivots", headers=headers, json={"agent_addr": JUMP, "cidrs": [INNER]}).json()
    client.post(f"/api/pivots/{first['id']}/approve", headers=headers, json={})
    harness.pivots.get(first["id"]).status = PivotStatus.active  # the fake gate never says its agent joined
    gate.live[first["id"]]["state"] = "active"

    def hop(**body):
        return client.post("/api/pivots", headers=headers, json={"agent_addr": JUMP2, "cidrs": [DEEP], "via_pivot": first["id"], **body})

    card = hop().json()
    assert card["via_pivot"] == first["id"] and card["status"] == "pending_approval"
    assert card["targets"] == [DEEP] and card["agent_commands"]["linux"] == f"./agent -bind {JUMP2}:443"
    assert "0.0.0.0" not in card["agent_commands"]["windows"]  # an agent in bind mode asks nothing of who connects
    assert "asks nothing of who connects" in card["agent_commands"]["note"]
    assert "by its address" in first["note"]  # the first hop's card says what its proxy admits
    # the jump host of a hop has to be an address of the pivot it rides, the pivot has to exist and
    # to be carrying, and a pivot's own traffic uses only ports firewalls pass
    not_there = hop(agent_addr="10.220.2.200")  # outside the first pivot's CIDR
    assert not_there.status_code == 422 and "not reached through pivot" in not_there.json()["detail"]
    gone = client.post("/api/pivots", headers=headers, json={"agent_addr": JUMP2, "cidrs": [DEEP], "via_pivot": "pivot-nope"})
    assert gone.status_code == 422 and "unknown pivot" in gone.json()["detail"]
    harness.pivots.get(first["id"]).status = PivotStatus.waiting_agent  # its tunnel is not carrying
    waiting = hop()
    assert waiting.status_code == 422 and "waiting agent" in waiting.json()["detail"], waiting.text
    harness.pivots.get(first["id"]).status = PivotStatus.active
    for port in ("listen_port", "ssh_port"):
        body = {"agent_addr": JUMP2, "cidrs": [DEEP], "via_pivot": first["id"], port: 11601}
        if port == "ssh_port":
            body |= {"transport": "ssh", "ssh_user": "jdoe", "credential_id": password}
        refused = client.post("/api/pivots", headers=headers, json=body)
        assert refused.status_code == 422 and "ports firewalls pass" in refused.json()["detail"], refused.text
    assert MAX_HOPS == 4
    # a refusal the gate makes when the pivot is started comes back as the approval's reason
    gate.on_start = "CIDR 10.220.2.0/25 overlaps active pivot; refused"
    refused = client.post(f"/api/pivots/{hop(cidrs=[DEEP, INNER]).json()['id']}/approve", headers=headers,
                          json={"agent_fingerprint": "ab" * 32})
    assert refused.status_code == 409 and "overlaps active pivot" in refused.json()["detail"]
    gate.on_start = ""


def test_a_later_ligolo_hop_needs_the_agents_fingerprint_and_stopping_a_pivot_stops_what_rides_it(settings, runner):
    harness, gate, service = _ssh_harness(settings.data_dir.parent, runner)
    app = create_app(harness.settings, runner=harness.runner, gate=gate)
    harness = app.state.harness
    harness.pivot_ssh = service
    client = TestClient(app, base_url="http://localhost:8787")
    headers = _sign_in(client)
    harness.loot.unlock("corvus-pivot-test-pass")
    password = harness.loot.add_manual("password", PASSWORD, account="jdoe")["id"]
    JUMP, JUMP2, JUMP3, INNER, DEEP = "10.213.77.20", "10.220.2.5", "10.220.2.140", "10.220.2.0/25", "10.220.2.128/26"

    def propose(**body):
        return client.post("/api/pivots", headers=headers, json=body).json()

    def approve(pivot_id, **body):
        return client.post(f"/api/pivots/{pivot_id}/approve", headers=headers, json=body)

    first = propose(agent_addr=JUMP, cidrs=[INNER])
    client.post(f"/api/pivots/{first['id']}/approve", headers=headers, json={})
    harness.pivots.get(first["id"]).status = PivotStatus.active  # the fake gate never says its agent joined
    gate.live[first["id"]]["state"] = "active"
    # a ligolo agent on a later hop: the operator has to say which one the proxy is calling
    hop = propose(agent_addr=JUMP2, cidrs=[DEEP], via_pivot=first["id"], listen_port=8443)
    refused = approve(hop["id"])
    assert refused.status_code == 409 and "approve with agent_fingerprint" in refused.json()["detail"]
    pasted = approve(hop["id"], agent_fingerprint="TLS Certificate fingerprint is: " + "ab" * 32)  # the whole line
    assert pasted.status_code == 409 and "64 hex characters" in pasted.json()["detail"]
    assert harness.pivots.get(hop["id"]).status is PivotStatus.pending_approval  # nothing wrong was kept
    stored = json.loads(Path(harness.pivots.path).read_text(encoding="utf-8"))["sessions"]
    assert all(PivotSession.model_validate(record) for record in stored.values())  # every record still loads
    printed = "AB" * 32
    gate.hop_state = "refused"  # the proxy called, and what answered was not the pinned agent
    wrong = approve(hop["id"], agent_fingerprint="ab" * 32)
    assert wrong.status_code == 409 and "not the one the operator pinned" in wrong.json()["detail"], wrong.text
    assert harness.pivots.get(hop["id"]).status is PivotStatus.lost
    assert harness.pivots.get(hop["id"]).agent_removed is False  # the agent it refused is still the operator's to remove
    gate.hop_state = "active"  # the proxy called the agent, and it was the pinned one
    hop = propose(agent_addr=JUMP2, cidrs=[DEEP], via_pivot=first["id"], listen_port=8443)
    approved = approve(hop["id"], agent_fingerprint=printed)
    assert approved.status_code == 200 and approved.json()["status"] == "active", approved.text
    assert approved.json()["agent_fingerprint"] == printed.lower()  # as the proxy takes it on its command line
    sent = gate.starts[-1]  # the refused call and this one both rode the first pivot
    assert harness.pivots.get(hop["id"]).agent_commands()["linux"] == f"./agent -bind {JUMP2}:8443"
    assert harness.pivots.get(hop["id"]).agent_removed is False  # an agent was started on the second jump host
    # the agents on both jump hosts are the operator's to remove, the refused hop's included
    refused_hop = next(s for s in harness.pivots.list() if s.status is PivotStatus.lost)
    assert {s.id for s in harness.pivots.leftovers()} == {first["id"], hop["id"], refused_hop.id}

    # an ssh hop on top of the second hop, to a third jump host the second hop reaches, with the
    # fingerprint of its host key scan: a tunnel through a tunnel through a tunnel
    _keyscan_ready(harness.runner)
    ssh = propose(agent_addr=JUMP3, cidrs=["10.220.2.192/26"], via_pivot=hop["id"], transport="ssh", ssh_user="jdoe", credential_id=password)
    assert "id" in ssh, ssh
    approve(ssh["id"], host_key=FP)
    assert harness.pivots.get(ssh["id"]).status is PivotStatus.active and harness.pivots.get(ssh["id"]).via_pivot == hop["id"]
    assert harness.pivots.get(ssh["id"]).agent_removed  # an ssh hop puts nothing on the jump host
    assert [s["via_pivot"] for s in gate.starts][-1] == hop["id"]  # third pivot: three hops deep

    # stopping the first pivot stops both, farthest first, each with its own record
    assert client.post(f"/api/pivots/{first['id']}/stop", headers=headers).status_code == 200
    assert gate.stops[-3:] == [ssh["id"], hop["id"], first["id"]]
    assert all(harness.pivots.get(p).status is PivotStatus.stopped for p in (ssh["id"], hop["id"], first["id"]))
    assert "rides" in harness.pivots.get(ssh["id"]).note  # its record says which pivot took it down
    assert all(p not in gate.live for p in (ssh["id"], hop["id"], first["id"]))


@pytest.mark.skipif(sys.platform == "win32", reason="select on a pipe: POSIX")
def test_the_watcher_reads_a_log_line_the_proxy_wrote_across_two_reads():
    """The control characters were stripped before the text was cut into lines, so one read was
    one "line": a line the proxy wrote across two reads was never seen whole. An "Agent joined"
    split that way attached nothing, and an "Agent dropped" split that way left a dead tunnel
    "active"."""
    import threading
    import time as _time

    def watcher():
        read_end, write_end = os.pipe()
        proxy = object.__new__(LigoloProcess)
        proxy.binary, proxy.pid, proxy.fd = "/fake/proxy", None, read_end
        proxy.state, proxy.problem, proxy.agent_info, proxy.log = "waiting_agent", "", {}, []
        proxy._stop_event, proxy._attached = threading.Event(), False
        proxy.dial, proxy._wrong_agent, proxy._call_failed = None, None, False
        proxy._thread = threading.Thread(target=proxy._watch, daemon=True)
        proxy._thread.start()
        return proxy, write_end

    def settled(proxy, state: str) -> bool:
        deadline = _time.monotonic() + 5
        while _time.monotonic() < deadline:
            if proxy.state == state:
                return True
            _time.sleep(0.05)
        return False

    def until(what) -> bool:  # the watcher runs in its own thread: wait for what it did, not for a state
        deadline = _time.monotonic() + 5
        while _time.monotonic() < deadline:
            if what():
                return True
            _time.sleep(0.05)
        return False

    proxy, out = watcher()
    os.write(out, b'INFO[0000] Agent joined.                                id=abc name=wi')
    os.write(out, b'n-1 remote="10.213.77.20:5000"\r\n\x1b[2K\x1b[1F')
    assert until(lambda: proxy._attached) and proxy.agent_info == {
        "agent_id": "abc", "agent_name": "win-1", "remote": "10.213.77.20:5000", "connected_at": proxy.agent_info["connected_at"]}
    os.write(out, b'INFO[0002] Starting tunnel to win-1 (10.213.77.20)\r')
    os.write(out, b'\n')
    assert settled(proxy, "active"), proxy.log
    os.write(out, b'WARN[0010] Lost tunnel connection with age')
    os.write(out, b'nt (win-1)"\r\n')
    assert settled(proxy, "lost") and until(lambda: "agent disconnected" in " ".join(proxy.log)), proxy.log
    proxy._stop_event.set()
    os.close(out)

    # one agent is admitted per pivot: a second one joining, from the address that was admitted,
    # ends the pivot instead of leaving it to say which of the two answers the tools
    proxy, out = watcher()
    os.write(out, b'INFO[0000] Agent joined. id=abc name=win-1 remote="10.213.77.20:5000"\r\n')
    assert until(lambda: proxy._attached)
    os.write(out, b'INFO[0003] Agent joined. id=def name=other remote="10.213.77.20:5001"\r\n')
    assert settled(proxy, "lost") and until(lambda: any("a second agent joined" in line for line in proxy.log)), proxy.log
    proxy._stop_event.set()
    os.close(out)
    # the same logger without a terminal quotes the message: taken the same way
    proxy, out = watcher()
    os.write(out, b'time="2026-12-12T00:00:00Z" level=info msg="Agent connected." id=9f name=later remote="10.220.2.5:443"\r\n')
    assert until(lambda: proxy._attached) and proxy.agent_info["agent_id"] == "9f"
    proxy._stop_event.set()
    os.close(out)


def test_a_pivot_id_can_carry_no_path():
    """An id becomes a directory name in the gate, made world-writable for the proxy's uid."""
    from turboharness.egress import _PivotStartBody

    good = dict(pivot_id="pivot-0aac40dd", agent_addr="10.213.77.20", cidrs=["10.220.2.0/24"])
    assert _PivotStartBody(**good).pivot_id == "pivot-0aac40dd"
    for bad in ("x/../../../usr/local/bin", "a..b", "a b", "-lead", "ab", "a\b"):
        with pytest.raises(ValidationError):
            _PivotStartBody(**{**good, "pivot_id": bad})
    with pytest.raises(ValidationError):
        _PivotStartBody(**{**good, "via_pivot": "../pivot-1"})


# -- listener_add / listener_stop on a live Perch (relay forwarding) ---------------------------------

def _live_pivot(tmp_path: Path, pid: str = "pivot-1") -> tuple[PivotManager, FakeLigoloProc]:
    def fake_run(*argv: str, stdin: str | None = None):
        if argv and argv[0] == "openssl" and "x509" in argv:
            return 0, "sha256 Fingerprint=AA:BB:CC:DD\n", ""
        return 0, "", ""

    procs: list[FakeLigoloProc] = []
    mgr = PivotManager(run_dir=tmp_path, proxy_bin="/fake/proxy", run_fn=fake_run,
                       process_factory=lambda **kw: procs.append(FakeLigoloProc(**kw)) or procs[-1],
                       low_port_start=0)
    scope = ScopeEngine(load_scope(_scope_file(tmp_path)))
    interfaces = [{"ifname": "eth1", "addr_info": [{"family": "inet", "scope": "global",
                                                     "local": "10.213.77.2", "prefixlen": 24}]}]
    mgr.start_pivot(pivot_id=pid, agent_addr="10.213.77.20", cidrs=["10.220.2.0/24"],
                    carrier="eth1", listen_port=443, scope=scope, interfaces=interfaces,
                    control_net="10.213.250.0/29")
    assert mgr._pivots[pid].state == "active"
    return mgr, procs[-1]


def test_a_listener_is_made_inside_the_pivots_cidrs_and_only_toward_the_attacker_side(tmp_path: Path):
    mgr, proc = _live_pivot(tmp_path)
    listener = mgr.add_listener("pivot-1", listen_addr="10.220.2.50", listen_port=8445,
                                to="10.213.250.3:445", control_net="10.213.250.0/29")
    assert listener["id"] == 1 and listener["listen_addr"] == "10.220.2.50"
    assert proc.listeners == [("10.220.2.50", 8445, "10.213.250.3:445", "tcp")]
    assert mgr.views()[0]["listeners"][0]["listen_port"] == 8445
    removed = mgr.remove_listener("pivot-1", listener["id"])
    assert removed["removed"] and mgr.views()[0]["listeners"] == []
    # the pivot's own death takes its listeners with it (the tunnel they ride is gone)
    again = mgr.add_listener("pivot-1", listen_addr="10.220.2.50", listen_port=8445,
                             to="127.0.0.1:445", control_net="10.213.250.0/29")
    mgr.stop_pivot("pivot-1")
    assert again["id"] == 2 and proc.listeners[-1][0] == "10.220.2.50"


def test_what_a_listener_refuses(tmp_path: Path):
    mgr, _ = _live_pivot(tmp_path)
    with pytest.raises(PivotGateError, match="outside the pivot's allowed CIDRs"):
        mgr.add_listener("pivot-1", listen_addr="10.9.9.9", listen_port=445,
                         to="127.0.0.1:445", control_net="10.213.250.0/29")
    with pytest.raises(PivotGateError, match="0.0.0.0"):
        mgr.add_listener("pivot-1", listen_addr="0.0.0.0", listen_port=445,
                         to="127.0.0.1:445", control_net="10.213.250.0/29")
    with pytest.raises(PivotGateError, match="not the attacker side"):
        mgr.add_listener("pivot-1", listen_addr="10.220.2.50", listen_port=445,
                         to="10.220.2.99:445", control_net="10.213.250.0/29")
    with pytest.raises(PivotGateError, match="1..65535"):
        mgr.add_listener("pivot-1", listen_addr="10.220.2.50", listen_port=0,
                         to="127.0.0.1:445", control_net="10.213.250.0/29")
    listener = mgr.add_listener("pivot-1", listen_addr="10.220.2.50", listen_port=445,
                                to="127.0.0.1:445", control_net="10.213.250.0/29")
    with pytest.raises(PivotGateError, match="already binds"):
        mgr.add_listener("pivot-1", listen_addr="10.220.2.50", listen_port=445,
                         to="127.0.0.1:445", control_net="10.213.250.0/29")
    with pytest.raises(PivotGateError, match="no listener"):
        mgr.remove_listener("pivot-1", listener["id"] + 99)


def test_a_listener_on_a_tunnel_that_is_not_carrying_is_refused(tmp_path: Path):
    mgr, _ = _live_pivot(tmp_path)
    mgr._pivots["pivot-1"].state = "waiting_agent"
    with pytest.raises(PivotGateError, match="listener needs a carrying tunnel"):
        mgr.add_listener("pivot-1", listen_addr="10.220.2.50", listen_port=445,
                         to="127.0.0.1:445", control_net="10.213.250.0/29")


def test_ligolo_command_and_listener_del_work_after_log_ring_fills(tmp_path: Path, monkeypatch):
    """When the 40-line log ring is already full, listener_add/listener_del must still see new lines."""
    from turboharness.pivot_gate import LigoloProcess

    proc = LigoloProcess(
        binary="/fake/proxy",
        work_dir=tmp_path,
        cert_path=tmp_path / "cert.pem",
        key_path=tmp_path / "key.pem",
        listen_addr="10.213.77.2",
        listen_port=443,
        tun_name="pivot0",
    )
    proc.state = "active"
    proc.fd = 99
    for i in range(60):
        proc._record_log(f"INFO[{i:04d}] old chatter")
    assert len(proc.log) == 40

    written: list[bytes] = []

    def fake_write(_fd: int, data: bytes) -> int:
        written.append(data)
        if data.startswith(b"listener_add "):
            proc._record_log("INFO[0061] Listener 7 created on remote agent!")
        elif data == b"10.220.2.50:445\n":
            proc._record_log("INFO[0062] Listener stopped: [#7] 10.220.2.50:445")
        return len(data)

    monkeypatch.setattr("turboharness.pivot_gate.os.write", fake_write)
    monkeypatch.setattr("turboharness.pivot_gate.time.sleep", lambda _s: None)
    lid = proc.listener_add("10.220.2.50", 445, "127.0.0.1:445")
    assert lid == 7
    proc.listener_del(7, "10.220.2.50", 445)
    assert any(b"listener_add --addr 10.220.2.50:445 --to 127.0.0.1:445 --tcp" in w for w in written)
