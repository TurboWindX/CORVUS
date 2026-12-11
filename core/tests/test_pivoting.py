"""Unit & integration tests for Phase 1 governed pivoting (ligolo-ng TUN)."""

from __future__ import annotations

import asyncio
import os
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
from turboharness.pivot_models import PivotSession, PivotStatus, render_agent_commands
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
        listen_port: int = 11601,
        lease_ttl_s: float = 60.0,
        carrier: str | None = None,
    ) -> dict:
        if len(self.live) >= 1:
            raise GateClientError("maximum active pivots (1) reached")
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
        }
        self.live[pivot_id] = rec
        return rec

    async def renew_pivot(self, pivot_id: str, *, lease_ttl_s: float = 60.0) -> dict:
        if pivot_id not in self.live:
            raise GateClientError(f"unknown pivot: {pivot_id}")
        self.renews.append(pivot_id)
        return self.live[pivot_id]

    async def stop_pivot(self, pivot_id: str) -> dict:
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

    def start(self) -> None:
        self._alive = True

    def alive(self) -> bool:
        return self._alive

    def stop(self) -> None:
        self._alive = False
        self.stopped = True
        self.state = "stopped"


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
    cmds = render_agent_commands("10.213.77.2", 11601, "AABBCC", reconnect=False)
    assert "-connect 10.213.77.2:11601" in cmds["linux"]
    assert "-accept-fingerprint aabbcc" in cmds["linux"]
    assert "-reconnect=false" in cmds["linux"]
    assert cmds["windows"].startswith(".\\agent.exe ")

    cmds_rec = render_agent_commands("10.213.77.2", 11601, "aabbcc", reconnect=True)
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
        listen_port=11601,
        cidrs=("10.220.2.0/25", "10.220.2.128/25"),
    )
    with_pivot = ruleset("eth1", "10.213.250.0/29", pivots=[spec])
    assert 'oifname "pivot0" ip daddr { 10.220.2.0/25, 10.220.2.128/25 } accept' in with_pivot
    assert "chain input {" in with_pivot
    assert "type filter hook input priority filter; policy accept;" in with_pivot
    assert 'iifname "eth1" ip saddr 10.213.77.20 tcp dport 11601 accept' in with_pivot
    assert "tcp dport 11601 drop" in with_pivot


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
        listen_port=11601,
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

    # Second concurrent pivot refused (MAX_PIVOTS = 1)
    with pytest.raises(PivotGateError, match="maximum active pivots"):
        mgr.start_pivot(
            pivot_id="pivot-2",
            agent_addr="10.213.77.21",
            cidrs=["10.220.2.0/28"],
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
    listed = client.get("/api/pivots").json()["pivots"]
    assert listed[0]["status"] == "active"

    graph = client.get("/api/graph").json()
    pivot_nodes = [n for n in graph["nodes"] if n["kind"] == "pivot"]
    assert len(pivot_nodes) == 1
    pnode_id = pivot_nodes[0]["id"]
    assert {"source": "host:10.213.77.20", "target": pnode_id} in graph["edges"]
    assert {"source": pnode_id, "target": "host:10.220.2.10"} in graph["edges"]

    # Simulate gate restart (live pivot vanishes from gate) -> reconciles as `lost`
    fake_gate.live.clear()
    listed_after_restart = client.get("/api/pivots").json()["pivots"]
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
