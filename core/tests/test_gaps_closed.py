"""Tests for the three closed README known gaps:
1. Resolve-at-request-time hostname targets for scans.
2. Curated internal TCP port list (`PortRange.internal`).
3. Dedicated assistant container egress firewall (`assistant_gate.py`).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from turboharness.assistant_gate import (
    AssistantGate,
    assistant_ruleset,
    parse_core_addr,
    parse_local_ports,
)
from turboharness.models import PlanStatus
from turboharness.playbooks.engine import PlaybookError
from turboharness.service import Harness
from turboharness.settings import Settings
from turboharness.tools import nmap


def _harness(tmp_path: Path) -> Harness:
    eng_dir = tmp_path / "eng_custom"
    eng_dir.mkdir(parents=True, exist_ok=True)
    (eng_dir / "scope.yaml").write_text(
        """
engagement: gap-test
kind: lab
in_scope:
  cidrs: ["10.213.77.0/24"]
  domains: ["*.corp.local"]
excluded:
  cidrs: ["10.213.77.1/32"]
  domains: ["blocked.corp.local"]
""",
        encoding="utf-8",
    )
    settings = Settings(
        data_dir=tmp_path / "data",
        engagements_dir=tmp_path / "engs",
        engagement_dir=eng_dir,
    )
    return Harness(settings)


# -- 1. Resolve-at-request-time hostname scans ------------------------------------------------

def test_hostname_scan_resolves_from_store_and_dns_and_enforces_both_scope_layers(tmp_path: Path) -> None:
    h = _harness(tmp_path)
    # Seed one known host in store.hosts (should resolve without hitting DNS)
    h.store.hosts["10.213.77.10"] = {"address": "10.213.77.10", "state": "up", "hostnames": ["dc01.corp.local"], "ports": {}}

    dns_calls: list[str] = []

    def fake_dns(name: str) -> list[str]:
        dns_calls.append(name)
        if name == "web.corp.local":
            # Returns one in-scope IP, one excluded IP, and one out-of-scope IP
            return ["10.213.77.20", "10.213.77.1", "192.168.99.5"]
        return []

    h.playbooks._dns_resolver = fake_dns

    # Known host resolves from store without calling DNS
    p1 = h.playbooks.create_plan("network_scan", ["dc01.corp.local"], requested_by="operator")
    assert dns_calls == []
    assert p1.status is PlanStatus.pending_approval
    assert p1.targets == ["10.213.77.10/32"]
    assert "dc01.corp.local -> 10.213.77.10" in p1.note
    assert "10.213.77.10" in (p1.steps[0].command or "")
    assert "dc01.corp.local" not in (p1.steps[0].command or "")

    # Unknown host resolves via DNS; excluded & out-of-scope IPs are trimmed cleanly
    p2 = h.playbooks.create_plan("network_scan", ["web.corp.local"], requested_by="operator")
    assert dns_calls == ["web.corp.local"]
    assert p2.status is PlanStatus.pending_approval
    assert p2.targets == ["10.213.77.20/32"]

    # Excluded hostname is blocked BEFORE touching DNS!
    p3 = h.playbooks.create_plan("network_scan", ["blocked.corp.local"], requested_by="operator")
    assert dns_calls == ["web.corp.local"]  # DNS never queried for excluded hostname
    assert p3.status is PlanStatus.blocked
    assert p3.targets == []

    # Unresolvable hostname raises a clear PlaybookError
    with pytest.raises(PlaybookError, match="could not be resolved"):
        h.playbooks.create_plan("network_scan", ["ghost.corp.local"], requested_by="operator")

    # Evidence logged resolved_hostnames metadata
    created = [r for r in h.evidence.read(limit=50) if r["kind"] == "plan_created"]
    assert any(r["payload"].get("resolved_hostnames") == {"dc01.corp.local": ["10.213.77.10"]} for r in created)


# -- 2. Curated internal port list ------------------------------------------------------------

def test_curated_internal_port_list_includes_key_internal_ports_and_builds_nmap_argv(tmp_path: Path) -> None:
    for must_have in (22, 53, 88, 135, 389, 445, 636, 1433, 3268, 3389, 5432, 5985, 5986, 6379, 6443, 9200, 9389, 11211, 27017, 47001):
        assert must_have in nmap.INTERNAL_PORTS

    req = nmap.NmapRequest(
        mode=nmap.NmapMode.port_scan,
        targets=["10.213.77.10"],
        profile=nmap.Profile.fast,
        port_range=nmap.PortRange.internal,
    )
    assert req.port_label() == "internal"
    argv = nmap.build_argv(req)
    assert "-p" in argv
    assert "--top-ports" not in argv and "-p-" not in argv
    port_arg = argv[argv.index("-p") + 1]
    assert "6379" in port_arg.split(",")
    assert "5985" in port_arg.split(",")

    # Plan step 2 (port_scan) uses PortRange.internal cleanly
    h = _harness(tmp_path)
    plan = h.playbooks.create_plan(
        "network_scan",
        ["10.213.77.10"],
        port_range=nmap.PortRange.internal,
        requested_by="operator",
    )
    assert plan.port_range is nmap.PortRange.internal
    plan.steps[0].outputs = {"alive_hosts": ["10.213.77.10"]}
    step2 = next(s for s in plan.steps if s.mode is nmap.NmapMode.port_scan)
    step2_req = h.playbooks._build_request(plan, step2)
    assert step2_req is not None and step2_req.port_range is nmap.PortRange.internal


# -- 3. Dedicated assistant egress firewall (assistant-gate) ----------------------------------

def test_assistant_gate_ruleset_enforces_default_drop_private_block_and_core_pinning(monkeypatch) -> None:
    assert parse_core_addr("10.213.251.2:8787") == ("10.213.251.2", 8787)
    assert parse_local_ports("11434, 1234, 8000") == (1234, 8000, 11434)

    rules = assistant_ruleset(
        core_ip="10.213.251.2",
        core_port=8787,
        host_llm_ips=("192.168.65.254",),
        host_llm_ports=(11434, 1234),
    )
    assert "policy drop;" in rules
    assert 'oifname "lo" accept' in rules
    assert "ip daddr 10.213.251.2 tcp dport 8787 accept" in rules
    assert "ip daddr { 192.168.65.254 } tcp dport { 1234, 11434 } accept" in rules
    # Private/metadata drops MUST appear BEFORE public HTTPS accept!
    priv_idx = rules.index("169.254.0.0/16")
    https_idx = rules.index("tcp dport { 53, 443 } accept")
    assert priv_idx < https_idx
    assert "::ffff:0:0/96" in rules
    assert "counter drop\n    }\n    chain forward {\n        type filter hook forward priority 0; policy drop;\n    }\n}" in rules

    # Forbidden loopback/link-local host_llm_ips are refused
    with pytest.raises(ValueError, match="forbidden host LLM IP"):
        assistant_ruleset(core_ip="10.213.251.2", host_llm_ips=("169.254.169.254",))

    # AssistantGate reports locked=True on nft success and locked=False (fail-closed) on error
    monkeypatch.setenv("TH_CORE_ADDR", "10.213.251.2:8787")
    monkeypatch.setenv("TH_ASSISTANT_ALLOW_HOST_LLM", "0")

    ok_gate = AssistantGate(apply_fn=lambda _t: None, counter_fn=lambda: 7)
    st_ok = ok_gate.apply()
    assert st_ok["locked"] is True and st_ok["problem"] == "" and st_ok["blocked_packets"] == 7

    bad_gate = AssistantGate(apply_fn=lambda _t: "nft failed", counter_fn=lambda: 0)
    st_bad = bad_gate.apply()
    assert st_bad["locked"] is False and "nft failed" in st_bad["problem"]
