"""Models on the operator's own machine: the opening in the assistant's firewall that the operator
turns on and off in the GUI (assistant_gate.py), where it was an environment variable and a restart.

The choice goes from core to the gate over a control socket on a volume the assistant container
does not mount, and the gate keeps it in a file beside that socket."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from test_api import client as core_client, sign_in
from turboharness.api.app import create_app
from turboharness.assistant_gate import (
    HOST_LLM_STATE,
    AssistantGate,
    HostLLMError,
    check_operator_ports,
    create_assistant_gate_app,
    create_assistant_gate_ctl_app,
    read_host_llm,
)
from turboharness.gate_client import GateClientError, UnixAssistantGateClient

COMPOSE = Path(__file__).resolve().parents[2] / "compose.yaml"
HOST = "192.168.65.254"


def gate(tmp_path: Path | None, applied: list[str], *, fail: list[str] | None = None, host=(HOST,)) -> AssistantGate:
    def apply(text: str) -> str | None:
        applied.append(text)
        return fail.pop(0) if fail else None

    return AssistantGate(apply_fn=apply, counter_fn=lambda: 0,
                         state_path=tmp_path / HOST_LLM_STATE if tmp_path else None, resolve_fn=lambda: host)


@pytest.fixture(autouse=True)
def environment(monkeypatch):
    monkeypatch.setenv("TH_CORE_ADDR", "10.213.251.2:8787")
    monkeypatch.delenv("TH_LOCAL_LLM_ADDR", raising=False)
    monkeypatch.delenv("TH_ASSISTANT_ALLOW_HOST_LLM", raising=False)
    monkeypatch.delenv("TH_ASSISTANT_LOCAL_PORTS", raising=False)


def test_ports_an_operator_may_open():
    assert check_operator_ports([1234, 11434, 1234]) == (1234, 11434)
    assert check_operator_ports([]) == () and check_operator_ports(None) == ()
    for bad in ([22], [445], [1023], [65536], [0], [-1], ["1234"], [1234.0], [True], list(range(2000, 2009))):
        with pytest.raises(HostLLMError):
            check_operator_ports(bad)
    assert len(check_operator_ports(list(range(2000, 2008)))) == 8


def test_the_environment_decides_until_the_operator_has_chosen(tmp_path, monkeypatch):
    applied: list[str] = []
    g = gate(tmp_path, applied)
    state = g.apply()
    assert state["locked"] and not state["host_llm_allowed"] and state["host_llm_source"] == "environment"
    assert HOST not in applied[-1]

    monkeypatch.setenv("TH_ASSISTANT_ALLOW_HOST_LLM", "1")
    monkeypatch.setenv("TH_ASSISTANT_LOCAL_PORTS", "11434")
    state = g.apply()
    assert state["host_llm_allowed"] and state["host_llm_ports"] == [11434]
    assert f"ip daddr {{ {HOST} }} tcp dport {{ 11434 }} accept" in applied[-1]

    # the operator closes it in the GUI: the variable no longer opens it, at this start or the next
    state = g.set_host_llm(False, [11434])
    assert not state["host_llm_allowed"] and state["host_llm_source"] == "operator" and HOST not in applied[-1]
    again = gate(tmp_path, applied)
    assert again.apply()["host_llm_allowed"] is False and HOST not in applied[-1]


def test_the_operators_choice_opens_the_named_ports_of_the_host_and_nothing_else(tmp_path):
    applied: list[str] = []
    g = gate(tmp_path, applied)
    g.apply()
    state = g.set_host_llm(True, [1234, 11434])
    assert state["locked"] and state["host_llm_allowed"] and state["host_llm_source"] == "operator"
    assert state["host_llm_ips"] == [HOST] and state["host_llm_ports"] == [1234, 11434]
    rules = applied[-1]
    opening = f"ip daddr {{ {HOST} }} tcp dport {{ 1234, 11434 }} accept"
    assert opening in rules and rules.index(opening) < rules.index("ip daddr { 0.0.0.0/8")
    assert rules.count(HOST) == 1 and "policy drop;" in rules
    assert read_host_llm(tmp_path / HOST_LLM_STATE) == (True, (1234, 11434))

    # kept across a restart of the gate
    again = gate(tmp_path, applied)
    assert again.apply()["host_llm_ports"] == [1234, 11434] and opening in applied[-1]

    # closed again: the ports stay named for the next time, the opening is gone
    state = g.set_host_llm(False, [1234, 11434])
    assert not state["host_llm_allowed"] and state["host_llm_ports"] == [1234, 11434] and HOST not in applied[-1]


def test_a_choice_that_is_refused_changes_nothing(tmp_path):
    applied: list[str] = []
    g = gate(tmp_path, applied)
    g.apply()
    for allow, ports in ((True, []), (True, [22]), (True, [80, 11434]), (False, [70000])):
        with pytest.raises(HostLLMError):
            g.set_host_llm(allow, ports)
    assert len(applied) == 1 and not (tmp_path / HOST_LLM_STATE).exists()
    with pytest.raises(HostLLMError, match="no control socket"):
        gate(None, []).set_host_llm(True, [11434])


def test_rules_that_cannot_be_put_in_place_leave_the_choice_before(tmp_path):
    applied: list[str] = []
    g = gate(tmp_path, applied)
    g.set_host_llm(True, [11434])
    failing = gate(tmp_path, applied, fail=["nft: could not process rule"])
    with pytest.raises(HostLLMError, match="could not process rule"):
        failing.set_host_llm(True, [11434, 1234])
    assert read_host_llm(tmp_path / HOST_LLM_STATE) == (True, (11434,))
    assert failing.status()["locked"] and failing.status()["host_llm_ports"] == [11434]
    assert "tcp dport { 11434 } accept" in applied[-1]


def test_a_file_that_is_not_a_choice_is_no_choice(tmp_path):
    path = tmp_path / HOST_LLM_STATE
    for text in ("", "nope", "[]", '{"allow": "yes", "ports": [11434]}', '{"allow": true, "ports": [22]}'):
        path.write_text(text, encoding="utf-8")
        assert read_host_llm(path) is None
        state = gate(tmp_path, []).apply()
        assert state["host_llm_source"] == "environment" and state["host_llm_allowed"] is False
    assert read_host_llm(None) is None


def test_the_host_address_that_cannot_be_found_opens_nothing_and_says_so(tmp_path):
    applied: list[str] = []
    g = gate(tmp_path, applied, host=())
    state = g.set_host_llm(True, [11434])
    assert state["locked"] and state["host_llm_allowed"] and state["host_llm_ips"] == []
    assert "11434" not in applied[-1]


def test_only_the_control_socket_changes_the_choice(tmp_path):
    """The assistant shares the gate's network namespace and reaches its loopback port. That app
    reports; the one that changes the choice is served on the control socket only."""
    applied: list[str] = []
    g = gate(tmp_path, applied)
    with TestClient(create_assistant_gate_app(g)) as loopback:
        assert loopback.get("/status").json()["host_llm_allowed"] is False
        for method, path in (("post", "/host-llm"), ("get", "/host-llm"), ("put", "/status"), ("post", "/status")):
            assert getattr(loopback, method)(path, **({"json": {"allow": True, "ports": [11434]}}
                                                       if method != "get" else {})).status_code in (404, 405)
        assert loopback.post("/reload").json()["host_llm_allowed"] is False
    with TestClient(create_assistant_gate_ctl_app(g)) as control:
        assert control.post("/host-llm", json={"allow": True, "ports": [22]}).status_code == 400
        assert control.post("/host-llm", json={"allow": True}).status_code == 400
        assert control.post("/host-llm", json={"ports": [11434]}).status_code == 422
        opened = control.post("/host-llm", json={"allow": True, "ports": [11434]})
        assert opened.status_code == 200 and opened.json()["host_llm_allowed"] is True
        assert control.get("/host-llm").json()["host_llm_ports"] == [11434]


class ThroughControl:
    """Core's client, with the gate's control app in place of the socket."""

    def __init__(self, control: TestClient) -> None:
        self.control = control

    def _answer(self, reply) -> dict:
        if reply.status_code >= 400:
            raise GateClientError(str(reply.json().get("detail")))
        return reply.json()

    async def host_llm(self) -> dict:
        return self._answer(self.control.get("/host-llm"))

    async def set_host_llm(self, allow: bool, ports: list[int]) -> dict:
        return self._answer(self.control.post("/host-llm", json={"allow": allow, "ports": ports}))


def test_the_operator_opens_and_closes_it_from_core(settings, runner, tmp_path):
    applied: list[str] = []
    g = gate(tmp_path, applied)
    g.apply()
    with TestClient(create_assistant_gate_ctl_app(g)) as control:
        app = create_app(settings, runner=runner, assistant_gate=ThroughControl(control))
        with TestClient(app, base_url="http://localhost:8787") as c:
            c.harness = app.state.harness
            body = {"allow": True, "ports": [11434, 1234]}
            assert c.get("/api/assistant/host-llm").status_code == 401
            assert c.post("/api/assistant/host-llm", json=body).status_code == 401
            assert len(applied) == 1
            sign_in(c)
            auth = {"X-Operator-Token": c.token}
            assert c.get("/api/assistant/host-llm", headers=auth).json() == {
                "available": True, "reason": "", "allowed": False, "ports": [11434, 1234, 8000], "addresses": [],
                "source": "environment", "locked": True, "problem": ""}

            for bad in ({"allow": True, "ports": []}, {"allow": True, "ports": [22]}, {"allow": True, "ports": [445, 11434]}):
                assert c.post("/api/assistant/host-llm", json=bad, headers=auth).status_code == 400
            assert len(applied) == 1

            opened = c.post("/api/assistant/host-llm", json=body, headers=auth).json()
            assert opened["allowed"] and opened["ports"] == [1234, 11434] and opened["addresses"] == [HOST]
            assert opened["source"] == "operator" and f"{{ {HOST} }} tcp dport {{ 1234, 11434 }}" in applied[-1]
            last = c.harness.evidence.read()[-1]
            assert last["kind"] == "assistant_host_llm_changed" and last["operator"] == "operator"
            assert last["payload"] == {"allowed": True, "ports": [1234, 11434], "addresses": [HOST]}

            closed = c.post("/api/assistant/host-llm", json={"allow": False, "ports": [1234, 11434]}, headers=auth).json()
            assert closed["allowed"] is False and closed["addresses"] == [] and HOST not in applied[-1]
            assert c.harness.evidence.read()[-1]["payload"]["allowed"] is False


def test_a_stack_with_no_control_socket_says_so_and_changes_nothing(settings, runner):
    with core_client(settings, runner) as c:
        sign_in(c)
        auth = {"X-Operator-Token": c.token}
        state = c.get("/api/assistant/host-llm", headers=auth).json()
        assert state["available"] is False and "TH_ASSISTANT_GATE_CTL_SOCK" in state["reason"]
        records = len(c.harness.evidence.read())
        refused = c.post("/api/assistant/host-llm", json={"allow": True, "ports": [11434]}, headers=auth)
        assert refused.status_code == 502 and "not configured" in refused.json()["detail"]
        assert len(c.harness.evidence.read()) == records


def test_cores_client_names_the_gate_it_could_not_reach():
    import asyncio

    with pytest.raises(GateClientError, match=r"assistant-gate control socket is not configured \(TH_ASSISTANT_GATE_CTL_SOCK\)"):
        asyncio.run(UnixAssistantGateClient(None).host_llm())


def test_the_assistant_container_does_not_have_the_control_socket():
    stack = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    services = stack["services"]

    def mounts(name: str) -> dict[str, str]:
        out = {}
        for entry in services[name].get("volumes") or []:
            source, target = str(entry).split(":")[:2]
            out[source] = target
        return out

    volume = "th-assistant-gate-ctl"
    assert volume in stack["volumes"]
    holders = {name for name in services if volume in mounts(name)}
    assert holders == {"core", "assistant-gate"}
    sock = services["core"]["environment"]["TH_ASSISTANT_GATE_CTL_SOCK"]
    assert sock == services["assistant-gate"]["environment"]["TH_ASSISTANT_GATE_CTL_SOCK"]
    assert Path(sock).parent.as_posix() == mounts("core")[volume] == mounts("assistant-gate")[volume]
    # the assistant shares the gate's network and none of its files
    assert services["assistant"]["network_mode"] == "service:assistant-gate"
    assert "TH_ASSISTANT_GATE_CTL_SOCK" not in services["assistant"]["environment"]
    assert not any("corvus-assistant-gate" in target for target in mounts("assistant").values())
    # shipped closed
    assert services["assistant-gate"]["environment"]["TH_ASSISTANT_ALLOW_HOST_LLM"].endswith(":-0}")
    assert json.dumps(services["assistant-gate"]["cap_add"]) == '["NET_ADMIN"]'
