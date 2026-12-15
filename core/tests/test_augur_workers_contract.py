"""Dual-source contract test (CLI vs. AUGUR) + Ollama SSE fixture replay + end-to-end propagation."""

from __future__ import annotations

import asyncio
import json
import socket
from pathlib import Path
from typing import Any

import httpx

from turboharness import workers
from turboharness.assistant import Brain
from turboharness.augur import (
    NetGuardConfig,
    OpenAIWire,
    ProviderSpec,
    ToolSpec,
    TurnLimits,
    reset_wire_cache,
    run_turn,
)
from turboharness.crowfence import REFUSED_BY_CORE
from turboharness.service import Harness
from turboharness.settings import Settings
from turboharness.workers import CAPPED, DONE, STOPPED, CrowLimits, CrowTask, Murder


# -- minimal fake subprocess for the CLI side of the contract test ----------------------------

class _FakeStdin:
    def __init__(self) -> None:
        self.written = bytearray()

    def write(self, data: bytes) -> None:
        self.written.extend(data)

    async def drain(self) -> None:
        pass

    def close(self) -> None:
        pass


class _FakeStdout:
    def __init__(self, payloads: list[dict[str, Any]]) -> None:
        self._lines = [(json.dumps(p) + "\n").encode("utf-8") for p in payloads]

    async def readline(self) -> bytes:
        return self._lines.pop(0) if self._lines else b""


class _FakeProc:
    def __init__(self, payloads: list[dict[str, Any]], rc: int = 0) -> None:
        self.stdin = _FakeStdin()
        self.stdout = _FakeStdout(payloads)
        self.stderr = _FakeStdout([])
        self.returncode: int | None = None
        self._rc = rc
        self.killed = False

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9

    async def wait(self) -> int:
        if self.returncode is None:
            self.returncode = self._rc
        return self.returncode


def _task(name: str = "triage") -> CrowTask:
    return CrowTask(
        name=name,
        brief="Check SMB on 10.42.10.12 and propose a scan plan.",
        addresses=["10.42.10.12"],
        tools=["scope_check", "scan_plan"],
    )


def _fly(murder: Murder, *args, **kwargs):
    async def go():
        runs = murder.dispatch(*args, **kwargs)
        for run in runs:
            if run.task_handle is not None:
                await run.task_handle
        return runs

    return asyncio.run(go())


def test_dual_source_contract_cli_and_augur_produce_identical_crow_runs(tmp_path: Path) -> None:
    """The seam is only real if the exact same scripted event stream produces the exact same
    CrowRun (status, reason, calls, plans, tokens, usage, report) through both CLI and AUGUR."""
    scripted_events: list[dict[str, Any]] = [
        {
            "type": "assistant",
            "message": {
                "content": [
                    {"type": "text", "text": "Checking 10.42.10.12."},
                    {"type": "tool_use", "id": "tu-1", "name": "scope_check", "input": {"target": "10.42.10.12"}},
                ],
                "usage": {
                    "input_tokens": 500,
                    "output_tokens": 60,
                    "cache_read_input_tokens": 100,
                    "cache_creation_input_tokens": 0,
                },
            },
        },
        {
            "type": "user",
            "message": {
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": "tu-1",
                        "content": '{"verdict":"allow","plan_id":"plan-contract-1"}',
                    }
                ]
            },
        },
        {
            "type": "result",
            "subtype": "success",
            "is_error": False,
            "result": "REPORT\nDONE: yes\nPLANS: plan-contract-1\nFOUND: 10.42.10.12 in scope\nNOT DONE: nothing",
            "total_cost_usd": 0.0,
            "cost_known": True,
            "usage": {
                "input_tokens": 500,
                "output_tokens": 60,
                "cache_read_input_tokens": 100,
                "cache_creation_input_tokens": 0,
            },
        },
    ]

    # 1) CLI source run
    cli_brain = Brain(workspace=tmp_path / "ws1", state_dir=tmp_path / "st1")
    async def fake_spawn(*_args, **_kwargs):
        return _FakeProc(scripted_events)

    cli_murder = Murder(cli_brain, spawn=fake_spawn)
    cli_murder.set_role("anthropic", "haiku")
    (cli_run,) = _fly(cli_murder, "m-contract", [_task()])

    # 2) AUGUR source run (same scripted event sequence)
    aug_brain = Brain(workspace=tmp_path / "ws2", state_dir=tmp_path / "st2")
    aug_brain.update_config(provider="custom_openai", base_url="http://host.docker.internal:11434/v1", activate=False)

    async def fake_augur_source(_run):
        for ev in scripted_events:
            yield ev

    aug_murder = Murder(aug_brain, augur_source=fake_augur_source)
    aug_murder.set_role("custom_openai", "qwen2.5-coder:32b")
    (aug_run,) = _fly(aug_murder, "m-contract", [_task()])

    # Compare every contract field
    assert cli_run.runtime == "claude_cli"
    assert aug_run.runtime == "augur_openai"
    for attr in ("status", "reason", "calls", "plans", "tokens_in", "tokens_out", "usage", "report", "cost_known"):
        assert getattr(cli_run, attr) == getattr(aug_run, attr), f"mismatch on {attr}"
    assert aug_run.status == DONE
    assert aug_run.tokens_in == 600  # 500 uncached + 100 cache_read
    assert aug_run.tokens_out == 60
    assert aug_run.plans == ["plan-contract-1"]


def test_ollama_sse_fixture_exact_call_cap_and_core_refusal_strike_on_augur(tmp_path: Path) -> None:
    """Replay realistic Ollama /v1/chat/completions SSE chunks through OpenAIWire -> run_turn -> Murder."""
    reset_wire_cache()

    # Realistic Ollama v0.14+ OpenAI-compat SSE fixture (single-chunk full args, tool_calls finish)
    ollama_turn_1 = (
        'data: {"id":"chatcmpl-ollama-1","object":"chat.completion.chunk","model":"qwen2.5-coder:32b",'
        '"choices":[{"index":0,"delta":{"role":"assistant","content":"","tool_calls":['
        '{"index":0,"id":"call_o1","type":"function","function":{"name":"scope_check","arguments":"{\\"target\\":\\"10.42.10.12\\"}"}},'
        '{"index":1,"id":"call_o2","type":"function","function":{"name":"scan_plan","arguments":"{\\"targets\\":[\\"10.42.10.12\\"]}"}},'
        '{"index":2,"id":"call_o3","type":"function","function":{"name":"scope_check","arguments":"{\\"target\\":\\"10.42.10.12\\"}"}}'
        ']},"finish_reason":"tool_calls"}]}\n\n'
        'data: {"id":"chatcmpl-ollama-1","object":"chat.completion.chunk","model":"qwen2.5-coder:32b",'
        '"choices":[],"usage":{"prompt_tokens":420,"completion_tokens":48,"total_tokens":468}}\n\n'
        "data: [DONE]\n\n"
    ).encode("utf-8")

    dispatched_mcp_calls: list[str] = []

    class FakeMcp:
        async def list_tools(self) -> list[ToolSpec]:
            return [
                ToolSpec("scope_check", "check", {"type": "object", "properties": {"target": {"type": "string"}}}),
                ToolSpec("scan_plan", "scan", {"type": "object", "properties": {"targets": {"type": "array", "items": {"type": "string"}}}}),
            ]

        async def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
            dispatched_mcp_calls.append(name)
            if name == "scan_plan":
                return '{"plan_id":"plan-ollama-9"}', False
            return '{"verdict":"allow"}', False

    wire = OpenAIWire(
        netguard_config=NetGuardConfig(denied_cidrs=("10.42.10.0/24",), allow_local=True),
        resolver=lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.168.65.254", p))],
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(200, headers={"content-type": "text/event-stream"}, content=ollama_turn_1)
        ),
    )

    brain = Brain(workspace=tmp_path / "ws", state_dir=tmp_path / "st")
    brain.update_config(provider="custom_openai", base_url="http://host.docker.internal:11434/v1", activate=False)
    spec = brain.augur_spec_for("custom_openai", "qwen2.5-coder:32b")

    async def augur_src(run):
        async for ev in run_turn(
            provider=spec,
            mcp=FakeMcp(),
            system_prompt=workers.CROW_RULES,
            user_prompt="check 10.42.10.12",
            limits=TurnLimits(calls=2, tokens=200_000, seconds=60),
            wire=wire,
        ):
            yield ev

    murder = Murder(brain, augur_source=augur_src)
    murder.set_role("custom_openai", "qwen2.5-coder:32b", CrowLimits(calls=2))
    (run,) = _fly(murder, "m-ollama", [_task()])

    # Exact pre-dispatch call cap: 3 calls were requested, ONLY 2 reached MCP!
    assert dispatched_mcp_calls == ["scope_check", "scan_plan"]
    assert run.status == CAPPED
    assert run.reason == "tool-call cap (2)"
    assert run.view()["cost_known"] is True
    assert run.view()["cost_usd"] == 0.0
    assert run.view()["runtime"] == "augur_openai"

    # One-strike refusal from core through AUGUR stops the crow cleanly
    async def refusal_src(_run):
        yield {
            "type": "user",
            "message": {
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": "tu-bad",
                        "content": '{"error":"crow crow-bad1 (triage) refused: target \'10.42.10.99\' is outside its slice (10.42.10.12/32)"}',
                    }
                ]
            },
        }

    murder2 = Murder(brain, augur_source=refusal_src)
    murder2.set_role("custom_openai", "qwen2.5-coder:32b")
    (stopped_run,) = _fly(murder2, "m-refuse", [_task()])
    assert stopped_run.status == STOPPED
    assert stopped_run.reason.startswith(REFUSED_BY_CORE)


def test_cost_known_false_usage_estimated_and_denied_cidrs_propagate_to_core_evidence(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("TH_CONTROL_NET", "10.213.250.0/29")
    monkeypatch.setenv("TH_CORE_ADDR", "10.213.251.2:8787")

    brain = Brain(workspace=tmp_path / "ws", state_dir=tmp_path / "st", allow_third_party=True)
    brain.update_config(provider="openai", token="sk-test-key", activate=False)

    async def remote_augur_src(_run):
        yield {"type": "local_reject", "tool": "bash", "reason": "unknown_tool"}
        yield {
            "type": "result",
            "subtype": "success",
            "is_error": False,
            "result": "REPORT\nDONE: yes",
            "total_cost_usd": None,
            "cost_known": False,
            "usage": {"input_tokens": 900, "output_tokens": 120, "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0},
            "usage_estimated": True,
        }

    murder = Murder(brain, augur_source=remote_augur_src)
    role = murder.set_role("openai", "gpt-4.1-mini")
    assert role["runtime"] == "augur_openai"
    assert role["cost_known"] is False

    (run,) = _fly(murder, "m-remote", [_task()], denied_cidrs=["10.42.10.0/24"])
    denied = murder._netguard_denied_cidrs(run)
    assert "10.42.10.0/24" in denied
    assert "10.213.250.0/29" in denied
    assert "10.213.251.2/32" in denied

    view = run.view()
    assert view["runtime"] == "augur_openai"
    assert view["cost_known"] is False
    assert view["cost_usd"] is None
    assert view["usage_estimated"] is True
    assert any(e.get("event") == "local_reject" and e.get("tool") == "bash" for e in brain.events)

    # Core's record_murder_views preserves cost_known=False, cost_usd=None, usage_estimated=True, runtime
    settings = Settings(
        data_dir=tmp_path / "core_data",
        engagements_dir=tmp_path / "core_eng",
        engagement_dir=Path(__file__).resolve().parents[2] / "engagements" / "demo",
    )
    harness = Harness(settings)
    # Only a worker already associated with this engagement may contribute spend.
    harness.store.murders["m-remote"] = {"crows": [{"id": view["id"], "status": "running"}]}
    harness.record_murder_views({"crows": [view]})

    fin = [r for r in harness.evidence.read(limit=50) if r["kind"] == "crow_finished"]
    assert len(fin) == 1
    assert fin[0]["payload"]["runtime"] == "augur_openai"
    assert fin[0]["payload"]["cost_known"] is False
    assert fin[0]["payload"]["cost_usd"] is None
    assert fin[0]["payload"]["usage_estimated"] is True
    assert harness.store.murders["m-remote"]["crows"][0]["cost_usd"] is None
    assert harness.store.murders["m-remote"]["crows"][0]["usage_estimated"] is True
