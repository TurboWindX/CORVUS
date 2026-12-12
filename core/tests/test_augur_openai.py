"""Tests for AUGUR OpenAI wire streaming, caps, local rejections, cost accounting, and core audit hook."""

from __future__ import annotations

import asyncio
import json
import socket
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient

from turboharness.api.app import create_app
from turboharness.augur import (
    NetGuardConfig,
    OpenAIWire,
    ProviderSpec,
    ToolSpec,
    TurnLimits,
    reset_wire_cache,
    run_turn,
)
from turboharness.mcp_server import build_mcp
from turboharness.service import Harness
from turboharness.settings import Settings


def _public_resolver(_host: str, port: int) -> list[tuple]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", port))]


class FakeMcp:
    def __init__(self, tools: list[ToolSpec], answers: dict[str, str]) -> None:
        self._tools = tools
        self._answers = answers
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def list_tools(self) -> list[ToolSpec]:
        return list(self._tools)

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        self.calls.append((name, arguments))
        return self._answers.get(name, '{"ok": true}'), False


def _sse(*chunks: dict[str, Any]) -> bytes:
    lines = [f"data: {json.dumps(c)}\n\n" for c in chunks]
    lines.append("data: [DONE]\n\n")
    return "".join(lines).encode("utf-8")


def test_augur_openai_quirky_tool_streaming_local_rejects_and_exact_call_cap() -> None:
    reset_wire_cache()
    step = {"n": 0}
    local_rejects: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        step["n"] += 1
        if step["n"] == 1:
            # Quirky stream: tool call 1 has missing index on continuation chunk, tool call 2 is hallucinated,
            # tool call 3 has broken JSON arguments.
            body = _sse(
                {
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {"id": "tc1", "function": {"name": "scope_check", "arguments": '{"target":'}},
                                ]
                            }
                        }
                    ]
                },
                {
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    # missing index and id -> continuation of tc1
                                    {"function": {"arguments": '"10.42.10.12"}'}},
                                    {"index": 1, "id": "tc2", "function": {"name": "shell_exec", "arguments": '{"cmd":"id"}'}},
                                    {"index": 2, "id": "tc3", "function": {"name": "scope_check", "arguments": "{bad-json"}},
                                ]
                            },
                            "finish_reason": "tool_calls",
                        }
                    ]
                },
                {"choices": [], "usage": {"prompt_tokens": 120, "completion_tokens": 35, "prompt_tokens_details": {"cached_tokens": 20}}},
            )
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)

        # Turn 2: model saw the tool results and writes final report
        body = _sse(
            {"choices": [{"delta": {"content": "REPORT\nDONE: yes\nFOUND: host in scope"}, "finish_reason": "stop"}]},
            {"choices": [], "usage": {"prompt_tokens": 200, "completion_tokens": 15}},
        )
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)

    mcp = FakeMcp(
        tools=[ToolSpec("scope_check", "check target", {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]})],
        answers={"scope_check": '{"verdict":"allow"}'},
    )
    wire = OpenAIWire(
        netguard_config=NetGuardConfig(allow_local=False),
        resolver=_public_resolver,
        transport=httpx.MockTransport(handler),
    )
    provider = ProviderSpec(
        name="openai",
        wire="openai",
        base_url="https://api.openai.com/v1",
        model="gpt-4.1-mini",
        api_key="sk-test",
        local=False,
    )

    async def collect():
        return [
            ev
            async for ev in run_turn(
                provider=provider,
                mcp=mcp,
                system_prompt="You are a crow.",
                user_prompt="Check 10.42.10.12",
                limits=TurnLimits(calls=5, tokens=50_000, seconds=60),
                wire=wire,
                on_local_reject=lambda name, reason: local_rejects.append((name, reason)),
            )
        ]

    events = asyncio.run(collect())
    # Only the valid scope_check reached MCP; shell_exec and broken JSON were rejected locally
    assert mcp.calls == [("scope_check", {"target": "10.42.10.12"})]
    assert local_rejects == [("shell_exec", "unknown_tool"), ("scope_check", "invalid_json")]
    assert [e for e in events if e["type"] == "local_reject"] == [
        {"type": "local_reject", "tool": "shell_exec", "reason": "unknown_tool"},
        {"type": "local_reject", "tool": "scope_check", "reason": "invalid_json"},
    ]

    result = events[-1]
    assert result["type"] == "result"
    assert result["is_error"] is False
    assert "DONE: yes" in result["result"]
    # Remote OpenAI wire has unknown USD cost (never silently 0.0!)
    assert result["cost_known"] is False
    assert result["total_cost_usd"] is None
    # Usage normalized: turn 1 (100 uncached + 20 cached + 35 out) + turn 2 (200 uncached + 15 out)
    assert result["usage"]["input_tokens"] == 300
    assert result["usage"]["cache_read_input_tokens"] == 20
    assert result["usage"]["output_tokens"] == 50
    assert result["usage_estimated"] is False


def test_stream_options_400_retry_memoized_and_bytes_div_3_usage_fallback() -> None:
    reset_wire_cache()
    seen_payloads: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content.decode("utf-8"))
        seen_payloads.append(payload)
        if "stream_options" in payload:
            return httpx.Response(400, json={"error": "unknown field: stream_options"})
        # Server succeeds without stream_options AND sends NO usage chunk (silent server)
        body = _sse({"choices": [{"delta": {"content": "all done"}, "finish_reason": "stop"}]})
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)

    wire = OpenAIWire(
        netguard_config=NetGuardConfig(allow_local=True),
        resolver=lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.168.65.254", p))],
        transport=httpx.MockTransport(handler),
    )
    local_provider = ProviderSpec(
        name="custom_openai",
        wire="openai",
        base_url="http://host.docker.internal:8000/v1",
        model="qwen2.5-coder",
        local=True,
    )
    mcp = FakeMcp(tools=[], answers={})

    async def run_once():
        return [
            ev
            async for ev in run_turn(
                provider=local_provider,
                mcp=mcp,
                system_prompt="sys",
                user_prompt="hello",
                limits=TurnLimits(calls=4, tokens=50_000, seconds=60),
                wire=wire,
            )
        ]

    ev1 = asyncio.run(run_once())
    ev2 = asyncio.run(run_once())

    # First run tried stream_options (400) -> retried without (200); second run skipped stream_options (memoized!)
    assert len(seen_payloads) == 3
    assert "stream_options" in seen_payloads[0]
    assert "stream_options" not in seen_payloads[1]
    assert "stream_options" not in seen_payloads[2]

    res = ev1[-1]
    assert res["usage_estimated"] is True
    assert res["usage"]["input_tokens"] > 0
    assert res["usage"]["output_tokens"] > 0
    # Local provider has true marginal cost $0.00
    assert res["cost_known"] is True
    assert res["total_cost_usd"] == 0.0
    assert ev2[-1]["usage_estimated"] is True


def test_murder_dispatch_refuses_unknown_cost_under_usd_cap_and_local_reject_logs_evidence(tmp_path: Path) -> None:
    settings = Settings(
        data_dir=tmp_path / "data",
        engagements_dir=tmp_path / "eng",
        engagement_dir=Path(__file__).resolve().parents[2] / "engagements" / "demo",
    )
    app = create_app(settings)
    harness: Harness = app.state.harness
    harness.autonomy.set_budget(max_turns=None, max_cost_usd=2.0, max_tokens=None, operator="operator")

    async def fake_assistant(method: str, path: str, **kwargs):
        if method == "GET" and path == "/murder/role":
            return {"provider": "openai", "label": "OpenAI API (AUGUR)", "runtime": "augur_openai", "cost_known": False}
        raise AssertionError(f"must not dispatch when cost_known is False under USD cap: {method} {path}")

    mcp = build_mcp(harness, assistant_call=fake_assistant)
    raw = asyncio.run(
        mcp.call_tool(
            "murder_dispatch",
            {"tasks": [{"name": "w1", "brief": "check", "addresses": ["10.213.77.5"], "tools": ["scope_check"]}]},
        )
    )
    payload = json.loads(raw.content[0].text)
    assert "cannot measure USD cost" in payload["error"]

    # Active crow can report local rejection into evidence.jsonl; bogus token gets 401
    _, crow_ids, tokens, _ = harness.crows.mint_murder(
        [{"name": "w1", "brief": "check", "addresses": ["10.213.77.5"], "tools": ["scope_check"]}],
        {"scope_check"},
    )
    with TestClient(app, base_url="http://localhost:8787") as client:
        r_unauth = client.post("/api/murder/local_reject", json={"tool": "bash", "reason": "unknown_tool"})
        assert r_unauth.status_code == 401

        r_ok = client.post(
            "/api/murder/local_reject",
            headers={"Authorization": f"Bearer {tokens['w1']}"},
            json={"tool": "shell_exec", "reason": "unknown_tool"},
        )
        assert r_ok.status_code == 200

    recs = [r for r in harness.evidence.read(limit=50) if r["kind"] == "crow_local_reject"]
    assert len(recs) == 1
    assert recs[0]["payload"]["crow"] == crow_ids["w1"]
    assert recs[0]["payload"]["tool"] == "shell_exec"
    assert recs[0]["payload"]["reason"] == "unknown_tool"


def test_a_providers_extra_body_fields_are_sent_and_cannot_replace_the_wires_own() -> None:
    """A provider spec may carry fields of the request body the wire does not know (a local
    engine's thinking switch). They are sent beside what the wire builds, on every attempt, and
    never in place of the wire's own: a spec that names `model` or `tools` changes nothing."""
    reset_wire_cache()
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content.decode("utf-8"))
        seen.append(payload)
        return httpx.Response(200, headers={"content-type": "text/event-stream"},
                              content=_sse({"choices": [{"delta": {"content": "ok"}, "finish_reason": "stop"}]}))

    wire = OpenAIWire(
        netguard_config=NetGuardConfig(allow_local=True),
        resolver=lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.168.65.254", p))],
        transport=httpx.MockTransport(handler),
    )

    def provider(extra: dict) -> ProviderSpec:
        return ProviderSpec(name="custom_openai", wire="openai", base_url="http://host.docker.internal:11434/v1",
                            model="qwen3:4b", local=True, extra_body=extra)

    async def run_once(spec: ProviderSpec) -> None:
        async for _ in run_turn(provider=spec, mcp=FakeMcp(tools=[], answers={}), system_prompt="sys", user_prompt="hi",
                                limits=TurnLimits(calls=2, tokens=10_000, seconds=30), wire=wire):
            pass

    asyncio.run(run_once(provider({"reasoning_effort": "none"})))
    asyncio.run(run_once(provider({"reasoning_effort": "none", "model": "another-model", "tools": [], "messages": []})))
    asyncio.run(run_once(provider({})))
    assert len(seen) == 3
    assert seen[0]["reasoning_effort"] == "none" and seen[0]["model"] == "qwen3:4b"
    # the wire's own fields are not the spec's to replace, and its extra ones still ride along
    assert seen[1]["reasoning_effort"] == "none" and seen[1]["model"] == "qwen3:4b" and seen[1]["tools"] == []
    assert seen[1]["messages"] != [] and "stream" in seen[1]
    assert "reasoning_effort" not in seen[2]  # nothing extra: the body is what it always was
    assert seen[0].keys() - {"reasoning_effort"} == seen[2].keys()
