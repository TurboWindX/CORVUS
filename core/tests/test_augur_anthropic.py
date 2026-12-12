"""Tests for AUGUR Phase 2 direct Anthropic Messages SSE wire (`augur/wire_anthropic.py`)."""

from __future__ import annotations

import asyncio
import json
import socket
from typing import Any

import httpx
import pytest

from turboharness.augur import (
    AnthropicWire,
    AugurError,
    NetGuardConfig,
    ProviderSpec,
    ToolSpec,
    TurnLimits,
    run_turn,
)


def _public_resolver(_host: str, port: int) -> list[tuple]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", port))]


def _anth_sse(*events: dict[str, Any]) -> bytes:
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode("utf-8")


def test_anthropic_wire_streams_thinking_preserves_in_tool_loop_and_sets_cache_breakpoints() -> None:
    seen_bodies: list[dict] = []
    seen_headers: list[dict[str, str]] = []
    deltas: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_bodies.append(json.loads(request.content.decode("utf-8")))
        seen_headers.append(dict(request.headers))
        if len(seen_bodies) == 1:
            body = _anth_sse(
                {
                    "type": "message_start",
                    "message": {
                        "usage": {
                            "input_tokens": 200,
                            "cache_read_input_tokens": 500,
                            "cache_creation_input_tokens": 100,
                            "output_tokens": 1,
                        }
                    },
                },
                {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": ""}},
                {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "Plan check"}},
                {"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "sig-abc"}},
                {"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "toolu_1", "name": "scope_check", "input": {}}},
                {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": '{"target":"10.42.10.12"}'}},
                {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 42}},
            )
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)

        body = _anth_sse(
            {"type": "message_start", "message": {"usage": {"input_tokens": 300, "output_tokens": 1}}},
            {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Target "}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "is allowed."}},
            {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 18}},
        )
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)

    class FakeMcp:
        async def list_tools(self) -> list[ToolSpec]:
            return [ToolSpec("scope_check", "check", {"type": "object", "properties": {"target": {"type": "string"}}})]

        async def call_tool(self, name: str, args: dict[str, Any]) -> tuple[str, bool]:
            return '{"verdict":"allow"}', False

    wire = AnthropicWire(
        netguard_config=NetGuardConfig(allow_local=False),
        resolver=_public_resolver,
        transport=httpx.MockTransport(handler),
    )
    provider = ProviderSpec(
        name="anthropic_api",
        wire="anthropic",
        base_url="https://api.anthropic.com",
        model="claude-sonnet-4-6",
        api_key="sk-ant-test",
        local=False,
    )

    async def go():
        return [
            ev
            async for ev in run_turn(
                provider=provider,
                mcp=FakeMcp(),
                system_prompt="CORVUS system rules",
                user_prompt="Check 10.42.10.12",
                limits=TurnLimits(calls=4, tokens=50_000, seconds=60),
                wire=wire,
                on_text_delta=deltas.append,
            )
        ]

    events = asyncio.run(go())
    assert "".join(deltas) == "Target is allowed."
    assert len(seen_bodies) == 2

    # Prompt-caching breakpoints present on system and last tool
    assert seen_bodies[0]["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert seen_bodies[0]["tools"][-1]["cache_control"] == {"type": "ephemeral"}
    assert seen_headers[0]["x-api-key"] == "sk-ant-test"

    # Turn 2 preserved the thinking block + signature verbatim inside the tool loop!
    sent_assistant_blocks = seen_bodies[1]["messages"][1]["content"]
    assert sent_assistant_blocks[0] == {"type": "thinking", "thinking": "Plan check", "signature": "sig-abc"}
    assert sent_assistant_blocks[1]["type"] == "tool_use"
    # Tool result arrived as a proper user block
    assert seen_bodies[1]["messages"][2]["role"] == "user"
    assert seen_bodies[1]["messages"][2]["content"][0]["type"] == "tool_result"
    # Default max_tokens gives headroom when thinking shares the output budget
    assert seen_bodies[0]["max_tokens"] == 16384

    res = events[-1]
    assert res["type"] == "result" and res["is_error"] is False
    assert res["usage"]["input_tokens"] == 500
    assert res["usage"]["cache_read_input_tokens"] == 500
    assert res["usage"]["cache_creation_input_tokens"] == 100
    assert res["usage"]["output_tokens"] == 60
    assert res["cost_known"] is False and res["total_cost_usd"] is None


def test_anthropic_wire_honors_provider_max_tokens_and_extra_body() -> None:
    seen_bodies: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_bodies.append(json.loads(request.content.decode("utf-8")))
        body = _anth_sse(
            {"type": "message_start", "message": {"usage": {"input_tokens": 10, "output_tokens": 1}}},
            {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "ok"}},
            {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 2}},
        )
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)

    wire = AnthropicWire(
        netguard_config=NetGuardConfig(allow_local=False),
        resolver=_public_resolver,
        transport=httpx.MockTransport(handler),
    )
    provider = ProviderSpec(
        name="anthropic_api",
        wire="anthropic",
        base_url="https://api.anthropic.com",
        model="claude-sonnet-4-6",
        api_key="sk-ant-test",
        max_tokens=32768,
        extra_body={"thinking": {"type": "enabled", "budget_tokens": 8000}, "model": "must-not-override"},
    )
    asyncio.run(wire.complete(provider, [{"role": "user", "content": "hi"}], []))
    assert seen_bodies[0]["max_tokens"] == 32768
    assert seen_bodies[0]["thinking"] == {"type": "enabled", "budget_tokens": 8000}
    assert seen_bodies[0]["model"] == "claude-sonnet-4-6"


def test_anthropic_wire_blocks_redirects() -> None:
    wire = AnthropicWire(
        netguard_config=NetGuardConfig(allow_local=False),
        resolver=_public_resolver,
        transport=httpx.MockTransport(lambda _r: httpx.Response(307, headers={"Location": "http://10.213.250.2"})),
    )
    provider = ProviderSpec(
        name="anthropic_api",
        wire="anthropic",
        base_url="https://api.anthropic.com",
        model="claude-sonnet-4-6",
        api_key="sk-ant-test",
    )
    with pytest.raises(AugurError, match="redirected"):
        asyncio.run(wire.complete(provider, [{"role": "user", "content": "hi"}], []))
