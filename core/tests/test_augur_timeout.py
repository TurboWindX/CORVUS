"""Deadline handling with synthetic, side-effect-free calls and no network."""

import asyncio

import pytest

from turboharness.augur.loop import run_turn
from turboharness.augur.types import ProviderSpec, ToolCallRequest, ToolSpec, TurnLimits, TurnUsage, WireResponse


class Fixture:
    def __init__(self, mode):
        self.mode = mode
        self.now = 0.0
        self.called = []
        self.cancelled = False

    async def list_tools(self):
        return [ToolSpec("noop", "fixture", {"type": "object", "properties": {}})]

    async def complete(self, *args, **kwargs):
        calls = [ToolCallRequest(key, "noop", "{}") for key in ("first", "second", "last")]
        return WireResponse("", calls, TurnUsage())

    async def call_tool(self, name, args):
        self.called.append(name)
        if self.mode == "first_timeout":
            raise TimeoutError
        if len(self.called) == 1:
            if self.mode == "expired":
                self.now = 1.0
            return "first result", False
        if self.mode == "timeout":
            raise TimeoutError
        try:
            await asyncio.Event().wait()
        finally:
            self.cancelled = True


@pytest.mark.parametrize("mode", ["expired", "first_timeout", "timeout", "slow"])
def test_deadline_pairs_all_calls_and_stops_dispatch(mode):
    fixture = Fixture(mode)

    async def collect():
        turn = run_turn(
            provider=ProviderSpec("fixture", "openai", "https://example.invalid", "fixture"),
            mcp=fixture, wire=fixture, system_prompt="", user_prompt="test",
            limits=TurnLimits(seconds=0.05), clock=lambda: fixture.now,
        )
        # A generous outer deadline catches the old one-second timeout floor.
        async with asyncio.timeout(0.75):
            return [event async for event in turn]

    events = asyncio.run(collect())
    result = events[-1]
    assert result["subtype"] == "capped" and "time cap" in result["reason"]
    assert fixture.called == ["noop"] * (1 if mode in ("expired", "first_timeout") else 2)
    assert fixture.cancelled == (mode == "slow")
    history = result["history"]
    ids = [c["id"] for m in history for c in m.get("tool_calls", [])]
    replies = [m for m in history if m["role"] == "tool"]
    assert [m["tool_call_id"] for m in replies] == ids == ["first", "second", "last"]
    blocks = [block for e in events if e["type"] == "user" for block in e["message"]["content"]]
    assert [b["tool_use_id"] for b in blocks] == ids
    assert [b["content"] for b in blocks] == [m["content"] for m in replies]
    assert [b["is_error"] for b in blocks] == [mode == "first_timeout", True, True]
    if mode != "first_timeout":
        assert blocks[0]["content"] == "first result"
    assert "not started" in blocks[-1]["content"]
    if mode != "expired":
        assert "unknown" in blocks[len(fixture.called) - 1]["content"]
