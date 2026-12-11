"""Tests for AUGUR Phase 2 Brain integration: multi-turn threads, compaction, side_question, stop."""

from __future__ import annotations

import asyncio
import json
import socket
from pathlib import Path
from typing import Any

import httpx

from turboharness.assistant import Brain
from turboharness.augur import (
    NetGuardConfig,
    OpenAIWire,
    ToolSpec,
    reset_wire_cache,
    run_turn,
)


def _public_resolver(_host: str, port: int) -> list[tuple]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", port))]


def _sse(*chunks: dict[str, Any]) -> bytes:
    return ("".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n").encode("utf-8")


def test_brain_runs_multiturn_augur_persists_history_compacts_and_supports_side_question(tmp_path: Path) -> None:
    reset_wire_cache()
    seen_messages: list[list[dict]] = []
    mcp_calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        seen_messages.append(body["messages"])
        reply_text = f"Reply #{len(seen_messages)}"
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            content=_sse(
                {"choices": [{"delta": {"content": reply_text}, "finish_reason": "stop"}]},
                {"choices": [], "usage": {"prompt_tokens": 100, "completion_tokens": 20}},
            ),
        )

    class FakeMcp:
        async def list_tools(self) -> list[ToolSpec]:
            return [
                ToolSpec("resume_brief", "brief", {"type": "object", "properties": {}}),
                ToolSpec("exploration_summary", "dead ends", {"type": "object", "properties": {}}),
            ]

        async def call_tool(self, name: str, args: dict[str, Any]) -> tuple[str, bool]:
            mcp_calls.append(name)
            return f'{{"source":"{name}","status":"ok"}}', False

    wire = OpenAIWire(
        netguard_config=NetGuardConfig(allow_local=False),
        resolver=_public_resolver,
        transport=httpx.MockTransport(handler),
    )

    async def fake_augur_runner(*, spec, text, history, system_prompt, limits, on_text_delta):
        async for ev in run_turn(
            provider=spec,
            mcp=FakeMcp(),
            system_prompt=system_prompt,
            user_prompt=text,
            history=history,
            limits=limits,
            wire=wire,
            on_text_delta=on_text_delta,
            compact_threshold_bytes=400,
            compact_max_bytes=900,
        ):
            yield ev

    brain = Brain(
        workspace=tmp_path / "ws",
        state_dir=tmp_path / "st",
        allow_third_party=True,
        augur_runner=fake_augur_runner,
    )
    brain.update_config(provider="openai", token="sk-test", activate=True, model="gpt-4.1-mini")
    assert brain.provider == "openai" and brain.model == "gpt-4.1-mini"
    st = brain.state()
    assert st["runtime"] == "augur_openai"
    assert st["cost_known"] is False

    async def scenario():
        # Turn 1
        brain.start("First operator message on 10.42.10.10")
        assert brain.task is not None
        await brain.task

        # Turn 2 (carries Turn 1 history!)
        brain.start("Second operator message — follow up with extra context " + ("A" * 800))
        await brain.task

        # Turn 3 (prior history > compact_max_bytes=900 -> triggers deterministic hard compaction calling resume_brief!)
        brain.start("Third operator message after compaction")
        await brain.task

        # Stateless side_question does NOT modify active thread messages.json!
        before_msgs = brain._load_thread_messages(brain.active_thread_id)
        side = await brain.side_question("Quick one-shot question?")
        after_msgs = brain._load_thread_messages(brain.active_thread_id)
        return before_msgs, side, after_msgs

    before_msgs, side, after_msgs = asyncio.run(scenario())

    # Turn 2 received Turn 1's user + assistant messages
    assert any("First operator message" in str(m.get("content")) for m in seen_messages[1])
    # Hard compaction fetched deterministic state from core over MCP (zero LLM summary)
    assert "resume_brief" in mcp_calls
    assert "exploration_summary" in mcp_calls
    assert any(e.get("kind") == "notice" and "Context compacted" in str(e.get("text")) for e in brain.events)
    # Usage counted across the 3 Brain turns
    assert brain.usage["turns"] == 3
    # Side question succeeded and left thread history untouched
    assert side["ok"] is True
    assert side["text"] == "Reply #4"
    assert before_msgs == after_msgs

    # Mid-thread provider switch strips provider-specific thinking_blocks cleanly
    tid = brain.active_thread_id
    brain._save_thread_messages(
        tid,
        [{"role": "assistant", "content": "hi", "thinking_blocks": [{"type": "thinking", "thinking": "x"}]}],
        provider="openai",
    )
    switched = brain._load_thread_messages(tid, target_provider="gemini_api")
    assert "thinking_blocks" not in switched[0]


def test_brain_stop_cancels_active_augur_turn_cleanly(tmp_path: Path) -> None:
    started_ev = asyncio.Event()

    async def hanging_runner(**_kwargs):
        started_ev.set()
        await asyncio.sleep(30)
        yield {"type": "result", "subtype": "success", "is_error": False, "result": "never"}

    brain = Brain(
        workspace=tmp_path / "ws",
        state_dir=tmp_path / "st",
        allow_third_party=True,
        augur_runner=hanging_runner,
    )
    brain.update_config(provider="gemini_api", token="AIza-test", activate=True, model="gemini-2.5-flash")

    async def scenario():
        brain.start("Long analysis")
        await started_ev.wait()
        stopped = await brain.stop()
        return stopped

    assert asyncio.run(scenario()) is True
    assert brain.busy is False
    done = [e for e in brain.events if e.get("kind") == "done"]
    assert done and done[-1]["ok"] is False and "stopped" in done[-1]["error"]
