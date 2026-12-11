"""One real AUGUR worker turn on the bundled local model, from inside the assistant container.

The murder plumbing (a token the core minted) needs the operator's session, which a script does
not have; this runs the part underneath it for real: AUGUR's own turn loop, the OpenAI wire, the
assistant egress gate, and the bundled Ollama -- with a stand-in for the MCP server (one tool).

    docker cp lab/localllm-turn.py turboharness-assistant-1:/tmp/turn.py
    docker exec turboharness-assistant-1 python /tmp/turn.py [model]
"""

import asyncio
import json
import sys
import time

from turboharness.augur.loop import run_turn
from turboharness.augur.types import ProviderSpec, ToolSpec, TurnLimits

MODEL = sys.argv[1] if len(sys.argv) > 1 else "qwen3:4b"


class StandInMcp:
    """What the core's MCP endpoint is to a worker: a tool list, and calls answered."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    async def list_tools(self) -> list[ToolSpec]:
        return [ToolSpec(name="coverage", description="The engagement's coverage verdict. Takes no arguments.",
                         input_schema={"type": "object", "properties": {}})]

    async def call_tool(self, name: str, arguments_json: str) -> tuple[str, bool]:
        self.calls.append((name, arguments_json))
        return json.dumps({"verdict": "LAB-STAND-IN: 3 of 10 ranges covered"}), False


async def main() -> None:
    provider = ProviderSpec(name="bundled", wire="openai", base_url="http://10.213.251.4:11434/v1",
                            model=MODEL, local=True)
    mcp = StandInMcp()
    started, text, called = time.time(), [], 0
    async for event in run_turn(
        provider=provider,
        mcp=mcp,
        system_prompt="You are a worker. You have only the harness's tools. End with a one-line report.",
        user_prompt="Call the tool coverage once and tell me the verdict it returned, in one sentence.",
        limits=TurnLimits(calls=3, tokens=4000, seconds=600, idle_seconds=300, max_steps=6),
    ):
        kind = event.get("type")
        if kind == "tool_call":
            called += 1
        if kind in ("text", "assistant_text") and event.get("text"):
            text.append(event["text"])
        print(f"{time.time() - started:6.1f}s {json.dumps(event)[:260]}")
    print(f"model={MODEL} tool_calls_made={len(mcp.calls)} seconds={time.time() - started:.1f}")
    print("TEXT:", "".join(text)[:600])


asyncio.run(main())
