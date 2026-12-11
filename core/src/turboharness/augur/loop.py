"""AUGUR core MCP-only turn loop.

Emits normalized event dicts compatible with CORVUS's `Workers._run()` and `Brain`:
  - {"type": "assistant", "message": {"content": [...], "usage": {...}}, "usage_estimated": bool}
  - {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": ..., "content": ..., "is_error": ...}]}}
  - {"type": "local_reject", "tool": ..., "reason": "unknown_tool" | "invalid_json"}
  - {"type": "result", "subtype": ..., "is_error": bool, "result": str,
     "total_cost_usd": float | None, "cost_known": bool, "usage": {...}, "usage_estimated": bool}

Security invariants:
  - ZERO local tools (no shell, no filesystem, no arbitrary HTTP). Every tool originates from
    `mcp.list_tools()` as filtered by `core` for the caller's bearer token.
  - Tool call cap (`limits.calls`) is checked BEFORE dispatching `tools/call` (exact cap).
  - Unknown tool names and malformed JSON arguments are rejected locally as `tool_result` errors,
    still counted against `limits.calls`, emitted as `local_reject` events, and forwarded via
    `on_local_reject` so `core` records them in `evidence.jsonl`.
  - Never reads Claude Code's OAuth credentials.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

from .compact import estimate_history_bytes, hard_compact, micro_compact
from .mcp_client import McpClient
from .schema import mcp_tool_to_openai
from .types import (
    AugurError,
    ProviderSpec,
    SchemaConversionError,
    TurnLimits,
    TurnUsage,
)
from .wire_anthropic import AnthropicWire
from .wire_openai import OpenAIWire

logger = logging.getLogger(__name__)

LocalRejectHook = Callable[[str, str], Awaitable[None] | None]


def _clip_name(name: str, limit: int = 80) -> str:
    clean = (name or "").strip()
    return clean if len(clean) <= limit else clean[:limit] + "…"


async def _fire_reject_hook(hook: LocalRejectHook | None, tool_name: str, reason: str) -> None:
    if hook is None:
        return
    try:
        res = hook(tool_name, reason)
        if asyncio.iscoroutine(res) or isinstance(res, Awaitable):
            await res
    except Exception:  # audit hook failure must never crash the crow
        pass


async def _fetch_deterministic_brief(mcp: McpClient, allowed_names: set[str]) -> str:
    """Pull deterministic engagement state from `core` over MCP for hard compaction (zero LLM summary)."""
    chunks: list[str] = []
    for tool_name in ("resume_brief", "exploration_summary"):
        if tool_name not in allowed_names:
            continue
        try:
            text, is_err = await mcp.call_tool(tool_name, {})
            if not is_err and text.strip():
                chunks.append(f"## {tool_name}\n{text.strip()[:6000]}")
        except Exception:
            continue
    return "\n\n".join(chunks)


async def run_turn(
    *,
    provider: ProviderSpec,
    mcp: McpClient,
    system_prompt: str,
    user_prompt: str,
    history: list[dict[str, Any]] | None = None,
    limits: TurnLimits | None = None,
    wire: OpenAIWire | AnthropicWire | None = None,
    on_local_reject: LocalRejectHook | None = None,
    on_text_delta: Callable[[str], None] | None = None,
    compact_threshold_bytes: int = 120_000,
    compact_max_bytes: int = 200_000,
    clock: Callable[[], float] = time.monotonic,
) -> AsyncIterator[dict[str, Any]]:
    """Run one bounded, MCP-only multi-step agent turn and yield normalized stream events."""
    if provider.wire not in ("openai", "anthropic"):
        raise AugurError(f"AUGUR supports wire='openai' or 'anthropic', got {provider.wire!r}")

    lim = limits or TurnLimits()
    if wire is not None:
        driver = wire
    elif provider.wire == "anthropic":
        driver = AnthropicWire()
    else:
        driver = OpenAIWire()
    started = clock()

    raw_specs = await mcp.list_tools()
    allowed_names: set[str] = set()
    openai_tools: list[dict[str, Any]] = []
    for spec in raw_specs:
        try:
            openai_tools.append(mcp_tool_to_openai(spec))
            allowed_names.add(spec.name)
        except SchemaConversionError as exc:
            # Never loosen an unconvertible schema: withhold and log it.
            logger.warning("AUGUR withheld MCP tool %r: %s", spec.name, exc)

    # Seed from prior canonical thread history (if multi-turn Brain) and run threshold compaction.
    convo: list[dict[str, Any]] = [
        dict(m) for m in (history or []) if isinstance(m, dict) and m.get("role") != "system"
    ]
    if convo and estimate_history_bytes(convo) >= compact_threshold_bytes:
        convo, pruned = micro_compact(convo, threshold_bytes=compact_threshold_bytes)
        if pruned:
            yield {"type": "compacted", "mode": "micro", "pruned_tools": pruned}
    if convo and estimate_history_bytes(convo) > compact_max_bytes:
        brief = await _fetch_deterministic_brief(mcp, allowed_names)
        convo, dropped = hard_compact(
            convo,
            max_bytes=compact_max_bytes,
            deterministic_brief=brief,
        )
        if dropped:
            yield {"type": "compacted", "mode": "hard", "dropped_turns": dropped}

    convo.append({"role": "user", "content": user_prompt})

    def _wire_messages() -> list[dict[str, Any]]:
        if system_prompt.strip():
            return [{"role": "system", "content": system_prompt.strip()}, *convo]
        return list(convo)

    total_usage = TurnUsage()
    total_cost: float | None = 0.0 if provider.local else None
    cost_known: bool = True if provider.local else False
    calls_used = 0
    last_text = ""

    for _step in range(max(1, lim.max_steps)):
        elapsed = clock() - started
        remaining = lim.seconds - elapsed
        if remaining <= 0:
            yield {
                "type": "result",
                "subtype": "capped",
                "is_error": True,
                "result": last_text,
                "reason": f"time cap ({int(lim.seconds)}s)",
                "total_cost_usd": total_cost,
                "cost_known": cost_known,
                "usage": total_usage.as_dict(),
                "usage_estimated": total_usage.estimated,
                "history": convo,
            }
            return

        req_timeout = max(5.0, min(lim.idle_seconds, remaining))
        reply = await driver.complete(
            provider,
            _wire_messages(),
            openai_tools,
            timeout_s=req_timeout,
            on_text_delta=on_text_delta,
        )

        total_usage.add(reply.usage)
        if reply.cost_known and reply.cost_usd is not None:
            if total_cost is None:
                total_cost = 0.0
            total_cost = round(total_cost + reply.cost_usd, 6)
            cost_known = True
        elif not provider.local:
            cost_known = False
            total_cost = None

        if reply.text:
            last_text = reply.text

        # Enforce exact pre-dispatch call cap: never emit or dispatch tool calls beyond `lim.calls`.
        remaining_calls = max(0, lim.calls - calls_used)
        executable_calls = reply.tool_calls[:remaining_calls]
        hit_call_cap = len(reply.tool_calls) > remaining_calls

        # Build canonical Anthropic-style content blocks for the emitted `assistant` event.
        assistant_blocks: list[dict[str, Any]] = []
        if reply.text:
            assistant_blocks.append({"type": "text", "text": reply.text})

        openai_assistant_msg: dict[str, Any] = {"role": "assistant", "content": reply.text or None}
        if reply.thinking_blocks:
            openai_assistant_msg["thinking_blocks"] = list(reply.thinking_blocks)
        if executable_calls:
            openai_assistant_msg["tool_calls"] = [
                {
                    "id": tc.id,
                    "type": "function",
                    "function": {"name": tc.name, "arguments": tc.raw_arguments},
                }
                for tc in executable_calls
            ]
            for tc in executable_calls:
                try:
                    parsed_preview = json.loads(tc.raw_arguments)
                    if not isinstance(parsed_preview, dict):
                        parsed_preview = {"_raw": tc.raw_arguments[:200]}
                except ValueError:
                    parsed_preview = {"_invalid_json": True}
                assistant_blocks.append(
                    {"type": "tool_use", "id": tc.id, "name": tc.name, "input": parsed_preview}
                )

        yield {
            "type": "assistant",
            "message": {
                "content": assistant_blocks,
                "usage": reply.usage.as_dict(),
            },
            "usage_estimated": reply.usage.estimated,
        }

        if total_usage.total_tokens > lim.tokens:
            convo.append(openai_assistant_msg)
            yield {
                "type": "result",
                "subtype": "capped",
                "is_error": True,
                "result": last_text,
                "reason": f"token cap ({lim.tokens})",
                "total_cost_usd": total_cost,
                "cost_known": cost_known,
                "usage": total_usage.as_dict(),
                "usage_estimated": total_usage.estimated,
                "history": convo,
            }
            return

        # No tool calls -> the model finished its turn cleanly.
        if not reply.tool_calls:
            convo.append(openai_assistant_msg)
            yield {
                "type": "result",
                "subtype": "success",
                "is_error": False,
                "result": last_text,
                "total_cost_usd": total_cost,
                "cost_known": cost_known,
                "usage": total_usage.as_dict(),
                "usage_estimated": total_usage.estimated,
                "history": convo,
            }
            return

        if not executable_calls and hit_call_cap:
            yield {
                "type": "result",
                "subtype": "capped",
                "is_error": True,
                "result": last_text,
                "reason": f"tool-call cap ({lim.calls})",
                "total_cost_usd": total_cost,
                "cost_known": cost_known,
                "usage": total_usage.as_dict(),
                "usage_estimated": total_usage.estimated,
                "history": convo,
            }
            return

        convo.append(openai_assistant_msg)
        user_result_blocks: list[dict[str, Any]] = []

        for tc in executable_calls:
            calls_used += 1
            clipped = _clip_name(tc.name)

            # Local rejection 1: unknown tool name (not in core's tools/list for this lease)
            if tc.name not in allowed_names:
                err_msg = (
                    f"AUGUR local rejection: unknown tool {clipped!r}. "
                    f"Allowed tools: {', '.join(sorted(allowed_names)) or '(none)'}"
                )
                yield {"type": "local_reject", "tool": clipped, "reason": "unknown_tool"}
                await _fire_reject_hook(on_local_reject, clipped, "unknown_tool")
                user_result_blocks.append(
                    {"type": "tool_result", "tool_use_id": tc.id, "content": err_msg, "is_error": True}
                )
                convo.append({"role": "tool", "tool_call_id": tc.id, "content": err_msg})
                continue

            # Local rejection 2: malformed JSON or non-object arguments
            try:
                args = json.loads(tc.raw_arguments)
                if not isinstance(args, dict):
                    raise ValueError("tool arguments must be a JSON object")
            except ValueError as exc:
                err_msg = f"AUGUR local rejection: invalid JSON arguments for {clipped!r}: {exc}"
                yield {"type": "local_reject", "tool": clipped, "reason": "invalid_json"}
                await _fire_reject_hook(on_local_reject, clipped, "invalid_json")
                user_result_blocks.append(
                    {"type": "tool_result", "tool_use_id": tc.id, "content": err_msg, "is_error": True}
                )
                convo.append({"role": "tool", "tool_call_id": tc.id, "content": err_msg})
                continue

            # Dispatch to core over MCP (core enforces scope, slice, crowfence, and logs assistant_tool).
            result_text, is_error = await mcp.call_tool(tc.name, args)
            user_result_blocks.append(
                {
                    "type": "tool_result",
                    "tool_use_id": tc.id,
                    "content": result_text,
                    "is_error": is_error,
                }
            )
            convo.append({"role": "tool", "tool_call_id": tc.id, "content": result_text})

        yield {"type": "user", "message": {"content": user_result_blocks}}

        if hit_call_cap:
            yield {
                "type": "result",
                "subtype": "capped",
                "is_error": True,
                "result": last_text,
                "reason": f"tool-call cap ({lim.calls})",
                "total_cost_usd": total_cost,
                "cost_known": cost_known,
                "usage": total_usage.as_dict(),
                "usage_estimated": total_usage.estimated,
                "history": convo,
            }
            return

    yield {
        "type": "result",
        "subtype": "capped",
        "is_error": True,
        "result": last_text,
        "reason": f"max steps ({lim.max_steps})",
        "total_cost_usd": total_cost,
        "cost_known": cost_known,
        "usage": total_usage.as_dict(),
        "usage_estimated": total_usage.estimated,
        "history": convo,
    }
