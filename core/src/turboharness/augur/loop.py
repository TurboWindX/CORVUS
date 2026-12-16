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

The closing step (`wrap_up`, a worker's turn only): a turn that is ended by a cap used to end with
whatever the model had last said, which is seldom a report. With `wrap_up` set, the model is told
which limit it reached and gets ONE more request to write its report. Nothing it asks for in that
request is run. The caps stay what they were: the request is made inside the time that is left,
and room is kept for it (a share of the time, and the tokens of one more step) so that it does
not go past them. The result is still `capped`, with the reason.
"""

from __future__ import annotations

import asyncio
import inspect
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
    WireResponse,
)
from .wire_anthropic import AnthropicWire
from .wire_openai import OpenAIWire

logger = logging.getLogger(__name__)

LocalRejectHook = Callable[[str, str], Awaitable[None] | None]

# The time kept back for the closing step: a fifth of the turn, and never more than this.
WRAP_UP_SECONDS = 90.0


def wrap_up_reserve(seconds: float) -> float:
    """How much of a turn's time is kept for the closing step."""
    return min(WRAP_UP_SECONDS, max(0.0, seconds) / 5)


def _takes_budget(complete: Callable[..., Any]) -> bool:
    """Whether a wire's `complete` takes `budget_s`, the time a request may use with every
    attempt and wait included. AUGUR's own wires do; a stand-in written to the older signature
    is called as it always was."""
    try:
        params = inspect.signature(complete).parameters
    except (TypeError, ValueError):
        return False
    return "budget_s" in params or any(p.kind is p.VAR_KEYWORD for p in params.values())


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
    wrap_up: str | None = None,
) -> AsyncIterator[dict[str, Any]]:
    """Run one bounded, MCP-only multi-step agent turn and yield normalized stream events.

    `wrap_up`: the harness's words for the closing step (see the module's text), with `{reason}`
    where the limit is named. Without it a capped turn ends at once, as it always did."""
    if provider.wire not in ("openai", "anthropic"):
        raise AugurError(f"AUGUR supports wire='openai' or 'anthropic', got {provider.wire!r}")

    lim = limits or TurnLimits()
    if wire is not None:
        driver = wire
    elif provider.wire == "anthropic":
        driver = AnthropicWire()
    else:
        driver = OpenAIWire()
    budgeted = _takes_budget(driver.complete)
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
        before = convo
        convo, dropped = hard_compact(
            convo,
            max_bytes=compact_max_bytes,
            deterministic_brief=brief,
        )
        if dropped:
            yield {"type": "compacted", "mode": "hard", "dropped_turns": dropped}
        elif convo is not before:
            # No turn went, but tool outputs were shortened to make the thread fit: the operator
            # is told of that as well. The messages are the same ones, in the same order.
            shortened = sum(
                1 for old, new in zip(before, convo, strict=False) if old.get("content") != new.get("content")
            )
            if shortened:
                yield {"type": "compacted", "mode": "micro", "pruned_tools": shortened}

    convo.append({"role": "user", "content": user_prompt})

    def _wire_messages() -> list[dict[str, Any]]:
        if system_prompt.strip():
            return [{"role": "system", "content": system_prompt.strip()}, *convo]
        return list(convo)

    total_usage = TurnUsage()
    total_cost: float | None = 0.0 if provider.local else None
    cost_known: bool = True if provider.local else False
    saw_unpriced = False
    calls_used = 0
    last_text = ""
    last_step_tokens = 0
    time_reason = f"time cap ({int(lim.seconds)}s)"
    token_reason = f"token cap ({lim.tokens})"
    call_reason = f"tool-call cap ({lim.calls})"

    def _account(reply: WireResponse) -> None:
        nonlocal total_cost, cost_known, saw_unpriced
        total_usage.add(reply.usage)
        if reply.cost_known and reply.cost_usd is not None:
            if not saw_unpriced:
                total_cost = round((total_cost or 0.0) + reply.cost_usd, 6)
                cost_known = True
        elif not provider.local:
            saw_unpriced = True
            cost_known = False
            total_cost = None

    def _capped(reason: str) -> dict[str, Any]:
        return {
            "type": "result",
            "subtype": "capped",
            "is_error": True,
            "result": last_text,
            "reason": reason,
            "total_cost_usd": total_cost,
            "cost_known": cost_known,
            "usage": total_usage.as_dict(),
            "usage_estimated": total_usage.estimated,
            "history": convo,
        }

    async def _close(reason: str) -> AsyncIterator[dict[str, Any]]:
        """End a turn at a cap. With `wrap_up`, the model first gets one request to write its
        report, inside the time that is left."""
        nonlocal last_text
        remaining = lim.seconds - (clock() - started)
        if wrap_up and remaining > 0:
            convo.append({"role": "user", "content": wrap_up.replace("{reason}", reason)})
            reply = None
            try:
                # The tools are still declared: a history that holds tool calls is refused by
                # some endpoints without them. A call asked for here is not run.
                reply = await driver.complete(
                    provider,
                    _wire_messages(),
                    openai_tools,
                    timeout_s=max(5.0, min(lim.idle_seconds, remaining)),
                    on_text_delta=on_text_delta,
                    **({"budget_s": remaining} if budgeted else {}),
                )
            except Exception as exc:  # a closing step that fails must not cost the turn its record
                logger.warning("AUGUR closing step failed: %s", exc)
            if reply is not None:
                _account(reply)
                blocks: list[dict[str, Any]] = []
                if reply.text:
                    last_text = reply.text
                    convo.append({"role": "assistant", "content": reply.text})
                    blocks.append({"type": "text", "text": reply.text})
                yield {
                    "type": "assistant",
                    "message": {"content": blocks, "usage": reply.usage.as_dict()},
                    "usage_estimated": reply.usage.estimated,
                }
        yield _capped(reason)

    reserve = wrap_up_reserve(lim.seconds) if wrap_up else 0.0

    for _step in range(max(1, lim.max_steps)):
        elapsed = clock() - started
        remaining = lim.seconds - elapsed
        if remaining <= 0:
            yield _capped(time_reason)
            return
        if wrap_up and _step > 0:
            # Keep room for the closing step: once another step of work would leave none, the
            # next request is the report.
            if remaining <= reserve:
                async for event in _close(time_reason):
                    yield event
                return
            if last_step_tokens and total_usage.total_tokens + 2 * last_step_tokens > lim.tokens:
                async for event in _close(token_reason):
                    yield event
                return

        req_timeout = max(5.0, min(lim.idle_seconds, remaining))
        # A request that is tried again waits inside the turn's time, and not inside the part of
        # it kept for the closing step.
        reply = await driver.complete(
            provider,
            _wire_messages(),
            openai_tools,
            timeout_s=req_timeout,
            on_text_delta=on_text_delta,
            **({"budget_s": max(0.0, remaining - reserve)} if budgeted else {}),
        )

        _account(reply)
        last_step_tokens = reply.usage.total_tokens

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
            # past the cap already: no closing step, which would only go further past it.
            # Never persist dangling tool_calls without matching tool replies (breaks next turn).
            if reply.tool_calls:
                if reply.text:
                    convo.append({"role": "assistant", "content": reply.text})
            else:
                convo.append(openai_assistant_msg)
            yield _capped(token_reason)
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
            if wrap_up and reply.text:
                # what it said stays in front of it for the closing step; the calls it asked for do not
                convo.append({"role": "assistant", "content": reply.text})
            async for event in _close(call_reason):
                yield event
            return

        convo.append(openai_assistant_msg)
        user_result_blocks: list[dict[str, Any]] = []

        for tc in executable_calls:
            if lim.seconds and (clock() - started) >= lim.seconds:
                err_msg = f"AUGUR local rejection: turn wall-clock limit ({lim.seconds}s) reached before calling {_clip_name(tc.name)!r}"
                user_result_blocks.append(
                    {"type": "tool_result", "tool_use_id": tc.id, "content": err_msg, "is_error": True}
                )
                convo.append({"role": "tool", "tool_call_id": tc.id, "content": err_msg})
                continue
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
            remaining_s = lim.seconds - (clock() - started)
            if remaining_s <= 0:
                if user_result_blocks:
                    yield {"type": "user", "message": {"content": user_result_blocks}}
                async for event in _close(time_reason):
                    yield event
                return
            try:
                result_text, is_error = await asyncio.wait_for(
                    mcp.call_tool(tc.name, args),
                    timeout=max(1.0, remaining_s),
                )
            except TimeoutError:
                if user_result_blocks:
                    yield {"type": "user", "message": {"content": user_result_blocks}}
                async for event in _close(time_reason):
                    yield event
                return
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
            async for event in _close(call_reason):
                yield event
            return

    async for event in _close(f"max steps ({lim.max_steps})"):
        yield event
