"""Deterministic, cache-safe context compaction for AUGUR multi-turn Brain threads.

Design invariants (from DISCUSSION_AUGUR.md Amendment D):
- ZERO model-written compaction summaries: a model that read untrusted target banners must
  never rewrite history into trusted prose without nonce framing.
- Threshold-only `micro_compact`: leaves history byte-for-byte untouched below `threshold_bytes`
  so Anthropic/OpenAI prefix prompt caching is not invalidated on every turn.
- Strict turn-boundary slicing: every `user` prompt stays grouped with all subsequent
  `assistant` + `tool` messages in that turn, so a `tool_use` is never orphaned from its
  `tool_result` and two `user` messages never sit adjacent.
- `hard_compact` drops oldest whole turns and injects deterministic state (`resume_brief` +
  `exploration_summary` fetched directly from `core` over MCP) as a balanced user/assistant pair.
- `sanitize_for_provider_switch` strips provider-specific `thinking_blocks` when changing
  providers mid-thread while preserving all conversation and tool exchanges.
"""

from __future__ import annotations

import copy
import json
from typing import Any

_PRUNED_MARKER = "[pruned stale tool output"


def estimate_history_bytes(messages: list[dict[str, Any]]) -> int:
    """UTF-8 byte length of the serialized canonical message history."""
    if not messages:
        return 0
    return len(json.dumps(messages, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def split_turns(messages: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Partition canonical messages into atomic turns starting at each `user` message.

    Any leading non-user messages (defensive) are kept in turn 0. Every `assistant` message
    with `tool_calls` stays in the same turn as its matching `role == "tool"` messages.
    """
    turns: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []
    for msg in messages:
        role = msg.get("role")
        if role == "system":
            continue
        if role == "user" and current:
            turns.append(current)
            current = [msg]
        else:
            current.append(msg)
    if current:
        turns.append(current)
    return turns


def sanitize_for_provider_switch(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return a copy of `messages` with provider-specific `thinking_blocks` removed."""
    cleaned: list[dict[str, Any]] = []
    for msg in messages:
        item = copy.deepcopy(msg)
        item.pop("thinking_blocks", None)
        cleaned.append(item)
    return cleaned


def micro_compact(
    messages: list[dict[str, Any]],
    *,
    threshold_bytes: int = 120_000,
    keep_recent_turns: int = 3,
    min_tool_chars: int = 600,
) -> tuple[list[dict[str, Any]], int]:
    """Prune stale bulky tool outputs ONLY when history exceeds `threshold_bytes`.

    Returns `(messages, pruned_count)`. When below threshold, returns the original list
    untouched to keep prefix prompt-cache hit rates high.
    """
    if estimate_history_bytes(messages) < threshold_bytes:
        return messages, 0

    turns = split_turns(messages)
    keep = max(1, keep_recent_turns)
    cutoff = max(0, len(turns) - keep)
    if cutoff == 0:
        return messages, 0

    pruned = 0
    out: list[dict[str, Any]] = []
    for idx, turn in enumerate(turns):
        for msg in turn:
            item = copy.deepcopy(msg)
            if idx < cutoff and item.get("role") == "tool":
                body = str(item.get("content") or "")
                if len(body) >= min_tool_chars and not body.startswith(_PRUNED_MARKER):
                    item["content"] = (
                        f"{_PRUNED_MARKER} ({len(body)} chars); re-query via MCP if needed]"
                    )
                    pruned += 1
            out.append(item)
    return out, pruned


def hard_compact(
    messages: list[dict[str, Any]],
    *,
    max_bytes: int = 200_000,
    keep_recent_turns: int = 2,
    deterministic_brief: str = "",
) -> tuple[list[dict[str, Any]], int]:
    """Deterministically trim oldest whole turns when history still exceeds `max_bytes`.

    Returns `(compacted_messages, dropped_turns)`. Never calls an LLM to write a summary;
    optional `deterministic_brief` (built by `core` from `resume_brief` + `exploration_summary`)
    is prepended as a balanced user/assistant pair so turn alternation stays valid on all wires.
    """
    working, _ = micro_compact(
        messages,
        threshold_bytes=0,
        keep_recent_turns=keep_recent_turns,
        min_tool_chars=400,
    )
    if estimate_history_bytes(working) <= max_bytes:
        return working, 0

    turns = split_turns(working)
    if len(turns) <= 1:
        return working, 0

    keep = max(1, min(keep_recent_turns, len(turns)))
    dropped = 0
    # Drop oldest whole turns until within budget (always keeping at least the most recent turn).
    while len(turns) > 1 and (
        len(turns) > keep or estimate_history_bytes([m for t in turns for m in t]) > max_bytes
    ):
        turns.pop(0)
        dropped += 1
        if len(turns) <= keep and estimate_history_bytes([m for t in turns for m in t]) <= max_bytes:
            break

    # Strip provider-specific thinking blocks across the compaction boundary.
    compacted = sanitize_for_provider_switch([m for t in turns for m in t])
    if dropped > 0 and deterministic_brief.strip():
        brief_pair = [
            {
                "role": "user",
                "content": (
                    f"[Deterministic state refresh after dropping {dropped} older turn(s) — "
                    "generated by CORVUS core, not a model summary]\n\n"
                    f"{deterministic_brief.strip()}"
                ),
            },
            {
                "role": "assistant",
                "content": "Acknowledged deterministic state refresh from CORVUS core.",
            },
        ]
        compacted = brief_pair + compacted
    return compacted, dropped
