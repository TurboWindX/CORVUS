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
- Neither function changes the list it is given or a message in it, and each returns that very
  list when it has nothing to do (`micro_compact` below `threshold_bytes` or with nothing to
  prune, `hard_compact` at or below `max_bytes`).
- A history that still does not fit once only the newest turns are left (one tool output of
  several megabytes is enough) has its largest tool outputs clipped, head and tail kept, until
  it does: such a thread would otherwise be refused by the provider on every later turn. Only
  tool outputs are clipped, never what the operator or the model wrote.
"""

from __future__ import annotations

import copy
import json
import re
from typing import Any

_PRUNED_MARKER = "[pruned stale tool output"
# The least a clipped tool output is cut down to, in characters, the note included.
_CLIP_FLOOR = 256
_FENCE_TAG_RE = re.compile(r"<<(/?)data:([A-Za-z0-9_-]{1,64})>>")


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

    Returns `(messages, pruned_count)`. When below threshold, or when there is nothing to prune,
    returns the original list untouched to keep prefix prompt-cache hit rates high. Otherwise the
    result is a copy with the same messages in the same order, and only the content of pruned
    tool messages differs.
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
    idx = 0
    in_a_turn = False
    for msg in messages:
        role = msg.get("role")
        if role != "system":  # the same turns as `split_turns`, with every message kept in place
            if role == "user" and in_a_turn:
                idx += 1
            in_a_turn = True
        item = copy.deepcopy(msg)
        if idx < cutoff and role == "tool":
            body = str(item.get("content") or "")
            if len(body) >= min_tool_chars and not body.startswith(_PRUNED_MARKER):
                note = f"{_PRUNED_MARKER} ({len(body)} chars); re-query via MCP if needed]"
                if len(note) < len(body):  # never a note longer than what it stands for
                    item["content"] = note
                    pruned += 1
        out.append(item)
    if not pruned:
        return messages, 0
    return out, pruned


def _clip(body: str, limit: int) -> str:
    """`body` cut down to `limit` characters at most: its head and its tail, with a note between.

    Head and tail both stay because a tool output opens and closes the frame around what a target
    sent; a cut that kept the head alone would leave that frame open. Any `<<data:ID>>...<</data:ID>>`
    nonce fences crossed by the cut are closed before the clipping note and reopened after it so
    fences never split mid-tag or cross-pair two distinct nonces."""
    if len(body) <= limit:
        return body
    note = f"\n[... clipped tool output: {len(body)} chars before clipping; re-query via MCP if needed ...]\n"
    room = max(0, limit - len(note))
    head_len = room - room // 3
    tail_len = room - head_len

    if "<<data:" not in body and "<</data:" not in body:
        return body[:head_len] + note + (body[-tail_len:] if tail_len else "")

    tags = list(_FENCE_TAG_RE.finditer(body))
    head_end = head_len
    tail_start = len(body) - tail_len if tail_len else len(body)
    for m in tags:
        if m.start() < head_end < m.end():
            head_end = m.start()
        if m.start() < tail_start < m.end():
            tail_start = m.end()
    if tail_start < head_end:
        tail_start = len(body)

    head_str = body[:head_end]
    tail_str = body[tail_start:] if tail_start < len(body) else ""

    open_head: list[str] = []
    for m in _FENCE_TAG_RE.finditer(head_str):
        is_close, tid = bool(m.group(1)), m.group(2)
        if not is_close:
            open_head.append(tid)
        elif tid in open_head:
            idx = len(open_head) - 1 - open_head[::-1].index(tid)
            del open_head[idx]

    open_tail: list[str] = []
    unmatched_close_tail: list[str] = []
    for m in _FENCE_TAG_RE.finditer(tail_str):
        is_close, tid = bool(m.group(1)), m.group(2)
        if not is_close:
            open_tail.append(tid)
        elif tid in open_tail:
            idx = len(open_tail) - 1 - open_tail[::-1].index(tid)
            del open_tail[idx]
        else:
            unmatched_close_tail.append(tid)

    close_bridge = "".join(f"<</data:{tid}>>" for tid in reversed(open_head))
    open_bridge = "".join(f"<<data:{tid}>>" for tid in unmatched_close_tail)
    return head_str + close_bridge + note + open_bridge + tail_str


def _clip_tool_outputs(messages: list[dict[str, Any]], max_bytes: int) -> list[dict[str, Any]]:
    """Clip the largest tool outputs until `messages` fits `max_bytes`, or as far as it goes.

    Every output is held to one length, the largest that fits, so the small ones are left alone.
    Returns `messages` itself when it already fits or holds nothing to clip."""
    if estimate_history_bytes(messages) <= max_bytes:
        return messages
    sizes = [
        len(m["content"])
        for m in messages
        if m.get("role") == "tool" and isinstance(m.get("content"), str)
    ]
    if not sizes or max(sizes) <= _CLIP_FLOOR:
        return messages

    def clipped(limit: int) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for msg in messages:
            item = copy.deepcopy(msg)
            if item.get("role") == "tool" and isinstance(item.get("content"), str):
                item["content"] = _clip(item["content"], limit)
            out.append(item)
        return out

    low, high = _CLIP_FLOOR, max(sizes)
    best = clipped(low)
    if estimate_history_bytes(best) > max_bytes:
        return best  # what is left is not tool output: as small as this makes it
    while low < high:
        mid = (low + high + 1) // 2
        trial = clipped(mid)
        if estimate_history_bytes(trial) <= max_bytes:
            low, best = mid, trial
        else:
            high = mid - 1
    return best


def _brief_pair(dropped: int, brief: str) -> list[dict[str, Any]]:
    return [
        {
            "role": "user",
            "content": (
                f"[Deterministic state refresh after dropping {dropped} older turn(s) — "
                "generated by CORVUS core, not a model summary]\n\n"
                f"{brief}"
            ),
        },
        {
            "role": "assistant",
            "content": "Acknowledged deterministic state refresh from CORVUS core.",
        },
    ]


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

    A history at or below `max_bytes` is returned as it is. The result fits `max_bytes`, the
    brief included, whenever what the operator and the model wrote in the newest turn leaves
    room for it: tool outputs that are still too large are clipped (see the module's text).
    """
    if estimate_history_bytes(messages) <= max_bytes:
        return messages, 0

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
        return _clip_tool_outputs(working, max_bytes), 0

    brief = deterministic_brief.strip()
    # The brief is part of what is sent: its room is taken off before the turns are counted.
    room = max(0, max_bytes - (estimate_history_bytes(_brief_pair(len(turns), brief)) if brief else 0))

    keep = max(1, min(keep_recent_turns, len(turns)))
    dropped = 0
    # Drop oldest whole turns until within budget (always keeping at least the most recent turn).
    while len(turns) > 1 and (
        len(turns) > keep or estimate_history_bytes([m for t in turns for m in t]) > room
    ):
        turns.pop(0)
        dropped += 1

    # Strip provider-specific thinking blocks across the compaction boundary.
    compacted = sanitize_for_provider_switch([m for t in turns for m in t])
    compacted = _clip_tool_outputs(compacted, room if (brief and dropped > 0) else max_bytes)
    if brief and dropped > 0:
        compacted = _brief_pair(dropped, brief) + compacted
    return compacted, dropped
