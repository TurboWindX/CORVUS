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
_CLIP_MARKER = "[clipped tool output]"
_CLIP_FLOOR = len(_CLIP_MARKER)
_FENCE_TAG_RE = re.compile(r"<<(/?)data:([A-Za-z0-9_-]{1,64})>>")
_MAX_TAG = len("<</data:>>") + 64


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


def _framed_edge(body: str, budget: int, *, tail: bool) -> str:
    """Read from one end, reserving space for the matching tag at every open fence."""
    # Include a tag straddling the cut, without scanning the discarded middle.
    if tail:
        matches = reversed(list(_FENCE_TAG_RE.finditer(body, max(0, len(body) - budget - _MAX_TAG))))
    else:
        matches = _FENCE_TAG_RE.finditer(body, 0, budget + _MAX_TAG)
    pending: list[str] = []
    for match in matches:
        start = len(body) - match.end() if tail else match.start()
        if start >= budget:
            break
        # Reading backwards, a closing tag starts a frame and reserves its opener.
        is_close = bool(match[1])
        if is_close == tail:
            partner = f"<<data:{match[2]}>>" if tail else f"<</data:{match[2]}>>"
            if start + len(match[0]) + len(partner) > budget:
                budget = start
                break
            pending.append(partner)
            budget -= len(partner)
        else:
            if not pending or pending.pop() != match[0]:
                return ""  # Never carry a malformed fragment across the cut.
            budget += len(match[0])
    if tail:
        return "".join(pending) + body[len(body) - budget:]
    return body[:budget] + "".join(reversed(pending))


def _clip(body: str, limit: int) -> str:
    """Keep at most limit characters, including the clipping note and all fence tags."""
    if len(body) <= limit:
        return body
    note = f"\n[... clipped tool output: {len(body)} chars before clipping; re-query via MCP if needed ...]\n"
    if limit < len(note):
        return _CLIP_MARKER if limit >= _CLIP_FLOOR else ""
    room = limit - len(note)
    if "<<data:" in body or "<</data:" in body:
        half = room // 2
        return _framed_edge(body, room - half, tail=False) + note + _framed_edge(body, half, tail=True)
    tail = room // 3
    return body[:room - tail] + note + (body[-tail:] if tail else "")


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

    A history at or below `max_bytes` is returned as it is. Omit an optional brief that
    cannot fit. The newest turn's operator and model text, call IDs and explicit omission
    markers are retained even when that minimum exceeds the budget.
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
    # Reserve the brief only if the newest turn can coexist with it. Otherwise an
    # oversized refresh would needlessly evict older turns and still exceed the budget.
    if brief:
        newest = sanitize_for_provider_switch(turns[-1])
        minimum = _clip_tool_outputs(newest, 0)
        if estimate_history_bytes(_brief_pair(len(turns) - 1, brief) + minimum) > max_bytes:
            brief = ""
    # Joining two JSON arrays replaces the inner brackets with one comma.
    room = max_bytes
    if brief:
        room -= estimate_history_bytes(_brief_pair(len(turns) - 1, brief)) - 1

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
    if brief and dropped:
        compacted = _brief_pair(dropped, brief) + compacted
    return _clip_tool_outputs(compacted, max_bytes), dropped
