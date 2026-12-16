"""What compaction may never do to a thread, whatever the thread looks like
(`augur/compact.py`).

The cases are generated: several hundred histories from a seeded generator, each compacted with
several settings, and every result checked for the same properties. A failure names its seed.
"""

from __future__ import annotations

import asyncio
import copy
import json
import random
import re
from typing import Any

import pytest

from turboharness.augur import (
    ProviderSpec,
    ToolSpec,
    TurnLimits,
    TurnUsage,
    WireResponse,
    estimate_history_bytes,
    hard_compact,
    micro_compact,
    run_turn,
    split_turns,
)
from turboharness.augur.compact import _CLIP_FLOOR, _brief_pair, _clip

SEEDS = range(120)
# The two tests that try every setting on every thread take half of them: a few seconds each.
MOST_SETTINGS = range(60)

# Tool outputs of every awkward size: none, tiny, either side of the two pruning thresholds
# (400 and 600 characters), and far too large.
SIZES = [0, 0, 1, 37, 399, 400, 401, 599, 600, 601, 2_000, 9_000, 60_000]
# Text that is longer in bytes than in characters, and text that JSON has to escape.
ALPHABETS = ["x", "\u00e9", "\u6f22", "\U0001f600", '"', "\\", "\n", "ab \t"]


def _text(rng: random.Random, size: int) -> str:
    unit = rng.choice(ALPHABETS)
    return (unit * (size // len(unit) + 1))[:size]


def _history(seed: int, *, turns: int | None = None) -> list[dict[str, Any]]:
    """A well-formed thread: every turn opens with the operator, every tool call is answered
    right after the message that made it, in order."""
    rng = random.Random(seed)
    out: list[dict[str, Any]] = []
    call = 0
    for turn in range(turns if turns is not None else rng.randint(1, 9)):
        out.append({"role": "user", "content": f"prompt {turn} {_text(rng, rng.choice([0, 20, 300]))}"})
        steps = rng.randint(0, 3)
        for _step in range(steps):
            calls = []
            for _ in range(rng.randint(1, 3)):  # one call, or several asked for at once
                call += 1
                calls.append(
                    {
                        "id": f"call-{call}",
                        "type": "function",
                        "function": {"name": "host_detail", "arguments": json.dumps({"n": call})},
                    }
                )
            message: dict[str, Any] = {
                "role": "assistant",
                "content": rng.choice([None, "", f"looking at {turn}"]),
                "tool_calls": calls,
            }
            if rng.random() < 0.4:
                message["thinking_blocks"] = [{"type": "thinking", "thinking": f"t{call}", "signature": "sig"}]
            out.append(message)
            for made in calls:
                content: Any = _text(rng, rng.choice(SIZES))
                if rng.random() < 0.03:
                    content = None  # a tool that returned nothing at all
                out.append({"role": "tool", "tool_call_id": made["id"], "content": content})
        # A turn that ran into a cap ends on its last tool results, without a closing answer.
        if steps == 0 or rng.random() < 0.85:
            out.append({"role": "assistant", "content": f"answer {turn} {_text(rng, rng.choice([0, 50, 800]))}"})
    return out


def _bytes(messages: list[dict[str, Any]]) -> bytes:
    return json.dumps(messages, ensure_ascii=False, sort_keys=True).encode("utf-8")


def _problems(messages: list[dict[str, Any]]) -> list[str]:
    """Everything that makes a history one a provider refuses: a tool call without its result,
    a result without its call, results out of order, two operator messages in a row."""
    found: list[str] = []
    waiting: list[str] = []
    previous = None
    for position, message in enumerate(messages):
        role = message.get("role")
        if role == "tool":
            if not waiting:
                found.append(f"{position}: a tool result nobody asked for ({message.get('tool_call_id')})")
            elif waiting[0] != message.get("tool_call_id"):
                found.append(f"{position}: result {message.get('tool_call_id')} where {waiting[0]} was due")
                waiting.pop(0)
            else:
                waiting.pop(0)
        else:
            if waiting:
                found.append(f"{position}: {role} before the results of {waiting}")
                waiting = []
            if role == "user" and previous == "user":
                found.append(f"{position}: two operator messages in a row")
            if role == "assistant":
                waiting = [made["id"] for made in message.get("tool_calls") or []]
        previous = role
    if waiting:
        found.append(f"end: no results for {waiting}")
    return found


def _without_tool_text(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A history with what compaction is allowed to change taken out: the content of tool
    messages, and the thinking blocks."""
    out = []
    for message in messages:
        item = {k: v for k, v in message.items() if k != "thinking_blocks"}
        if item.get("role") == "tool":
            item["content"] = "*"
        out.append(item)
    return out


def test_the_generator_makes_threads_of_every_kind() -> None:
    """The properties below are worth what the generated cases cover."""
    histories = [_history(seed) for seed in SEEDS]
    assert all(_problems(h) == [] for h in histories)
    tools = [m for h in histories for m in h if m["role"] == "tool"]
    assert any(m["content"] == "" for m in tools)
    assert any(m["content"] is None for m in tools)
    assert any(isinstance(m["content"], str) and len(m["content"]) >= 60_000 for m in tools)
    assert any(len(m.get("tool_calls") or []) > 1 for h in histories for m in h)
    assert any(h[-1]["role"] == "tool" for h in histories)  # a turn cut off at a cap
    assert any(len(split_turns(h)) == 1 for h in histories)
    assert max(estimate_history_bytes(h) for h in histories) > 300_000


# ----------------------------------------------------------------------- micro_compact


@pytest.mark.parametrize("seed", SEEDS)
def test_micro_compact_below_the_threshold_gives_back_the_same_bytes(seed: int) -> None:
    history = _history(seed)
    before = _bytes(history)
    size = estimate_history_bytes(history)

    for threshold in (size + 1, size + 10_000, 10**9):
        for keep in (1, 2, 3):
            out, pruned = micro_compact(history, threshold_bytes=threshold, keep_recent_turns=keep)
            assert out is history and pruned == 0
            assert _bytes(history) == before


@pytest.mark.parametrize("seed", MOST_SETTINGS)
def test_micro_compact_changes_old_tool_outputs_and_nothing_else(seed: int) -> None:
    history = _history(seed)
    before = _bytes(history)
    turns = split_turns(history)

    for keep in (0, 1, 2, 3, 50):
        for least in (0, 1, 400, 600):
            out, pruned = micro_compact(history, threshold_bytes=0, keep_recent_turns=keep, min_tool_chars=least)
            label = f"seed={seed} keep={keep} least={least}"
            assert _bytes(history) == before, f"{label}: the input was changed"
            assert _problems(out) == [], label

            # the same messages in the same order; only tool text may differ
            assert len(out) == len(history), label
            for old, new in zip(history, out, strict=True):
                if old["role"] == "tool":
                    assert {**new, "content": None} == {**old, "content": None}, label
                else:
                    assert new == old, label  # thinking blocks included

            # the newest turns are kept to the byte
            kept = max(1, keep)
            recent = sum(len(t) for t in turns[-kept:]) if turns else 0
            assert _bytes(out[len(out) - recent :]) == _bytes(history[len(history) - recent :]), label

            changed = [(a, b) for a, b in zip(history, out, strict=True) if a != b]
            assert pruned == len(changed), label
            for old, new in changed:
                assert old["role"] == "tool" and isinstance(old["content"], str)
                assert len(old["content"]) >= max(least, 1)
                assert new["content"].startswith("[pruned stale tool output")
                assert f"({len(old['content'])} chars)" in new["content"]
                assert len(new["content"]) < len(old["content"]), f"{label}: a note longer than its output"
            assert estimate_history_bytes(out) <= estimate_history_bytes(history), label
            if not pruned:
                assert out is history, f"{label}: a copy with nothing changed"

            # doing it again does nothing, and doing it twice gives the same bytes
            again, more = micro_compact(out, threshold_bytes=0, keep_recent_turns=keep, min_tool_chars=least)
            assert again is out and more == 0, label
            twin, _ = micro_compact(copy.deepcopy(history), threshold_bytes=0, keep_recent_turns=keep, min_tool_chars=least)
            assert _bytes(twin) == _bytes(out), label


def test_micro_compact_at_exactly_the_threshold() -> None:
    history = _history(7, turns=6)
    size = estimate_history_bytes(history)
    assert micro_compact(history, threshold_bytes=size + 1, keep_recent_turns=1)[0] is history
    out, pruned = micro_compact(history, threshold_bytes=size, keep_recent_turns=1, min_tool_chars=400)
    assert pruned > 0 and out is not history


def test_micro_compact_leaves_empty_and_missing_outputs_as_they_are() -> None:
    history: list[dict[str, Any]] = []
    for n, content in enumerate(["", None, "x" * 30, "[pruned stale tool output (9000 chars); re-query via MCP if needed]"]):
        history += [
            {"role": "user", "content": f"prompt {n}"},
            {"role": "assistant", "content": None, "tool_calls": [{"id": f"c{n}", "type": "function", "function": {"name": "t", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": f"c{n}", "content": content},
            {"role": "assistant", "content": "ok"},
        ]
    history += [{"role": "user", "content": "now"}]

    # even when told to prune outputs of any length: a note is never longer than what it replaces
    out, pruned = micro_compact(history, threshold_bytes=0, keep_recent_turns=1, min_tool_chars=0)
    assert pruned == 0 and out is history


def test_micro_compact_keeps_a_system_message_in_its_place() -> None:
    history = [{"role": "system", "content": "rules"}, *_history(3, turns=5)]
    out, pruned = micro_compact(history, threshold_bytes=0, keep_recent_turns=1, min_tool_chars=1)
    assert pruned > 0
    assert [m["role"] for m in out] == [m["role"] for m in history]
    assert out[0] == {"role": "system", "content": "rules"}


# ------------------------------------------------------------------------ hard_compact


@pytest.mark.parametrize("seed", SEEDS)
def test_hard_compact_at_or_below_the_budget_gives_back_the_same_bytes(seed: int) -> None:
    history = _history(seed)
    before = _bytes(history)
    size = estimate_history_bytes(history)

    for budget in (size, size + 1, 10**9):
        for brief in ("", "coverage: 5 hosts up"):
            out, dropped = hard_compact(history, max_bytes=budget, keep_recent_turns=2, deterministic_brief=brief)
            assert out is history and dropped == 0
            assert _bytes(history) == before


@pytest.mark.parametrize("seed", MOST_SETTINGS)
def test_hard_compact_keeps_whole_turns_and_every_pair(seed: int) -> None:
    history = _history(seed)
    before = _bytes(history)
    size = estimate_history_bytes(history)
    turns = split_turns(history)
    brief = "coverage: 5 hosts up; dead ends: Zerologon patched on DC01"

    for budget in sorted({size - 1, size // 2, size // 5, 20_000, 3_000, 1}):
        if budget < 0 or budget >= size:
            continue
        for keep in (1, 2, 4):
            for with_brief in (False, True):
                label = f"seed={seed} budget={budget} keep={keep} brief={with_brief}"
                out, dropped = hard_compact(
                    history,
                    max_bytes=budget,
                    keep_recent_turns=keep,
                    deterministic_brief=brief if with_brief else "",
                )
                assert _bytes(history) == before, f"{label}: the input was changed"
                assert 0 <= dropped < len(turns), label
                assert _problems(out) == [], label

                body = out
                if with_brief and dropped and "state refresh" in out[0]["content"]:
                    assert [m["role"] for m in out[:2]] == ["user", "assistant"], label
                    assert brief in out[0]["content"] and f"dropping {dropped} older turn(s)" in out[0]["content"]
                    assert "not a model summary" in out[0]["content"]
                    body = out[2:]
                elif with_brief and dropped:
                    # Dropping the refresh is allowed only when it cannot fit alongside
                    # the newest turn, even with all large tool results reduced to markers.
                    minimum = copy.deepcopy(turns[-1])
                    for msg in minimum:
                        msg.pop("thinking_blocks", None)
                        if msg["role"] == "tool" and len(msg["content"] or "") > _CLIP_FLOOR:
                            msg["content"] = "[clipped tool output]"
                    assert estimate_history_bytes(_brief_pair(len(turns) - 1, brief) + minimum) > budget, label
                else:
                    assert not any("state refresh" in str(m.get("content")) for m in out), label

                # what is left is the newest turns, whole: the same messages as the end of the
                # thread, with nothing but tool text and thinking blocks different
                left = len(turns) - dropped
                expected = [m for turn in turns[-left:] for m in turn]
                assert _without_tool_text(body) == _without_tool_text(expected), label
                assert split_turns(body)[-1][0] == turns[-1][0], f"{label}: the newest prompt"
                if dropped:
                    assert not any("thinking_blocks" in m for m in out), label

                # tool text is either what it was, a note in place of it, or its head and tail
                for old, new in zip(expected, body, strict=True):
                    if old["role"] != "tool" or old["content"] == new["content"]:
                        continue
                    text = new["content"]
                    assert isinstance(old["content"], str) and len(text) < len(old["content"]), label
                    if text != "[clipped tool output]" and not text.startswith("[pruned stale tool output"):
                        assert "clipped tool output" in text, label
                        head, _, tail = text.partition("\n[... clipped tool output")
                        assert old["content"].startswith(head), label
                        assert old["content"].endswith(tail.partition("...]\n")[2]), label

                # it fits, unless what the operator and the model wrote is itself too large
                fits = estimate_history_bytes(out) <= budget
                if not fits:
                    assert left == 1, f"{label}: over the budget with turns still to drop"
                    assert all(
                        len(m["content"] or "") <= _CLIP_FLOOR for m in body if m["role"] == "tool"
                    ), f"{label}: over the budget with tool output still to clip"

                # again gives the same; a result that fits is then left alone
                twin, twin_dropped = hard_compact(
                    copy.deepcopy(history),
                    max_bytes=budget,
                    keep_recent_turns=keep,
                    deterministic_brief=brief if with_brief else "",
                )
                assert (_bytes(twin), twin_dropped) == (_bytes(out), dropped), label
                if fits:
                    again, more = hard_compact(out, max_bytes=budget, keep_recent_turns=keep)
                    assert again is out and more == 0, label


def test_hard_compact_fits_a_thread_whose_newest_output_is_enormous() -> None:
    """One tool output of several megabytes in the newest turn. No turn can be dropped to make
    room for it, and sent as it is the provider refuses the thread on every turn from then on."""
    huge = "HEAD-" + "A" * 3_000_000 + "-TAIL"
    history = [
        {"role": "user", "content": "dump the share"},
        {
            "role": "assistant",
            "content": "reading",
            "tool_calls": [
                {"id": "big", "type": "function", "function": {"name": "smb_get", "arguments": "{}"}},
                {"id": "small", "type": "function", "function": {"name": "scope_check", "arguments": "{}"}},
            ],
        },
        {"role": "tool", "tool_call_id": "big", "content": huge},
        {"role": "tool", "tool_call_id": "small", "content": "in scope"},
        {"role": "assistant", "content": "that is a large file"},
    ]
    before = _bytes(history)

    out, dropped = hard_compact(history, max_bytes=200_000)
    assert dropped == 0 and _bytes(history) == before
    assert estimate_history_bytes(out) <= 200_000
    assert _problems(out) == []
    assert [m["role"] for m in out] == [m["role"] for m in history]
    assert out[0] == history[0] and out[1] == history[1] and out[4] == history[4]
    assert out[3]["content"] == "in scope"  # the small output is not what is in the way
    clipped = out[2]["content"]
    assert clipped.startswith("HEAD-AAAA") and clipped.endswith("AAAA-TAIL")
    assert f"clipped tool output: {len(huge)} chars before clipping" in clipped
    # as much of it as fits is kept, not a token amount
    assert estimate_history_bytes(out) > 199_000

    # the same thread with older turns in front: they go first, and the output is still clipped
    older = _history(11, turns=4)
    out, dropped = hard_compact(older + history, max_bytes=200_000, deterministic_brief="state")
    assert dropped == 4
    assert estimate_history_bytes(out) <= 200_000 and _problems(out) == []
    assert out[2] == history[0] and out[-1] == history[-1]


def test_hard_compact_counts_bytes_and_not_characters() -> None:
    wide = "\u6f22" * 40_000  # three bytes each
    history = [
        {"role": "user", "content": "read it"},
        {"role": "assistant", "content": None, "tool_calls": [{"id": "c", "type": "function", "function": {"name": "t", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "c", "content": wide},
    ]
    assert estimate_history_bytes(history) > 120_000
    out, _ = hard_compact(history, max_bytes=50_000)
    assert estimate_history_bytes(out) <= 50_000
    assert json.dumps(out, ensure_ascii=False).encode("utf-8")  # still text that can be sent
    assert out[2]["content"].startswith("\u6f22") and out[2]["content"].endswith("\u6f22")


def test_hard_compact_does_not_touch_what_the_operator_wrote() -> None:
    """A prompt larger than the budget stays as it is: what the operator and the model wrote is
    not compaction's to cut, and the thread stays one a provider can read."""
    history = [
        {"role": "user", "content": "old"},
        {"role": "assistant", "content": "old answer"},
        {"role": "user", "content": "P" * 50_000},
        {"role": "assistant", "content": "A" * 50_000},
    ]
    out, dropped = hard_compact(history, max_bytes=10_000)
    assert dropped == 1
    assert out == history[2:]
    assert _problems(out) == []


def test_clip_reserves_space_for_nested_markers() -> None:
    start = "<<data:outer>><<data:inner>>"
    end = "<</data:inner>><</data:outer>>"
    text = start + "x" * 600 + end
    clipped = _clip(text, 240)
    assert end + "\n[... clipped tool output" in clipped
    assert "...]\n" + start in clipped
    assert len(clipped) <= 240
    for limit in range(len(text)):
        result = _clip(text, limit)
        assert len(result) <= limit
        stack = []
        for tag in re.finditer(r"<<(/?)data:(\w+)>>", result):
            if tag[1]:
                assert stack.pop() == tag[2]
            else:
                stack.append(tag[2])
        assert not stack
        plain = re.sub(r"<</?data:\w+>>", "", result)
        assert "<" not in plain and ">" not in plain


def test_hard_compact_omits_a_brief_that_cannot_fit() -> None:
    newest = [{"role": "user", "content": "world"}, {"role": "assistant", "content": "y" * 250}]
    history = [{"role": "user", "content": "hello"}, {"role": "assistant", "content": "ok"}, *newest]
    out, dropped = hard_compact(history, max_bytes=350, deterministic_brief="b" * 2000)
    assert dropped == 1 and out == newest
    assert estimate_history_bytes(out) <= 350


def test_hard_compact_counts_fences_and_utf8_below_the_old_floor() -> None:
    history = [
        {"role": "user", "content": "test"},
        {"role": "assistant", "content": None, "tool_calls": [{"id": "c"}]},
        {"role": "tool", "tool_call_id": "c", "content": "<<data:id>>" + "漢" * 210 + "<</data:id>>"},
    ]
    out, dropped = hard_compact(history, max_bytes=370)
    assert dropped == 0 and _problems(out) == []
    assert estimate_history_bytes(out) <= 370
    assert out[2]["content"].count("<<data:id>>") == out[2]["content"].count("<</data:id>>") == 2


def test_hard_compact_makes_room_for_the_brief_it_adds() -> None:
    history = _history(5, turns=8)
    brief = "B" * 6_000
    budget = 30_000
    out, dropped = hard_compact(history, max_bytes=budget, keep_recent_turns=3, deterministic_brief=brief)
    assert dropped > 0 and brief in out[0]["content"]
    assert estimate_history_bytes(out) <= budget
    assert _problems(out) == []


def test_threads_that_are_not_well_formed_are_not_made_worse() -> None:
    """A thread saved by an older build, or cut off mid-turn: compaction cannot mend it, and
    must not add to what is wrong with it or fail on it."""
    for name, history in {
        "empty": [],
        "one prompt": [{"role": "user", "content": "hi"}],
        "opens with an answer": [
            {"role": "assistant", "content": "orphan " * 500},
            {"role": "tool", "tool_call_id": "gone", "content": "T" * 5_000},
            *_history(2, turns=3),
        ],
        "a call that was never answered": [
            *_history(4, turns=3),
            {"role": "user", "content": "go"},
            {"role": "assistant", "content": None, "tool_calls": [{"id": "open", "type": "function", "function": {"name": "t", "arguments": "{}"}}]},
        ],
        "two prompts in a row": [
            *_history(6, turns=2),
            {"role": "user", "content": "first"},
            {"role": "user", "content": "second"},
            {"role": "assistant", "content": "ok"},
        ],
    }.items():
        before = _bytes(history)
        known = len(_problems(history))
        for budget in (1, 2_000, 10**9):
            out, _ = micro_compact(history, threshold_bytes=0, keep_recent_turns=1, min_tool_chars=1)
            assert len(_problems(out)) <= known, name
            out, dropped = hard_compact(history, max_bytes=budget, keep_recent_turns=1, deterministic_brief="state")
            assert len(_problems(out)) <= known, name
            assert _bytes(history) == before, name
            if history:
                assert out[-1] == history[-1] or out[-1]["role"] == "tool", name


# ------------------------------------------------------------------- inside a turn


class _Wire:
    def __init__(self) -> None:
        self.sent: list[list[dict[str, Any]]] = []

    async def complete(self, provider, messages, tools, *, timeout_s=120.0, on_text_delta=None) -> WireResponse:
        self.sent.append(copy.deepcopy(messages))
        return WireResponse(text="done", tool_calls=[], usage=TurnUsage(input_tokens=1, output_tokens=1))


class _Mcp:
    async def list_tools(self) -> list[ToolSpec]:
        return [ToolSpec("resume_brief", "state", {"type": "object", "properties": {}})]

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        return "coverage: 5 hosts up", False


@pytest.mark.parametrize("seed", range(0, 120, 5))
def test_what_a_turn_sends_after_compaction_is_a_thread_a_provider_reads(seed: int) -> None:
    history = _history(seed)
    before = _bytes(history)
    wire = _Wire()
    provider = ProviderSpec(name="p", wire="openai", base_url="https://api.openai.com", model="m")

    async def go() -> list[dict]:
        return [
            event
            async for event in run_turn(
                provider=provider,
                mcp=_Mcp(),
                system_prompt="rules",
                user_prompt="and now?",
                history=history,
                limits=TurnLimits(seconds=60.0),
                wire=wire,
                compact_threshold_bytes=4_000,
                compact_max_bytes=12_000,
            )
        ]

    events = asyncio.run(go())
    assert _bytes(history) == before  # the caller's thread is not the turn's to change
    sent = wire.sent[0]
    assert sent[0] == {"role": "system", "content": "rules"}
    assert sent[-1] == {"role": "user", "content": "and now?"}
    assert _problems(sent[1:]) == []

    result = events[-1]
    assert result["subtype"] == "success"
    assert _problems(result["history"]) == []
    # the thread that goes out fits, and the operator is told whenever it was made to
    assert estimate_history_bytes(sent[1:-1]) <= 12_000
    told = [e for e in events if e.get("type") == "compacted"]
    assert bool(told) == (_bytes(sent[1:-1]) != before)
    if estimate_history_bytes(history) > 12_000:
        assert told


def test_a_tool_call_id_is_only_ever_answered_once_after_compaction() -> None:
    """The same check as `_problems`, stated the way a provider states it."""
    history = _history(42, turns=9)
    for out, _ in (
        micro_compact(history, threshold_bytes=0, keep_recent_turns=2),
        hard_compact(history, max_bytes=5_000, keep_recent_turns=2, deterministic_brief="state"),
    ):
        asked = [made["id"] for m in out for made in m.get("tool_calls") or []]
        answered = [m["tool_call_id"] for m in out if m["role"] == "tool"]
        assert asked == answered and len(set(asked)) == len(asked)


def test_the_checker_sees_what_it_is_there_to_see() -> None:
    """The properties above are only as good as `_problems`."""
    call = {"id": "a", "type": "function", "function": {"name": "t", "arguments": "{}"}}
    asked = {"role": "assistant", "content": None, "tool_calls": [call, {**call, "id": "b"}]}
    answer = lambda i: {"role": "tool", "tool_call_id": i, "content": ""}  # noqa: E731
    user = {"role": "user", "content": "x"}

    assert _problems([user, asked, answer("a"), answer("b"), user]) == []
    assert any("no results" in p for p in _problems([user, asked, answer("a")]))
    assert any("before the results" in p for p in _problems([user, asked, user, answer("a"), answer("b")]))
    assert any("nobody asked for" in p for p in _problems([user, answer("a")]))
    assert any("was due" in p for p in _problems([user, asked, answer("b"), answer("a")]))
    assert any("in a row" in p for p in _problems([user, user]))

