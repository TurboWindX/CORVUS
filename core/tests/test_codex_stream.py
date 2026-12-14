"""The check on a Codex CLI run's stream (codex_cli.CodexEvents): a run that reaches for anything
but a CORVUS tool is ended as denied, for the brain and for a crow, and a turn in which the CLI
could make none of the model's tool calls is not a success.

The streams in tests/fixtures/codex were written by the real CLI (README.md there says which run
each one is). A record written here by hand has the shape of those, and says so."""

from __future__ import annotations

import asyncio
import json
import signal
from pathlib import Path

import pytest

from test_workers import Child, Cli, at_the_end, flock, ndjson, play, settled, task
from turboharness.assistant import Brain, reduce
from turboharness.codex_cli import CODEX_EXPECTED_NOTICE, CODEX_RECORDS, CodexEvents, codex_record_problem
from turboharness.workers import DONE, FAILED, STOPPED

SAMPLES = Path(__file__).parent / "fixtures" / "codex"
# what the CLI said of a call it would have had to put to a human (seen 2026-12-14, before the
# tools of the CORVUS server were approved)
CANCELLED = "MCP tool call cancelled: interactive approval is unavailable in exec mode"
USAGE = {"input_tokens": 120, "cached_input_tokens": 30, "output_tokens": 45}


def sample(name: str) -> list[dict]:
    return [json.loads(line) for line in (SAMPLES / f"{name}.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]


def read(records) -> tuple[CodexEvents, list[dict]]:
    state, lines = CodexEvents(), []
    for record in records:
        lines += state.feed(record)[2]
    return state, lines


def results(lines) -> list[dict]:
    return [line for line in lines if line["type"] == "result"]


def blocks(lines, kind: str) -> list[dict]:
    return [block for line in lines if line["type"] in ("assistant", "user")
            for block in line["message"]["content"] if block["type"] == kind]


def tool_call(number: int, tool: str = "probe_echo", *, server: str = "turboharness", result=None, error=None,
              status: str = "completed") -> list[dict]:
    """A tool call as the CLI writes it, started and ended (by hand, in the shape of the samples)."""
    item = {"id": f"item_{number}", "type": "mcp_tool_call", "server": server, "tool": tool, "arguments": {}}
    return [{"type": "item.started", "item": {**item, "result": None, "error": None, "status": "in_progress"}},
            {"type": "item.completed", "item": {**item, "result": result, "error": error, "status": status}}]


def answered(number: int, text: str = "ok") -> list[dict]:
    return tool_call(number, result={"content": [{"type": "text", "text": text}], "structured_content": None})


def cancelled(number: int) -> list[dict]:
    return tool_call(number, error={"message": CANCELLED}, status="failed")


def turn(*records, usage=USAGE) -> list[dict]:
    return [{"type": "thread.started", "thread_id": "thread-A"}, {"type": "turn.started"}, *records,
            {"type": "turn.completed", "usage": usage}]


# -- the stream, read ------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["fenced", "resumed"])
def test_a_run_the_harness_started_stays_inside_the_corvus_tools(name):
    records = sample(name)
    state, lines = read(records)
    assert state.denied == "" and state.completed
    assert [c["name"] for c in blocks(lines, "tool_use")] == ["mcp__turboharness__probe_echo"]
    assert [(r["content"], r["is_error"]) for r in blocks(lines, "tool_result")] == [("echo:fence", False)]
    (result,) = results(lines)
    assert (result["subtype"], result["is_error"]) == ("success", False) and result["usage"]["input_tokens"] > 0
    # the notice of every turn is the CLI's first item, and it is not passed on
    assert records[1]["item"]["type"] == "error" and records[1]["item"]["message"].startswith(CODEX_EXPECTED_NOTICE)
    assert not [line for line in lines if line["type"] == "cli_notice"]


def test_a_run_with_the_code_host_installed_is_denied_at_the_first_thing_that_is_not_a_corvus_tool():
    records = sample("host_installed")
    kinds = [(r["type"], (r.get("item") or {}).get("type")) for r in records]
    at = kinds.index(("item.started", "file_change"))
    # what the sample holds after that: the CLI's own MCP server, and a subagent that started
    assert ("item.completed", "collab_tool_call") in kinds[at:]
    assert any((r.get("item") or {}).get("server") == "codex" for r in records[at:])

    state, lines = read(records)
    (result,) = results(lines)
    assert (result["subtype"], result["is_error"], result["reason"]) == ("denied", True, state.denied)
    assert "not a CORVUS tool (file_change)" in state.denied
    # it is denied at the first sight of it: the call before is passed on, nothing after is
    assert [c["name"] for c in blocks(lines, "tool_use")] == ["mcp__turboharness__probe_echo"]
    assert lines[-1] is result and read(records[:at + 1])[0].denied == state.denied
    assert [state.feed(record) for record in records[at + 1:]] == [(None, None, [])] * (len(records) - at - 1)


@pytest.mark.parametrize(("item", "named"), [
    ({"type": "command_execution", "command": "id", "status": "in_progress"}, "command_execution"),
    ({"type": "web_search", "query": "codex cli"}, "web_search"),
    ({"type": "collab_tool_call", "tool": "spawn_agent", "status": "in_progress"}, "collab_tool_call spawn_agent"),
    ({"type": "mcp_tool_call", "server": "codex", "tool": "list_mcp_resources"}, "mcp_tool_call codex/list_mcp_resources"),
    ({"type": "mcp_tool_call", "tool": "probe_echo"}, "mcp_tool_call ?/probe_echo"),   # no server named
    ({"type": "a_kind_of_a_later_version"}, "a_kind_of_a_later_version"),
    ("not an object", "an item that is not an object"),
])
@pytest.mark.parametrize("event", ["item.started", "item.updated", "item.completed"])
def test_anything_but_a_message_or_a_corvus_tool_ends_the_run_as_denied(item, named, event):
    state, lines = read([{"type": "thread.started", "thread_id": "thread-A"}, *answered(1), {"type": event, "item": item},
                         {"type": "item.completed", "item": {"type": "agent_message", "text": "All done."}},
                         {"type": "turn.completed", "usage": USAGE}])
    (result,) = results(lines)
    assert result["subtype"] == "denied" and f"({named})" in state.denied and len(state.denied) <= 300
    assert blocks(lines, "text") == [] and not state.completed   # what it said afterwards is not passed on


def test_every_record_of_the_recorded_runs_is_of_a_kind_on_the_list():
    seen = {record["type"] for name in ("fenced", "resumed", "host_installed") for record in sample(name)}
    assert seen == {"thread.started", "turn.started", "turn.completed", "item.started", "item.completed"}
    assert seen < CODEX_RECORDS and len(CODEX_RECORDS) == 8     # the CLI's ThreadEvent has eight
    for name in ("fenced", "resumed"):
        assert [codex_record_problem(record) for record in sample(name)] == [None] * 8


@pytest.mark.parametrize(("record", "why"), [
    # a kind of record the CLI does not write at this version: not known to be harmless
    ({"type": "tool.executed", "command": "id"}, "wrote a record of a kind CORVUS does not know (tool.executed)"),
    ({"type": "item.deleted", "item": {"type": "agent_message", "text": "x"}}, "does not know (item.deleted)"),
    ({"type": ""}, "does not know (unnamed)"),
    ({"thread_id": "thread-B"}, "does not know (unnamed)"),
    ({"type": "x" * 500}, "does not know (" + "x" * 80 + ")"),
    # a record about an item that carries none
    ({"type": "item.started"}, "not a CORVUS tool (an item that is not an object)"),
    ({"type": "item.updated", "item": None}, "not a CORVUS tool (an item that is not an object)"),
    ({"type": "item.completed", "item": []}, "not a CORVUS tool (an item that is not an object)"),
    # and an item where the CLI puts none
    ({"type": "turn.started", "item": {"type": "command_execution", "command": "id"}}, "not a CORVUS tool (command_execution)"),
])
def test_a_record_that_is_not_on_the_list_ends_the_run_as_denied(record, why):
    state, lines = read([{"type": "thread.started", "thread_id": "thread-A"}, *answered(1), record,
                         {"type": "item.completed", "item": {"type": "agent_message", "text": "All done."}},
                         {"type": "turn.completed", "usage": USAGE}])
    (result,) = results(lines)
    assert result["subtype"] == "denied" and why in state.denied and len(state.denied) <= 300
    assert blocks(lines, "text") == [] and not state.completed
    assert codex_record_problem(record) and codex_record_problem("text") == "a record that is not an object"


def test_the_records_the_cli_writes_with_no_item_are_let_by():
    state, lines = read([{"type": "thread.started", "thread_id": "thread-A"}, {"type": "turn.started"},
                         {"type": "turn.failed", "error": {"message": "the model is overloaded"}}])
    assert state.denied == "" and [(r["subtype"], r["result"]) for r in results(lines)] == [("error", "the model is overloaded")]
    state, lines = read([{"type": "error", "message": "stream disconnected"}])
    assert state.denied == "" and results(lines)[0]["result"] == "stream disconnected"


def test_a_turn_whose_tool_calls_the_cli_could_not_make_is_an_error_and_its_usage_still_counts():
    state, lines = read(turn(*cancelled(1), *cancelled(2),
                             {"type": "item.completed", "item": {"type": "agent_message", "text": "The tools are unavailable."}}))
    assert state.denied == ""
    assert [(r["content"], r["is_error"]) for r in blocks(lines, "tool_result")] == [(CANCELLED, True)] * 2
    (result,) = results(lines)
    assert (result["subtype"], result["is_error"]) == ("error", True)
    assert result["result"] == f"The Codex CLI made none of this turn's 2 tool call(s): {CANCELLED}"
    assert result["usage"] == {"input_tokens": 120, "cache_read_input_tokens": 30, "output_tokens": 45}


def test_a_turn_with_one_call_that_was_answered_or_with_none_at_all_is_a_success():
    for records in (turn(*cancelled(1), *answered(2)), turn(*answered(1), *cancelled(2)), turn()):
        state, lines = read(records)
        assert [(r["subtype"], r["is_error"]) for r in results(lines)] == [("success", False)] and state.denied == ""


def test_a_tool_that_answered_with_an_error_of_its_own_was_reached():
    # the shape is the CLI's (core/src/mcp_tool_call.rs at rust-v0.177.3): the result is kept, `error` is not set
    refused = tool_call(1, "probe_fail", status="failed",
                        result={"content": [{"type": "text", "text": "probe_fail failed on purpose"}], "structured_content": None})
    state, lines = read(turn(*refused))
    assert [(r["content"], r["is_error"]) for r in blocks(lines, "tool_result")] == [("probe_fail failed on purpose", True)]
    assert [(r["subtype"], r["is_error"]) for r in results(lines)] == [("success", False)] and state.denied == ""


def test_a_warning_of_the_clis_is_shown_and_the_notice_of_every_turn_is_not():
    cut = ("Loaded only 32768 of 34618 bytes from `/workspace/AGENTS.md` in environment `local` under the 32768-byte "
           "project instruction budget.")                      # written by the CLI on 2026-12-14
    expected = sample("fenced")[1]
    state, lines = read([{"type": "thread.started", "thread_id": "thread-A"},
                         {"type": "item.completed", "item": {"id": "item_0", "type": "error", "message": cut}},
                         expected, {"type": "item.completed", "item": {"type": "error", "message": "  "}},
                         {"type": "turn.completed", "usage": USAGE}])
    notices = [line for line in lines if line["type"] == "cli_notice"]
    assert notices == [{"type": "cli_notice", "text": f"Codex CLI: {cut}"}] and state.denied == ""
    assert reduce(notices[0]) == [{"kind": "notice", "text": f"Codex CLI: {cut}"}]
    assert reduce({"type": "cli_notice", "text": " "}) == []


def test_a_preview_is_an_event_among_the_lines_for_a_crow():
    state = CodexEvents()
    assert state.lines({"type": "item.updated", "item": {"type": "agent_message", "text": "Look"}}) == [
        {"type": "_text_preview", "text": "Look"}]
    assert state.lines({"type": "turn.started"}) == []


# -- the brain -------------------------------------------------------------------------------------

def a_codex_brain(tmp_path, monkeypatch) -> Brain:
    monkeypatch.setenv("CODEX_API_KEY", "test")
    brain = Brain(tmp_path / "ws", tmp_path / "state", allow_third_party=True)
    brain.set_model("codex", "test")
    return brain


def whole(records, code: int = 0):
    """A CLI that writes the records and exits."""
    def script(child: Child) -> None:
        child.say(ndjson(*records))
        asyncio.get_running_loop().call_soon(child.exit, code)
    return script


def test_a_brain_turn_that_left_the_corvus_tools_fails_and_its_process_is_ended(tmp_path, monkeypatch):
    # it says that and stays: only the harness ends it
    cli = Cli(monkeypatch, lambda child: child.say(ndjson(*sample("host_installed"))), stubborn=True)
    brain = a_codex_brain(tmp_path, monkeypatch)
    play(lambda: brain._turn("do it"))
    done = brain.events[-1]
    assert done["kind"] == "done" and done["ok"] is False and "not a CORVUS tool (file_change)" in done["error"]
    (child,) = cli.children
    assert child.signals == [signal.SIGTERM, signal.SIGKILL] and not child.alive
    assert [e["name"] for e in brain.events if e["kind"] == "tool"] == ["probe_echo"]
    assert not any("subagent" in str(e.get("text", "")).lower() for e in brain.events if e["kind"] == "text")


def test_a_denied_brain_turn_that_had_already_exited_zero_is_still_denied(tmp_path, monkeypatch):
    Cli(monkeypatch, whole(sample("host_installed")))        # the whole run, "turn.completed" and exit 0
    brain = a_codex_brain(tmp_path, monkeypatch)
    play(lambda: brain._turn("do it"))
    assert brain.events[-1]["ok"] is False and "not a CORVUS tool" in brain.events[-1]["error"]


def test_a_fenced_brain_turn_is_a_success_and_shows_no_notice(tmp_path, monkeypatch):
    cli = Cli(monkeypatch, whole(sample("fenced")))
    brain = a_codex_brain(tmp_path, monkeypatch)
    play(lambda: brain._turn("do it"))
    assert brain.events[-1]["ok"] is True and cli.children[0].signals == []
    assert [e for e in brain.events if e["kind"] == "notice"] == []


def test_a_brain_turn_whose_calls_were_all_cancelled_fails_and_the_threads_tokens_are_counted_once(tmp_path, monkeypatch):
    brain = a_codex_brain(tmp_path, monkeypatch)
    turns = [
        (turn(*answered(1), usage={"input_tokens": 100, "output_tokens": 10}), True, 100),
        (turn(*cancelled(1), usage={"input_tokens": 130, "output_tokens": 14}), False, 130),   # the thread's totals
        (turn(*answered(1), usage={"input_tokens": 150, "output_tokens": 20}), True, 150),
    ]
    for records, ok, total in turns:
        Cli(monkeypatch, whole(records))
        play(lambda: brain._turn("go on"))
        done = brain.events[-1]
        assert done["ok"] is ok and brain.usage["input_tokens"] == total
        if not ok:
            assert done["error"] == f"The Codex CLI made none of this turn's 1 tool call(s): {CANCELLED}"
    assert brain.usage["output_tokens"] == 20 and brain.codex_session == "thread-A"


def test_a_warning_of_the_clis_reaches_the_operator(tmp_path, monkeypatch):
    warning = {"type": "item.completed", "item": {"id": "item_0", "type": "error", "message": "A setting was not taken."}}
    Cli(monkeypatch, whole(turn(warning, *answered(1))))
    brain = a_codex_brain(tmp_path, monkeypatch)
    play(lambda: brain._turn("brief me"))
    assert [e["text"] for e in brain.events if e["kind"] == "notice"] == ["Codex CLI: A setting was not taken."]
    assert brain.events[-1]["ok"] is True


def refused_by_the_server(child: Child) -> None:
    """The CLI that could not start the CORVUS server: nothing on stdout, its words on stderr, exit 1."""
    child.stderr.feed_data((SAMPLES / "server_refused.stderr").read_bytes())
    asyncio.get_running_loop().call_soon(child.exit, 1)


def test_a_brain_turn_that_could_not_reach_corvus_fails_with_the_clis_words(tmp_path, monkeypatch):
    Cli(monkeypatch, refused_by_the_server)
    brain = a_codex_brain(tmp_path, monkeypatch)
    play(lambda: brain._turn("brief me"))
    done = brain.events[-1]
    assert done["ok"] is False and done["error"].startswith("Codex CLI ended (exit 1) without a terminal result.")
    assert 'HTTP 401: {"error": "unauthorized"}, when send initialize request' in done["error"]
    assert brain.codex_session == ""          # no conversation was started


# -- a crow ----------------------------------------------------------------------------------------

def a_codex_flock(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex-home"))
    murder = flock(tmp_path, allow_third_party=True)
    murder.set_role("codex", "gpt-5.4")
    return murder


def crow(murder):
    async def scenario():
        runs = murder.dispatch("m-1", [task()], tokens={"triage": "crow-lease"})
        await settled(murder)
        return runs
    (run,) = play(scenario)
    return run


@pytest.mark.parametrize("stubborn", [False, True])
def test_a_crow_that_left_the_corvus_tools_is_stopped_never_done_and_its_process_is_ended(tmp_path, monkeypatch, stubborn):
    cli = Cli(monkeypatch, lambda child: child.say(ndjson(*sample("host_installed"))), stubborn=stubborn)
    murder = a_codex_flock(tmp_path, monkeypatch)
    alive = at_the_end(murder, cli)
    run = crow(murder)
    assert run.status == STOPPED and run.reason.startswith("denied: ") and "not a CORVUS tool (file_change)" in run.reason
    assert "not a CORVUS tool (file_change)" in run.report and run.calls == 1
    (child,) = cli.children
    assert child.signals == ([signal.SIGTERM, signal.SIGKILL] if stubborn else [signal.SIGTERM])
    assert alive == [False]


def test_a_record_of_an_unknown_kind_stops_a_crow_and_fails_a_brain_turn(tmp_path, monkeypatch):
    records = [{"type": "thread.started", "thread_id": "thread-A"}, *answered(1), {"type": "tool.executed", "command": "id"}]
    cli = Cli(monkeypatch, lambda child: child.say(ndjson(*records)))
    run = crow(a_codex_flock(tmp_path, monkeypatch))
    assert run.status == STOPPED and "a record of a kind CORVUS does not know (tool.executed)" in run.reason
    assert cli.children[0].signals == [signal.SIGTERM]
    brain = a_codex_brain(tmp_path, monkeypatch)
    play(lambda: brain._turn("do it"))
    assert brain.events[-1]["ok"] is False and "does not know (tool.executed)" in brain.events[-1]["error"]
    assert cli.children[1].signals == [signal.SIGTERM]


def test_a_denied_crow_that_had_already_exited_zero_is_still_denied(tmp_path, monkeypatch):
    Cli(monkeypatch, whole(sample("host_installed")))
    run = crow(a_codex_flock(tmp_path, monkeypatch))
    assert run.status == STOPPED and run.reason.startswith("denied: ")


def test_a_fenced_crow_is_done(tmp_path, monkeypatch):
    cli = Cli(monkeypatch, whole(sample("fenced")))
    run = crow(a_codex_flock(tmp_path, monkeypatch))
    assert (run.status, run.calls, run.reason) == (DONE, 1, "") and cli.children[0].signals == []


def test_a_crow_whose_calls_were_all_cancelled_is_failed_with_the_clis_words(tmp_path, monkeypatch):
    Cli(monkeypatch, whole(turn(*cancelled(1), *cancelled(2),
                                {"type": "item.completed", "item": {"type": "agent_message", "text": "REPORT\nDONE: yes"}})))
    run = crow(a_codex_flock(tmp_path, monkeypatch))
    assert run.status == FAILED and run.calls == 2
    assert run.report == f"The Codex CLI made none of this turn's 2 tool call(s): {CANCELLED}"
    assert (run.tokens_in, run.tokens_out) == (120, 45)


def test_a_crow_that_could_not_reach_corvus_is_failed_with_the_clis_words(tmp_path, monkeypatch):
    Cli(monkeypatch, refused_by_the_server)
    run = crow(a_codex_flock(tmp_path, monkeypatch))
    assert run.status == FAILED and run.calls == 0 and run.reason.startswith("the run ended with code 1: ")
    assert 'HTTP 401: {"error": "unauthorized"}, when send initialize request' in run.reason
