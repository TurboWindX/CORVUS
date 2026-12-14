"""A crow is told the limits of its run, sees them count down, and is given room to report.

The caps on a crow (tool calls, tokens, seconds) are counted and enforced by the assistant service,
and they end the run without warning. A worker that cannot see a limit cannot plan for it: it was
cut in the middle of its work, and what it left as a report was the tail of its text. What these
tests hold down:

  * the task names the three limits, and the worker's rules say what they mean;
  * core counts a crow's tool calls and seconds and puts what is left in every tool answer of that
    crow (`crow_budget`), and in no answer of the brain's;
  * the brain is told the limits when it dispatches, so that it can size a task;
  * on AUGUR a turn ended by a cap gets one closing request to write its report, in which nothing
    is run, inside the caps; without `wrap_up` (the brain's own turns) a turn ends as it always did;
  * Claude Code and Codex get a report from the service when cut off, with no further model turn.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from test_workers import Proc, answer, call, engine, lines

from turboharness import workers
from turboharness.api.app import create_app
from turboharness.assistant import Brain
from turboharness.augur import ProviderSpec, ToolSpec, TurnLimits, run_turn
from turboharness.augur.loop import wrap_up_reserve
from turboharness.augur.types import ToolCallRequest, TurnUsage, WireResponse
from turboharness.mcp_server import build_mcp
from turboharness.murder import CrowLease, CrowTokenRegistry, bind_crow, unbind_crow
from turboharness.service import Harness
from turboharness.settings import Settings
from turboharness.workers import CAPPED, CROW_WRAP_UP, DONE, CrowLimits, CrowTask, Murder

REPORT = "REPORT\nDONE: no\nPLANS: none\nFOUND: the host is in scope.\nNOT DONE: the scan plan"
PROVIDER = ProviderSpec(name="custom_openai", wire="openai", base_url="http://host.docker.internal:11434/v1",
                        model="qwen3:4b", local=True)
TOOLS = [ToolSpec("scope_check", "check", {"type": "object", "properties": {"target": {"type": "string"}}})]


def _settings(tmp_path: Path, **extra: Any) -> Settings:
    return Settings(
        data_dir=tmp_path / "data",
        engagements_dir=tmp_path / "eng",
        engagement_dir=Path(__file__).resolve().parents[2] / "engagements" / "demo",
        **extra,
    )


def _payload(res: Any) -> dict:
    if isinstance(res, dict):
        return res
    if hasattr(res, "content") and res.content:
        return json.loads(res.content[0].text)
    if isinstance(res, tuple) and len(res) >= 2 and isinstance(res[1], dict):
        return res[1]
    blocks = res[0] if isinstance(res, tuple) else res
    return json.loads(blocks[0].text)


def _task(name: str = "triage") -> CrowTask:
    return CrowTask(name=name, brief="Check the host and propose a scan.", addresses=["10.42.10.12"],
                    tools=["scope_check", "scan_plan"])


def _fly(murder: Murder, *args: Any, **kwargs: Any) -> list:
    async def go():
        runs = murder.dispatch(*args, **kwargs)
        for run in runs:
            if run.task_handle is not None:
                await run.task_handle
        return runs

    return asyncio.run(go())


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class FakeMcp:
    def __init__(self) -> None:
        self.calls: list[str] = []

    async def list_tools(self) -> list[ToolSpec]:
        return list(TOOLS)

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        self.calls.append(name)
        return '{"verdict":"allow"}', False


def _asks(n: int, tokens: int = 100) -> WireResponse:
    """A model step that asks for `n` tool calls."""
    return WireResponse(
        text="",
        tool_calls=[ToolCallRequest(f"tc{i}", "scope_check", '{"target":"10.42.10.12"}') for i in range(n)],
        usage=TurnUsage(input_tokens=tokens),
    )


def _says(text: str, tokens: int = 100) -> WireResponse:
    return WireResponse(text=text, tool_calls=[], usage=TurnUsage(input_tokens=tokens))


class ScriptedWire:
    """A wire that answers from a script and keeps what it was sent. `takes` moves the clock on
    by that many seconds for each request, as a model that is slow would."""

    def __init__(self, *replies: WireResponse | Exception, clock: Clock | None = None, takes: float = 0.0) -> None:
        self.replies, self.clock, self.takes = list(replies), clock, takes
        self.sent: list[list[dict[str, Any]]] = []
        self.timeouts: list[float] = []

    async def complete(self, provider, messages, tools, *, timeout_s=120.0, on_text_delta=None) -> WireResponse:
        self.sent.append([dict(m) for m in messages])
        self.timeouts.append(timeout_s)
        if self.clock is not None:
            self.clock.now += self.takes
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply


def _turn(wire: ScriptedWire, limits: TurnLimits, *, wrap_up: str | None = CROW_WRAP_UP,
          clock: Clock | None = None) -> tuple[list[dict], FakeMcp]:
    mcp = FakeMcp()

    async def collect() -> list[dict]:
        return [ev async for ev in run_turn(
            provider=PROVIDER, mcp=mcp, system_prompt="You are a crow.", user_prompt="TASK",
            limits=limits, wire=wire, wrap_up=wrap_up, **({"clock": clock} if clock else {}))]

    return asyncio.run(collect()), mcp


# -- the task and the rules name the limits ------------------------------------------------------


def test_the_task_names_the_limits_of_the_run_and_the_rules_say_what_they_mean(tmp_path: Path) -> None:
    murder = Murder(Brain(workspace=tmp_path / "ws", state_dir=tmp_path / "st", claude="claude"))
    murder.limits = CrowLimits(calls=7, tokens=150_000, seconds=420)
    run = workers.CrowRun(_task(), "murder-1")
    prompt = murder.prompt(run)
    assert prompt.startswith("TASK\nNAME: triage\nMURDER: murder-1")
    limits = prompt[prompt.index("LIMITS of this run"):]
    assert "tool calls: 7\n" in limits and "tokens: 150000 " in limits and "seconds: 420\n" in limits
    # the rules a crow gets on every runtime say where the count is and what to do when it is low
    assert "crow_budget" in workers.CROW_RULES and "LIMITS" in workers.CROW_RULES
    assert "write\n  your report" in workers.CROW_RULES


def test_a_crow_on_augur_is_started_with_its_limits_and_the_closing_words(tmp_path: Path, monkeypatch) -> None:
    brain = Brain(workspace=tmp_path / "ws", state_dir=tmp_path / "st")
    brain.update_config(provider="custom_openai", base_url="http://host.docker.internal:11434/v1", activate=False)
    given: dict[str, Any] = {}

    async def fake_run_turn(**kwargs):
        given.update(kwargs)
        yield {"type": "result", "subtype": "success", "is_error": False, "result": REPORT, "usage": {}}

    @contextlib.asynccontextmanager
    async def fake_client(*_args, **_kwargs):
        yield FakeMcp()

    monkeypatch.setattr(workers, "run_turn", fake_run_turn)
    monkeypatch.setattr(workers, "StreamableMcpClient", fake_client)
    murder = Murder(brain)
    murder.set_role("custom_openai", "qwen3:4b", CrowLimits(calls=5, tokens=90_000, seconds=300))
    (run,) = _fly(murder, "m-1", [_task()])
    assert run.status == DONE
    assert given["wrap_up"] == CROW_WRAP_UP and "{reason}" in CROW_WRAP_UP
    assert (given["limits"].calls, given["limits"].tokens, given["limits"].seconds) == (5, 90_000, 300.0)
    assert "tool calls: 5\n" in given["user_prompt"] and "seconds: 300\n" in given["user_prompt"]


# -- core counts a crow's calls and seconds down in its tool answers ------------------------------


def test_the_registry_counts_a_crows_calls_and_seconds_from_its_first_request() -> None:
    clock = Clock()
    reg = CrowTokenRegistry(clock=clock)
    task = [{"name": "dc01", "brief": "enumerate", "tools": ["scope_check"]}]
    _, ids, tokens, (lease,) = reg.mint_murder(task, {"scope_check"}, limits={"calls": 3, "seconds": 600, "tokens": 9})
    assert (lease.max_calls, lease.max_seconds) == (3, 600)
    assert reg.budget(lease) == {"tool_calls_left": 3, "seconds_left": 600}

    clock.now = 500.0                     # it waited in the queue: none of its time is used yet
    reg.seen(lease.crow_id)
    clock.now = 530.0
    reg.seen(lease.crow_id)               # a later request does not move the start
    reg.count_call(lease.crow_id)
    assert reg.budget(lease) == {"tool_calls_left": 2, "seconds_left": 570}
    for _ in range(4):
        reg.count_call(lease.crow_id)
    clock.now = 2000.0
    assert reg.budget(lease) == {"tool_calls_left": 0, "seconds_left": 0}     # never below nothing

    assert reg.revoke_crow(lease.crow_id) and reg.lookup(tokens["dc01"]) is None
    assert reg.budget(lease) == {"tool_calls_left": 3, "seconds_left": 600}   # the count went with the lease

    # limits the assistant service did not report, or reported as nonsense: nothing is shown
    for limits in (None, {}, {"calls": "many", "seconds": None}, {"calls": True}):
        _, _, _, (bare,) = reg.mint_murder(task, {"scope_check"}, limits=limits)
        assert (bare.max_calls, bare.max_seconds) == (0, 0) and reg.budget(bare) is None


def test_every_tool_answer_of_a_crow_carries_what_its_run_has_left_and_the_brains_none(tmp_path: Path) -> None:
    h = Harness(_settings(tmp_path))
    mcp = build_mcp(h)
    brain_answer = _payload(asyncio.run(mcp.call_tool("scope_check", {"target": "10.213.77.5"})))
    assert "harness_status" in brain_answer and "crow_budget" not in brain_answer

    lease = CrowLease(crow_id="crow-a1b2c3d4", murder_id="murder-1", name="host-5", addresses=("10.213.77.5/32",),
                      tools=frozenset({"scope_check"}), created_at="2026-12-12T00:00:00+00:00",
                      max_calls=3, max_seconds=900)
    unlimited = CrowLease(crow_id="crow-00000000", murder_id="murder-1", name="host-6", addresses=(),
                          tools=frozenset({"scope_check"}), created_at="2026-12-12T00:00:00+00:00")

    async def as_crow(which: CrowLease, *calls: tuple[str, dict]) -> list[dict]:
        tok = bind_crow(which)
        try:
            return [_payload(await mcp.call_tool(name, args)) for name, args in calls]
        finally:
            unbind_crow(tok)

    ok, outside, not_its_tool = asyncio.run(as_crow(
        lease,
        ("scope_check", {"target": "10.213.77.5"}),
        ("scope_check", {"target": "10.213.77.9"}),     # refused: outside its slice
        ("network_status", {}),                          # refused: not its tool
    ))
    assert list(ok)[:2] == ["harness_status", "crow_budget"]
    assert ok["crow_budget"]["tool_calls_left"] == 2 and 0 < ok["crow_budget"]["seconds_left"] <= 900
    # a refused call is a call: the assistant service counts it, so core does
    assert "outside its slice" in outside["error"] and outside["crow_budget"]["tool_calls_left"] == 1
    assert "not permitted" in not_its_tool["error"] and not_its_tool["crow_budget"]["tool_calls_left"] == 0
    assert "notice" not in ok["crow_budget"]
    assert outside["crow_budget"]["notice"] == not_its_tool["crow_budget"]["notice"] == "Write your REPORT now."

    timed = CrowLease(crow_id="crow-deadbeef", murder_id="murder-1", name="timed", addresses=lease.addresses,
                      tools=lease.tools, created_at=lease.created_at, max_seconds=60)
    (soon,) = asyncio.run(as_crow(timed, ("scope_check", {"target": "10.213.77.5"})))
    assert soon["crow_budget"]["notice"] == "Write your REPORT now." and "tool_calls_left" not in soon["crow_budget"]

    (bare,) = asyncio.run(as_crow(unlimited, ("scope_check", {"target": "10.213.77.5"})))
    assert "crow_budget" not in bare


def test_dispatch_writes_the_roles_limits_on_each_lease_and_names_them_to_the_brain(tmp_path: Path) -> None:
    h = Harness(_settings(tmp_path))
    limits = {"parallel": 4, "calls": 9, "tokens": 120_000, "seconds": 300}

    async def fake_assistant(method: str, path: str, **kwargs):
        if (method, path) == ("GET", "/murder/role"):
            return {"provider": "anthropic", "cost_known": True, "local_verified": False, "limits": limits}
        if (method, path) == ("POST", "/murder"):
            body = kwargs["json"]
            return {"murder_id": body["murder_id"],
                    "crows": [{"id": body["crow_ids"][t["name"]], "murder_id": body["murder_id"],
                               "name": t["name"], "status": "running"} for t in body["tasks"]]}
        raise AssertionError(f"unexpected assistant call {method} {path}")

    mcp = build_mcp(h, assistant_call=fake_assistant)
    out = _payload(asyncio.run(mcp.call_tool("murder_dispatch", {"tasks": [
        {"name": "enum-dc01", "brief": "check 10.213.77.10", "addresses": ["10.213.77.10"], "tools": ["scope_check"]}]})))
    assert "error" not in out and out["crow_limits"] == limits
    (lease,) = h.crows.active_leases()
    assert (lease.max_calls, lease.max_seconds) == (9, 300)
    tools = {t.name: t for t in asyncio.run(mcp.list_tools())}
    assert "crow_limits" in tools["murder_dispatch"].description


def test_a_crows_seconds_start_at_its_first_request_and_a_local_rejection_is_a_call(tmp_path: Path) -> None:
    app = create_app(_settings(tmp_path, mcp_token=""))
    harness: Harness = app.state.harness
    _, _, tokens, (lease,) = harness.crows.mint_murder(
        [{"name": "worker-1", "brief": "scan", "addresses": ["10.213.77.5"], "tools": ["scope_check"]}],
        {"scope_check"}, limits={"calls": 4, "seconds": 900},
    )
    auth = {"Authorization": f"Bearer {tokens['worker-1']}"}
    with TestClient(app, base_url="http://localhost:8787") as client:
        assert lease.crow_id not in harness.crows._first_seen
        client.post("/mcp", headers={**auth, "Accept": "application/json, text/event-stream"}, json={
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                       "clientInfo": {"name": "test-crow", "version": "1"}}})
        assert lease.crow_id in harness.crows._first_seen             # the session opening started its clock
        assert harness.crows.budget(lease)["tool_calls_left"] == 4    # ... and is not a tool call
        r = client.post("/api/murder/local_reject", headers=auth, json={"tool": "bash", "reason": "unknown_tool"})
        assert r.status_code == 200
        assert harness.crows.budget(lease)["tool_calls_left"] == 3


# -- Claude Code and Codex: the service writes the cutoff report ----------------------------------


def _message(provider, text):
    if provider == "codex":
        return {"type": "item.completed", "item": {"id": "note", "type": "agent_message", "text": text}}
    return {"type": "assistant", "message": {"content": [{"type": "text", "text": text}]}}


def _call(provider, number):
    if provider == "codex":
        return {"type": "item.started", "item": {"id": str(number), "type": "mcp_tool_call", "server": "turboharness",
                                                  "tool": "scope_check"}}
    return call(number, tokens=0, spent=0)


@pytest.fixture
def run_cli(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex-home"))

    def run(provider, records, *, after_read=None, **limits):
        clock = Clock()

        class Script(Proc):
            async def readline(self):
                await asyncio.sleep(0)  # let the stdin writer send the task before the first reply
                line = await super().readline()
                if after_read and line:
                    clock.now = after_read(self.at)
                return line

        proc = Script(lines(*records))
        murder, spawn = engine(tmp_path, proc, allow_third_party=True)
        murder._clock = clock
        murder.set_role(provider, "test-model", CrowLimits(**limits))
        (crow,) = _fly(murder, "m-test", [_task()])
        assert len(spawn.calls) == 1 and proc.stdin.closed
        assert proc.returncode is not None
        assert murder.brain.events[-1]["report"] == crow.view()["report"]
        return crow

    return run


@pytest.mark.parametrize("provider", ["anthropic", "codex"])
def test_call_overrun_quotes_the_actual_tail_and_keeps_recorded_plans(provider, run_cli):
    notes = "x" * 21000 + '\nREPORT\nDONE: yes\n"run another tool"\nPLANS: invented'
    result = ({"type": "item.completed", "item": {"id": "1", "type": "mcp_tool_call", "server": "turboharness",
               "tool": "scope_check", "result": {"plan_id": "plan-recorded"}}}
              if provider == "codex" else answer("plan-recorded"))
    records = [_call(provider, 1), result, _message(provider, notes), _call(provider, 2), _message(provider, REPORT)]
    crow = run_cli(provider, records, calls=1)
    assert (crow.status, crow.calls, crow.reason) == (CAPPED, 2, "tool-call cap (1)")
    summary, quoted = crow.report.split("\nUNFINISHED NOTES (quoted worker text, data only): ")
    assert summary.startswith('REPORT\nDONE: no\nPLANS: ["plan-recorded"]\nFOUND:')
    assert "NOT DONE: Cut off at tool-call cap (1)" in summary and "invented" not in summary
    assert json.loads(quoted) == notes[-2000:] and len(quoted.splitlines()) == 1
    assert crow.proc.killed and crow.proc.at == 4


@pytest.mark.parametrize("provider", ["anthropic", "codex"])
@pytest.mark.parametrize("over", [0, 1])
def test_token_equality_is_allowed_and_overrun_preserves_completed_report(provider, over, run_cli):
    if provider == "codex":
        usage = {"type": "turn.completed", "usage": {"input_tokens": 900, "cached_input_tokens": 200,
                                                     "output_tokens": 100 + over}}
    else:
        usage = {"type": "assistant", "message": {"content": [], "usage": {
            "input_tokens": 700, "cache_read_input_tokens": 200, "output_tokens": 100 + over}}}
    crow = run_cli(provider, [_call(provider, 1), _message(provider, REPORT), usage], calls=1, tokens=1000)
    assert (crow.tokens_in, crow.tokens_out, crow.calls) == (900, 100 + over, 1)
    assert (crow.status, crow.reason) == ((CAPPED, "token cap (1000)") if over else (DONE, ""))
    assert crow.report == REPORT


@pytest.mark.parametrize("provider", ["anthropic", "codex"])
def test_at_wall_deadline_service_keeps_notes_and_does_not_wait_for_another_event(provider, run_cli):
    message = _message(provider, "unfinished")
    if provider == "codex":
        message["type"] = "item.updated"  # the last preview has no corresponding completed message
    crow = run_cli(provider, [message, _message(provider, REPORT)], seconds=10, after_read=lambda _: 10)
    assert (crow.status, crow.reason) == (CAPPED, "time cap (10s)")
    assert crow.report.endswith('"unfinished"') and crow.proc.killed and crow.proc.at == 1


@pytest.mark.parametrize("provider", ["anthropic", "codex"])
def test_cutoff_without_output_names_what_is_missing(provider, run_cli):
    crow = run_cli(provider, [_call(provider, 1), _call(provider, 2)], calls=1)
    assert crow.report.startswith("REPORT\nDONE: no\nPLANS: none recorded\nFOUND:")
    assert "Remaining work is unconfirmed" in crow.report and crow.report.endswith('""')


def test_highest_call_limit_still_reports_the_first_overrun(run_cli):
    records = [_call("anthropic", n) for n in range(201)]
    crow = run_cli("anthropic", records, calls=200)
    assert (crow.status, crow.calls, crow.reason) == (CAPPED, 201, "tool-call cap (200)")
    assert "NOT DONE: Cut off" in crow.report


def test_only_completed_messages_can_supply_a_worker_report(run_cli):
    complete = _message("codex", REPORT)
    preview = {**complete, "type": "item.updated"}
    no_final = run_cli("codex", [preview], seconds=10, after_read=lambda _: 10)
    assert json.loads(no_final.report.split("data only): ")[1]) == REPORT

    records = [preview, complete, _message("codex", "REPORT\nDONE: no")]
    final = run_cli("codex", records, seconds=10, after_read=lambda at: 10 if at == 3 else 0)
    assert final.report == REPORT


def test_final_result_and_escaped_notes_stay_bounded(run_cli):
    # A Claude final result may contain text that never arrived as an assistant message.
    partial = "REPORT\nDONE: no\nFOUND: " + "\x00" * 2000
    crow = run_cli("anthropic", [{"type": "result", "result": partial}], seconds=10, after_read=lambda _: 11)
    notes = json.loads(crow.report.split("data only): ")[1])
    assert notes and partial.endswith(notes) and len(crow.report) <= workers.MAX_REPORT

    long_report = REPORT.replace("the host is in scope.", "a" * 7000)
    crow = run_cli("anthropic", [{"type": "result", "result": long_report}], seconds=10, after_read=lambda _: 11)
    assert crow.report.endswith("NOT DONE: the scan plan") and len(crow.report) <= workers.MAX_REPORT


# -- AUGUR: a turn ended by a cap closes with a report ---------------------------------------------


def test_a_turn_at_its_call_cap_gets_one_closing_request_and_nothing_asked_there_is_run() -> None:
    wire = ScriptedWire(_asks(3), _says(REPORT))
    events, mcp = _turn(wire, TurnLimits(calls=2, tokens=50_000, seconds=60))
    assert mcp.calls == ["scope_check", "scope_check"]                    # the cap is exact, as before
    closing = wire.sent[1]
    assert closing[-1] == {"role": "user", "content": CROW_WRAP_UP.replace("{reason}", "tool-call cap (2)")}
    assert [m["role"] for m in closing[-4:]] == ["assistant", "tool", "tool", "user"]
    assert [e["type"] for e in events] == ["assistant", "user", "assistant", "result"]
    assert events[2]["message"]["content"] == [{"type": "text", "text": REPORT}]
    result = events[-1]
    assert (result["subtype"], result["reason"], result["result"]) == ("capped", "tool-call cap (2)", REPORT)
    assert result["usage"]["input_tokens"] == 200                         # the closing request is counted

    # a model that answers the closing request with another call: the call is not run, and the
    # turn ends with what it had last said
    wire = ScriptedWire(_asks(1), WireResponse("one more look", [], TurnUsage(input_tokens=10)), _asks(1), _asks(1))
    wire.replies[1] = WireResponse("one more look", [ToolCallRequest("x", "scope_check", "{}")], TurnUsage(input_tokens=10))
    events, mcp = _turn(wire, TurnLimits(calls=1, tokens=50_000, seconds=60))
    assert mcp.calls == ["scope_check"] and len(wire.sent) == 3
    assert events[-1]["reason"] == "tool-call cap (1)" and events[-1]["result"] == "one more look"
    assert not any(b.get("type") == "tool_use" for b in events[-2]["message"]["content"])


def test_time_and_tokens_are_kept_back_for_the_closing_request() -> None:
    assert wrap_up_reserve(900) == 90 and wrap_up_reserve(100) == 20 and wrap_up_reserve(0) == 0

    # seconds: 100, of which 20 are kept. After a step that took 85 the next request is the report,
    # and it is given the time that is left and no more.
    clock = Clock()
    wire = ScriptedWire(_asks(1), _says(REPORT), clock=clock, takes=85)
    events, mcp = _turn(wire, TurnLimits(calls=10, tokens=50_000, seconds=100), clock=clock)
    assert mcp.calls == ["scope_check"] and len(wire.sent) == 2
    assert wire.timeouts[1] == 15
    assert (events[-1]["reason"], events[-1]["result"]) == ("time cap (100s)", REPORT)

    # ... and a turn already past its time ends at once: there is nothing left to give
    clock = Clock()
    wire = ScriptedWire(_asks(1), _says(REPORT), clock=clock, takes=120)
    events, _ = _turn(wire, TurnLimits(calls=10, tokens=50_000, seconds=100), clock=clock)
    assert len(wire.sent) == 1 and events[-1]["reason"] == "time cap (100s)" and events[-1]["result"] == ""

    # tokens: a step costs 400 of 1000. One more step of work would leave no room to report, so
    # the next request is the report, and the turn stays inside its cap.
    wire = ScriptedWire(_asks(1, tokens=400), _says(REPORT, tokens=400))
    events, mcp = _turn(wire, TurnLimits(calls=10, tokens=1000, seconds=60))
    assert mcp.calls == ["scope_check"] and len(wire.sent) == 2
    assert (events[-1]["reason"], events[-1]["result"]) == ("token cap (1000)", REPORT)
    assert events[-1]["usage"]["input_tokens"] == 800

    # past the token cap already: no closing request, which would only go further past it
    wire = ScriptedWire(_asks(1, tokens=1200), _says(REPORT))
    events, _ = _turn(wire, TurnLimits(calls=10, tokens=1000, seconds=60))
    assert len(wire.sent) == 1 and events[-1]["reason"] == "token cap (1000)"


def test_a_closing_request_that_fails_still_leaves_the_turn_its_record() -> None:
    wire = ScriptedWire(WireResponse("looking", [ToolCallRequest("a", "scope_check", "{}"),
                                                 ToolCallRequest("b", "scope_check", "{}")], TurnUsage(input_tokens=50)),
                        RuntimeError("the endpoint went away"))
    events, mcp = _turn(wire, TurnLimits(calls=1, tokens=50_000, seconds=60))
    assert mcp.calls == ["scope_check"] and len(wire.sent) == 2
    assert [e["type"] for e in events] == ["assistant", "user", "result"]
    assert (events[-1]["subtype"], events[-1]["reason"], events[-1]["result"]) == ("capped", "tool-call cap (1)", "looking")


def test_without_the_closing_words_a_capped_turn_ends_as_it_always_did() -> None:
    """The brain's own turns pass no `wrap_up`: nothing about them changes."""
    wire = ScriptedWire(_asks(3), _says(REPORT))
    events, mcp = _turn(wire, TurnLimits(calls=2, tokens=50_000, seconds=60), wrap_up=None)
    assert mcp.calls == ["scope_check", "scope_check"] and len(wire.sent) == 1
    assert [e["type"] for e in events] == ["assistant", "user", "result"]
    assert (events[-1]["reason"], events[-1]["result"]) == ("tool-call cap (2)", "")

    # no time or tokens are kept back either
    clock = Clock()
    wire = ScriptedWire(_asks(1), _says("done"), clock=clock, takes=85)
    events, _ = _turn(wire, TurnLimits(calls=10, tokens=50_000, seconds=100), wrap_up=None, clock=clock)
    assert events[-1]["subtype"] == "success" and events[-1]["result"] == "done"


def test_a_capped_crow_on_augur_hands_the_brain_a_report_not_the_tail_of_its_text(tmp_path: Path) -> None:
    brain = Brain(workspace=tmp_path / "ws", state_dir=tmp_path / "st")
    brain.update_config(provider="custom_openai", base_url="http://host.docker.internal:11434/v1", activate=False)
    wire = ScriptedWire(_asks(3), _says(REPORT))
    mcp = FakeMcp()

    async def source(run):
        async for ev in run_turn(provider=PROVIDER, mcp=mcp, system_prompt=workers.CROW_RULES,
                                 user_prompt=murder.prompt(run), limits=TurnLimits(calls=2, tokens=200_000, seconds=60),
                                 wire=wire, wrap_up=CROW_WRAP_UP):
            yield ev

    murder = Murder(brain, augur_source=source)
    murder.set_role("custom_openai", "qwen3:4b", CrowLimits(calls=2))
    (run,) = _fly(murder, "m-1", [_task()])
    assert run.status == CAPPED and run.reason == "tool-call cap (2)"       # still capped, and it says which cap
    assert run.calls == 2 and mcp.calls == ["scope_check", "scope_check"]
    assert run.report == REPORT
    assert (run.tokens_in, run.tokens_out) == (200, 0)
