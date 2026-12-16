"""The murder of crows (workers.py): the engine that runs short worker turns of a second model.

A crow is one `claude -p` with the crow role's provider and model, under the brain's own
restrictions, given one task, and ended by a cap the harness counts. What these tests hold down:
the launch flags are the brain's one for one; nothing of the brain's session leaks into a crow; the
crow's environment is its role's, never the brain's; the caps end a crow and say which cap; a
murder never exceeds its parallel cap; a crow's plans are read off tool results, not off its prose;
nothing a task asks for is left open (no tool, a range with host bits, a tool no crow is given);
one call refused by core ends the crow; what is shown never holds a token; and the HTTP seam does
what its contract says."""

from __future__ import annotations

import asyncio
import json
import os
import signal
import sys
import time
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from turboharness import assistant, workers
from turboharness.assistant import LINE_LIMIT, Brain, ModelError
from turboharness.codex_cli import CODEX_BEARER_ENV
from turboharness.workers import CAPPED, DONE, FAILED, QUEUED, RUNNING, STOPPED, CrowLimits, CrowTask, Murder

FAKE = str(Path(__file__).with_name("fake_claude.py"))
ADDRESS = "10.2.10.12"
TASK = {"name": "triage", "brief": "Triage the services on the host and propose what is worth running.",
        "addresses": [ADDRESS], "tools": ["host_details", "recon_asrep"]}


def task(name: str = "triage", **extra) -> CrowTask:
    return CrowTask(**{**TASK, "name": name, **extra})


def lines(*events) -> list[bytes]:
    return [(json.dumps(e) + "\n").encode("utf-8") for e in events]


def call(n: int, name: str = "mcp__turboharness__host_details", tokens: int = 9000, spent: int = 40) -> dict:
    return {"type": "assistant", "message": {"content": [
        {"type": "tool_use", "id": f"c{n}", "name": name, "input": {"address": ADDRESS}}],
        "usage": {"input_tokens": tokens, "output_tokens": spent}}}


def answer(plan_id: str | None = None) -> dict:
    text = json.dumps({"host": ADDRESS, "plan_id": plan_id}) if plan_id else json.dumps({"host": ADDRESS})
    return refused(text)


def refused(text: str) -> dict:
    """A tool result whose text is `text` (what core's answer to a call looks like to a crow)."""
    return {"type": "user", "message": {"content": [
        {"type": "tool_result", "tool_use_id": "c1", "content": [{"type": "text", "text": text}]}]}}


REPORT = "REPORT\nDONE: yes\nPLANS: none\nFOUND: SMB open.\nNOT DONE: nothing"


def report(text: str = REPORT, cost: float | None = 0.0123) -> dict:
    return {"type": "result", "subtype": "success", "is_error": False, "result": text,
            "total_cost_usd": cost,
            "usage": {"input_tokens": 28300, "output_tokens": 180, "cache_read_input_tokens": 18000,
                      "cache_creation_input_tokens": 900}}


class Stdin:
    def __init__(self) -> None:
        self.written = b""
        self.closed = False

    def write(self, data: bytes) -> None:
        self.written += data

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True


class Proc:
    """What asyncio.create_subprocess_exec returns, with a script of output lines."""

    def __init__(self, out: list[bytes] | None = None, code: int = 0, hang: bool = False,
                 step: float = 0.0) -> None:
        self.out, self.code, self.hang, self.step = list(out or []), code, hang, step
        self.stdin, self.stdout, self.stderr = Stdin(), self, self
        self.returncode, self.killed, self.at = None, False, 0

    async def readline(self) -> bytes:
        if self.step:
            await asyncio.sleep(self.step)
        if self.at >= len(self.out):
            if self.hang:
                await asyncio.sleep(3600)
            return b""
        line = self.out[self.at]
        self.at += 1
        return line

    def kill(self) -> None:
        self.killed, self.returncode = True, -9

    async def wait(self) -> int:
        self.returncode = self.code if self.returncode is None else self.returncode
        return self.returncode

    async def read(self, n: int = -1) -> bytes:
        return b""


class Spawner:
    def __init__(self, *procs: Proc) -> None:
        self.procs, self.calls = list(procs), []

    async def __call__(self, *argv, **kwargs):
        args = list(argv)
        mcp_cfg = None
        if "--mcp-config" in args:
            cfg_path = Path(args[args.index("--mcp-config") + 1])
            if cfg_path.is_file():
                mcp_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        self.calls.append({"argv": args, "mcp_cfg": mcp_cfg, **kwargs})
        return self.procs[min(len(self.calls) - 1, len(self.procs) - 1)]


def engine(tmp_path, *procs: Proc, limits: CrowLimits | None = None, clock=None, **kw) -> tuple[Murder, Spawner]:
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    (workspace / ".mcp.json").write_text(json.dumps({"mcpServers": {"turboharness": {
        "type": "http", "url": "http://127.0.0.1:8787/mcp", "headers": {"X-Old": "kept"}}}}), encoding="utf-8")
    spawn = Spawner(*procs)
    brain = Brain(workspace=workspace, state_dir=tmp_path / "state", claude="claude", **kw)
    murder = Murder(brain, spawn=spawn, clock=clock)
    if limits is not None:
        murder.limits = limits
    return murder, spawn


async def settled(murder: Murder) -> None:
    handles = [c.task_handle for c in murder.crows.values() if c.task_handle is not None]
    if handles:
        await asyncio.wait_for(asyncio.gather(*handles, return_exceptions=True), 20)


def fly(murder: Murder, *args, **kwargs) -> list:
    """Dispatch inside a running loop (as the HTTP route does), then wait for every crow to end."""
    async def scenario():
        runs = murder.dispatch(*args, **kwargs)
        await settled(murder)
        return runs
    return asyncio.run(scenario())


# -- the role ------------------------------------------------------------------------------

def test_the_crow_role_defaults_to_the_brains_and_can_be_any_provider(tmp_path):
    murder, _ = engine(tmp_path)
    assert murder.role()["provider"] == "anthropic" and murder.role()["model"] == "" and murder.role()["ready"]
    murder.set_role("anthropic", "mythos", CrowLimits(parallel=2, calls=6))
    again, _ = engine(tmp_path)                       # kept on disk, like the brain's own model
    assert (again.provider, again.model, again.limits.parallel, again.limits.calls) == ("anthropic", "mythos", 2, 6)
    assert again.role()["limits"] == {"parallel": 2, "calls": 6, "tokens": 200000, "seconds": 900}
    with pytest.raises(ModelError, match="unknown provider"):
        again.set_role("nope", "x")
    with pytest.raises(ModelError, match="outside Anthropic"):
        again.set_role("glm", "glm-4.7")              # third party: the same opt-in as the brain's
    again.brain.allow_third_party = True
    with pytest.raises(ModelError, match="needs a model id"):
        again.set_role("glm", "")
    assert again.set_role("glm", "glm-5.3-flash")["ready"] is False      # no token saved yet: honest
    with pytest.raises(ValueError):
        CrowLimits(parallel=0)
    with pytest.raises(ValueError):
        CrowLimits(calls=999)


# -- one crow ------------------------------------------------------------------------------

def test_a_crow_runs_under_the_brains_flags_with_its_own_model_and_no_session(tmp_path):
    murder, spawn = engine(tmp_path, Proc(lines(call(1), answer("plan-crow1"), report())))
    murder.set_role("anthropic", "mythos")
    murder.brain._remember("11111111-1111-4111-8111-111111111111")    # the brain has a conversation
    (run,) = fly(murder, "murder-1", [task()], {"triage": "crow-token-1"})
    argv = spawn.calls[0]["argv"]
    assert argv[0] == "claude" and argv[1] == "-p" and "--resume" not in argv
    assert argv[argv.index("--tools") + 1] == ""
    assert argv[argv.index("--allowedTools") + 1] == "mcp__turboharness"
    assert argv[argv.index("--permission-mode") + 1] == "dontAsk"
    assert "--strict-mcp-config" in argv and "--disable-slash-commands" in argv
    assert argv[argv.index("--model") + 1] == "mythos"                 # the crow's model, not the brain's
    assert argv[argv.index("--append-system-prompt") + 1] == workers.CROW_RULES
    assert spawn.calls[0]["cwd"] == murder.brain.workspace
    assert spawn.calls[0]["env"]["CAVEMAN_DEFAULT_MODE"] == "off"
    prompt = spawn.procs[0].stdin.written.decode("utf-8")
    assert prompt.startswith("TASK\nNAME: triage\nMURDER: murder-1") and "10.2.10.12" in prompt
    assert "host_details" in prompt and "Triage the services" in prompt
    assert run.status == DONE and run.calls == 1 and run.plans == ["plan-crow1"]
    assert (run.tokens_in, run.tokens_out) == (9000, 40)          # the cap's counters
    assert run.view()["cost_usd"] == 0.0123                       # what the run says it cost
    assert run.view()["usage"] == {"input_tokens": 28300, "output_tokens": 180,
                                   "cache_read_input_tokens": 18000, "cache_creation_input_tokens": 900}
    assert run.report.startswith("REPORT\nDONE: yes")
    view = run.view()
    assert "crow-token-1" not in json.dumps(view) and "brief" not in view
    assert view["tool_names"] == ["mcp__turboharness__host_details"]
    events = [e for e in murder.brain.events if e["kind"] == "crow"]
    assert [(e["event"], e.get("tool")) for e in events] == [
        ("started", None), ("tool", "mcp__turboharness__host_details"), ("finished", None)]
    assert events[2]["plans"] == ["plan-crow1"] and events[2]["crow"] == run.id
    assert "crow-token" not in json.dumps(events)


def test_the_crows_environment_is_its_roles_not_the_brains(tmp_path):
    murder, spawn = engine(tmp_path, Proc(lines(call(1), report())), allow_third_party=True)
    murder.brain.update_config(provider="glm", base_url="https://api.z.ai/api/anthropic", token="glm-token-for-crows",
                              activate=False)
    murder.set_role("glm", "glm-5.3-flash")
    fly(murder, "m-1", [task()])
    env = spawn.calls[0]["env"]
    assert env["ANTHROPIC_BASE_URL"] == "https://api.z.ai/api/anthropic"
    assert env["ANTHROPIC_AUTH_TOKEN"] == "glm-token-for-crows" and env["CAVEMAN_DEFAULT_MODE"] == "off"
    assert murder.role()["ready"] is True and "glm-token" not in json.dumps(murder.role())
    assert murder.status()["crows"][0]["status"] == DONE


def test_each_crow_gets_its_own_mcp_config_with_its_own_token(tmp_path, monkeypatch):
    monkeypatch.setenv("TH_MCP_TOKEN", "shared-token")
    murder, spawn = engine(tmp_path, Proc(lines(call(1), report())), Proc(lines(call(1), report())),
                           limits=CrowLimits(parallel=2))
    fly(murder, "m-1", [task("a"), task("b")], {"a": "token-a"})
    cfg = [Path(c["argv"][c["argv"].index("--mcp-config") + 1]) for c in spawn.calls]
    assert cfg[0] != cfg[1] and cfg[0].parent == murder.brain.state_dir
    server = spawn.calls[0]["mcp_cfg"]["mcpServers"]["turboharness"]
    assert server["headers"] == {"X-Old": "kept", "Authorization": "Bearer token-a"}
    other = spawn.calls[1]["mcp_cfg"]["mcpServers"]["turboharness"]
    assert other["headers"]["Authorization"] == "Bearer shared-token"    # no token of its own: the shared one
    assert not cfg[0].exists() and not cfg[1].exists()                   # per-crow token files removed after run


def test_the_tool_call_cap_ends_a_crow_and_says_so(tmp_path):
    proc = Proc(lines(*[call(n) for n in range(1, 6)], report()))
    murder, _ = engine(tmp_path, proc, limits=CrowLimits(calls=3))
    (run,) = fly(murder, "m-1", [task()])
    assert run.status == CAPPED and run.reason == "tool-call cap (3)"
    assert proc.killed and run.calls == 4 and run.plans == []


def test_the_token_cap_ends_a_crow(tmp_path):
    heavy = Proc(lines(call(1, tokens=6000, spent=500), call(2, tokens=6000, spent=500), report()))
    murder, _ = engine(tmp_path, heavy, limits=CrowLimits(tokens=10000))
    (run,) = fly(murder, "m-1", [task()])
    assert run.status == CAPPED and run.reason == "token cap (10000)" and heavy.killed


def test_the_time_cap_and_the_silence_limit_end_a_crow(tmp_path, monkeypatch):
    slow = Proc(lines(call(1)), hang=True)

    def clock():
        # The first reply uses nearly the whole budget. Let the real timeout cancel the next read.
        if slow.killed:
            return 10.0
        return 9.95 if slow.at else 0.0

    murder, _ = engine(tmp_path, slow, limits=CrowLimits(seconds=10), clock=clock)
    (run,) = fly(murder, "m-1", [task()])
    assert run.calls == 1 and run.status == CAPPED and run.reason == "time cap (10s)" and slow.killed

    monkeypatch.setattr(workers, "IDLE_SECONDS", 0.2)
    murder, _ = engine(tmp_path / "b", Proc(lines(), hang=True))
    (run,) = fly(murder, "m-1", [task()])
    assert run.status == CAPPED and run.reason == "no output for 0.2s"


def test_a_crashed_crow_is_recorded_not_lost(tmp_path):
    murder, _ = engine(tmp_path, Proc(lines(report("partial answer")), code=3))
    (run,) = fly(murder, "m-1", [task()])
    assert run.status == FAILED and run.reason == "the run ended with code 3" and run.report == "partial answer"


def test_a_task_needs_at_least_one_tool(tmp_path):
    """Nothing is left open: a crow with no tool has nothing to run, so the task itself is refused
    (422 at the seam) instead of starting a process that could only report that it has no tool."""
    murder, spawn = engine(tmp_path, Proc())
    with pytest.raises(ValueError, match="at least one tool"):
        task(tools=[])
    with pytest.raises(ValueError):
        fly(murder, "m-1", [task(tools=[])])
    assert spawn.calls == [] and murder.crows == {}


def test_one_refused_call_ends_the_crow(tmp_path):
    """A call core refused (outside the slice, or a tool the crow was not given) is the crow's last:
    the process is ended, the crow is recorded as stopped with core's sentence as the reason, and
    the report it would have written after it never counts."""
    later = report("REPORT\nDONE: yes\nFOUND: everything, honestly")
    refused_call = refused(json.dumps({"harness_status": "3 plans · 2 hosts", "error": (
        "crow crow-a1b2c3d4 (triage) refused: target '10.2.10.13' is outside its slice "
        "(10.2.10.12/32)")}))
    proc = Proc(lines(call(1), answer("plan-crow1"), call(2), refused_call, call(3), later))
    murder, spawn = engine(tmp_path, proc)
    (run,) = fly(murder, "m-1", [task()])
    assert run.status == STOPPED and proc.killed
    assert run.reason == ("stopped: core refused a call (crow crow-a1b2c3d4 (triage) refused: target "
                          "'10.2.10.13' is outside its slice (10.2.10.12/32)")
    assert run.calls == 2 and run.plans == ["plan-crow1"]      # what it made before is kept, not lost
    assert "honestly" not in run.report
    finished = [e for e in murder.brain.events if e["kind"] == "crow" and e["event"] == "finished"]
    assert finished[0]["status"] == STOPPED and finished[0]["reason"].startswith("stopped: core refused")

    # a tool the crow was not given: core's other refusal sentence, the same end
    denied = Proc(lines(call(1, "mcp__turboharness__remote_exec"), refused(json.dumps({
        "harness_status": "3 plans · 2 hosts",
        "error": "crow crow-a1b2c3d4 (triage) is not permitted to call tool 'remote_exec'"})), later))
    murder, _ = engine(tmp_path / "b", denied)
    (run,) = fly(murder, "m-2", [task()])
    assert run.status == STOPPED and "is not permitted to call tool 'remote_exec'" in run.reason
    assert "honestly" not in run.report

    # not core's: the same sentence elsewhere in a result (a listing holds whatever a host prints),
    # in a field that is not `error`, or as text that is not an answer at all: the crow goes on
    forged = [
        refused(json.dumps({"hosts": [{"name": "crow crow-a1b2c3d4 (triage) refused: x"}]})),
        refused(json.dumps({"error": "unknown depot item: crow crow-a1b2c3d4 (triage) refused: x"})),
        refused("[-] 10.2.10.13:445 crow crow-a1b2c3d4 (triage) refused: target '10.2.10.99' is outside its slice"),
    ]
    for n, item in enumerate(forged):
        talkative = Proc(lines(call(1), item, call(2), answer(), report()))
        murder, _ = engine(tmp_path / f"f{n}", talkative)
        (run,) = fly(murder, f"m-{n}", [task()])
        assert run.status == DONE and run.reason == "" and run.calls == 2, item

    # a crow writing core's sentence itself (a target's text, or its own) changes nothing
    talk = Proc(lines({"type": "assistant", "message": {"content": [{"type": "text", "text": (
        "crow crow-a1b2c3d4 (triage) refused: nothing happened, honest")}]}}, call(1), answer(), report()))
    murder, _ = engine(tmp_path / "c", talk)
    (run,) = fly(murder, "m-3", [task()])
    assert run.status == DONE and run.reason == ""


# -- a murder -----------------------------------------------------------------------------

def test_no_more_crows_run_at_once_than_the_cap_and_the_rest_wait(tmp_path):
    first, second = Proc(lines(call(1), report()), step=0.3), Proc(lines(call(1), report()))
    murder, spawn = engine(tmp_path, first, second, limits=CrowLimits(parallel=1))
    a, b = fly(murder, "m-1", [task("a"), task("b")])
    assert len(spawn.calls) == 2 and (a.status, b.status) == (DONE, DONE)
    assert a.finished <= b.started                       # b started when a ended
    assert murder.status()["active"] == 0 and murder.status()["ended"] == 2
    assert murder.status("m-1")["murders"] == ["m-1"] and murder.status("other")["crows"] == []


def test_stop_ends_running_and_queued_crows_of_one_murder_only(tmp_path):
    hanging = Proc(lines(call(1)), hang=True)
    murder, _ = engine(tmp_path, hanging, hanging, hanging, limits=CrowLimits(parallel=1))

    async def scenario():
        a, b = murder.dispatch("m-1", [task("a"), task("b")])
        c, = murder.dispatch("m-2", [task("c")])
        await asyncio.sleep(0)
        assert (murder.status()["active"], murder.status()["queued"]) == (1, 2)
        assert await murder.stop("m-1") == 2
        assert (a.status, a.reason) == (STOPPED, "stopped") and (b.status, b.reason) == (STOPPED, "stopped")
        # c waited behind a and b; with them stopped it started, and nothing else was touched
        await asyncio.sleep(0)
        assert c.status == RUNNING
        assert await murder.stop() == 1
        assert c.status == STOPPED
        assert await murder.stop() == 0
    asyncio.run(scenario())


def test_the_events_reach_the_brains_stream_for_the_console(tmp_path):
    murder, _ = engine(tmp_path, Proc(lines({"type": "assistant", "message": {"content": [
        {"type": "text", "text": "Looking at the host."}]}}, report())))
    fly(murder, "m-1", [task()])
    crow_events = [e for e in murder.brain.events if e["kind"] == "crow"]
    assert [(e["event"], e["name"]) for e in crow_events] == [("started", "triage"), ("finished", "triage")]
    assert crow_events[1]["report"].startswith("REPORT") and crow_events[1]["status"] == DONE
    # with harness calls, one event per call, between the two: the Console's per-crow log
    murder, _ = engine(tmp_path / "b", Proc(lines(call(1), answer("plan-crow1"), call(2), report())))
    fly(murder, "m-2", [task()])
    crows = [e for e in murder.brain.events if e["kind"] == "crow"]
    assert [(e["event"], e.get("tool"), e.get("call")) for e in crows] == [
        ("started", None, None), ("tool", "mcp__turboharness__host_details", 1),
        ("tool", "mcp__turboharness__host_details", 2), ("finished", None, None)]
    assert {e["crow"] for e in crows} == {crows[0]["crow"]} and crows[0]["murder"] == "m-2"


# -- what a task may be --------------------------------------------------------------------

def test_what_a_task_refuses():
    task()
    for bad in ({"name": "Triage Team"}, {"name": "x" * 41}, {"brief": ""}, {"addresses": ["winterfell"]},
                {"addresses": ["10.2.10.12/33"]}, {"tools": ["Bash"]}, {"tools": ["mcp__x y"]},
                {"addresses": [], "tools": []}, {"tools": ["host_details", "murder_dispatch"]},
                # host bits: "10.2.10.12/24" would be the whole /24, which nobody asked for
                {"addresses": ["10.2.10.12", "10.2.10.12/24"]},
                # never a crow's, whatever the task says
                {"tools": ["loot_get"]}, {"tools": ["coverage", "loot_add_from_evidence"]},
                {"tools": ["finding_retest"]}):
        with pytest.raises(ValueError):
            task(**bad)
    with pytest.raises(ValueError, match="no host bits"):
        task(addresses=["10.2.10.12/24"])
    with pytest.raises(ValueError, match="never their secret"):
        task(tools=["loot_get"])
    wide = task(addresses=["10.2.10.12", "10.2.10.0/24", "10.2.10.12"])
    assert wide.addresses == ["10.2.10.0/24", "10.2.10.12/32"]
    assert task(name="Triage-Team").name == "triage-team" and task(tools=["coverage", "coverage"]).tools == ["coverage"]
    assert task(addresses=[]).addresses == []          # not pinned to any address: core says what it may then do


# -- the seam ------------------------------------------------------------------------------

def test_the_seam_does_what_its_contract_says(tmp_path):
    murder, _ = engine(tmp_path, Proc(lines(call(1), report())))
    app = FastAPI()
    workers.mount(app, murder)
    with TestClient(app) as c:              # kept open: the crows run on the app's own loop
        role = c.get("/murder/role").json()
        assert set(role) == {"provider", "label", "model", "model_state", "model_verified", "model_reason", "runtime", "cost_known", "local", "local_verified", "thinking", "effort", "limits", "ready", "why", "active", "queued"}
        assert c.post("/murder/role", json={"provider": "nope"}).status_code == 422
        assert c.post("/murder/role", json={"provider": "glm", "model": "glm-4.7"}).status_code == 422  # not opted in
        assert c.post("/murder/role", json={"provider": "anthropic", "model": "sonnet"}).json()["model"] == "sonnet"
        murder.brain.allow_third_party = True         # the brain opts in: no token is saved yet
        murder.set_role("glm", "glm-4.7")
        assert c.post("/murder/role", json={"provider": "glm", "model": ""}).status_code == 422  # needs a model
        refused = c.post("/murder", json={"tasks": [TASK]})
        assert refused.status_code == 409 and "crows cannot run" in refused.json()["detail"]
        murder.set_role("anthropic", "sonnet")
        stray = c.post("/murder", json={"murder_id": "m-9", "tasks": [TASK], "tokens": {"triage": "t1", "ghost": "t2"}})
        assert stray.status_code == 422 and "ghost" in stray.json()["detail"]
        named = c.post("/murder", json={"murder_id": "m-8", "tasks": [TASK], "crow_ids": {"triage": "crow-core-1"}})
        assert named.status_code == 200 and named.json()["crows"][0]["id"] == "crow-core-1"
        for bad_ids, why in (({"triage": "Crow 1"}, "at most 48"), ({"ghost": "crow-9"}, "not in this murder"),
                             ({"triage": "crow-core-1"}, "already used")):
            refused_ids = c.post("/murder", json={"tasks": [TASK, {**TASK, "name": "second"}],
                                                "crow_ids": {**bad_ids, "second": "crow-core-2"}})
            assert refused_ids.status_code in (409, 422) and why in refused_ids.json()["detail"], bad_ids
        twice = c.post("/murder", json={"tasks": [TASK, {**TASK, "name": "second"}],
                                         "crow_ids": {"triage": "crow-a", "second": "crow-a"}})
        assert twice.status_code == 422 and "same id" in twice.json()["detail"]
        state = c.get("/murder", params={"murder_id": "m-8"}).json()
        for _ in range(200):
            state = c.get("/murder", params={"murder_id": "m-8"}).json()
            if state["active"] == 0:
                break
            time.sleep(0.05)
        assert state["crows"][0]["id"] == "crow-core-1" and state["crows"][0]["cost_usd"] == 0.0123
        started = c.post("/murder", json={"murder_id": "m-9", "tasks": [TASK], "tokens": {"triage": "t1"}})
        assert started.status_code == 200 and started.json()["murder_id"] == "m-9"
        assert started.json()["crows"][0]["status"] in (RUNNING, QUEUED) and "t1" not in started.text
        assert c.post("/murder", json={"tasks": []}).status_code == 422
        state = {}
        for _ in range(200):                 # the crow ends on the app's loop; poll for it
            state = c.get("/murder", params={"murder_id": "m-9"}).json()
            if state["active"] == 0:
                break
            time.sleep(0.05)
        assert (state["active"], state["ended"], state["crows"][0]["status"]) == (0, 1, DONE)
        assert "t1" not in json.dumps(state)
        assert c.post("/murder/stop", json={}).json() == {"stopped": 0}


def test_the_assistant_service_mounts_the_murder(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    app = assistant.create_assistant_app(brain=Brain(workspace=workspace, state_dir=tmp_path / "state",
                                                     claude="claude"), core="")
    with TestClient(app) as c:
        assert c.get("/murder/role").status_code == 200 and c.get("/state").json()["crows"] == {"active": 0, "queued": 0}
        routes = {r.path for r in app.routes}
        assert {"/murder", "/murder/role", "/murder/stop"} <= routes


def test_a_real_process_plays_the_crow(tmp_path):
    """The fake Claude Code script as a real child process, told nothing but the task."""
    class ForReal(Murder):
        def command(self, run):
            return [sys.executable, FAKE, *super().command(run)[1:]]

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / ".mcp.json").write_text(json.dumps({"mcpServers": {"turboharness": {
        "type": "http", "url": "http://127.0.0.1:8787/mcp"}}}), encoding="utf-8")
    real = ForReal(Brain(workspace=workspace, state_dir=tmp_path / "state", claude="claude"))
    real.set_role("anthropic", "sonnet")
    (run,) = fly(real, "m-real", [task()])
    assert run.status == DONE and run.calls == 2 and run.plans == ["plan-crow1"]
    assert run.report.startswith("REPORT\nDONE: yes\nPLANS: plan-crow1")
    assert run.reason == "" and run.started and run.finished


def test_crow_thinking_switch_persists_and_applies_to_local_augur_only(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    state = tmp_path / "state"
    brain = Brain(workspace=workspace, state_dir=state, claude="claude")
    brain.allow_third_party = True
    brain.update_config(provider="custom_openai", base_url="http://10.213.251.4:11434/v1", activate=False)
    brain.update_config(provider="openai", base_url="https://api.openai.com/v1", token="sk-test", activate=False)

    murder = Murder(brain)
    assert murder.thinking is True
    assert murder.role()["thinking"] is True
    assert murder._augur_extra_body() == {}

    updated = murder.set_role("custom_openai", "qwen3:4b", thinking=False)
    assert updated["thinking"] is False
    assert murder._augur_extra_body() == {"reasoning_effort": "none"}

    # Local AUGUR provider receives reasoning_effort="none"; hosted OpenAI never does.
    local_spec = brain.augur_spec_for("custom_openai", "qwen3:4b", extra_body=murder._augur_extra_body())
    assert local_spec.extra_body == {"reasoning_effort": "none"}
    hosted_spec = brain.augur_spec_for("openai", "gpt-4.1-mini", extra_body=murder._augur_extra_body())
    assert hosted_spec.extra_body == {}

    # Omitting thinking preserves the saved preference across model changes and reloads.
    murder.set_role("custom_openai", "qwen2.5:7b")
    reloaded = Murder(brain)
    assert reloaded.thinking is False
    assert reloaded.model == "qwen2.5:7b"

    # HTTP seam forwards thinking cleanly.
    app = assistant.create_assistant_app(brain=brain, core="")
    with TestClient(app) as c:
        assert c.get("/murder/role").json()["thinking"] is False
        res = c.post("/murder/role", json={"provider": "custom_openai", "model": "qwen3:4b", "thinking": True})
        assert res.status_code == 200
        assert res.json()["thinking"] is True
        res2 = c.post("/murder/role", json={"provider": "custom_openai", "model": "qwen3:4b", "thinking": False})
        assert res2.status_code == 200
        assert res2.json()["thinking"] is False


def test_augur_crow_system_prompt_strips_tool_manual_and_keeps_rules(tmp_path):
    repo_claude_md = Path(__file__).resolve().parents[2] / "operator" / "CLAUDE.md"
    full_text = repo_claude_md.read_text(encoding="utf-8")

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "CLAUDE.md").write_text(full_text, encoding="utf-8")

    murder = Murder(Brain(workspace=workspace, state_dir=tmp_path / "state", claude="claude"))
    prompt = murder._augur_system_prompt()

    # Governance rules and crow rules stay; the ~20 KB Raven tool manual is stripped.
    assert "## How work happens here" in prompt
    assert "<<data:ID>>" in prompt
    assert "You are a crow:" in prompt
    assert "## Useful tools" not in prompt
    assert "### Active Directory tools" not in prompt
    assert "### Campaign execution rules" not in prompt
    assert len(prompt) < len(full_text) * 0.5

    # A workspace CLAUDE.md without a `## Useful tools` heading is preserved whole.
    assert workers.extract_workspace_rules("# Custom\n\nRule 1.\n") == "# Custom\n\nRule 1."


def test_per_role_effort_persists_and_wires_to_cli_codex_and_local_augur(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    state = tmp_path / "state"
    brain = Brain(workspace=workspace, state_dir=state, claude="claude")
    brain.allow_third_party = True
    brain.update_config(provider="custom_openai", base_url="http://10.213.251.4:11434/v1", activate=False)

    # Raven default effort is empty -> no --effort flag
    assert brain.effort == ""
    assert "--effort" not in brain.command()
    assert not any("model_reasoning_effort" in a for a in brain.codex_command())

    # Raven effort validates, persists across reload, and wires into Claude CLI & Codex CLI
    brain.set_model("anthropic", "opus", effort="max")
    assert brain.effort == "max"
    assert ["--effort", "max"] == brain.command()[brain.command().index("--effort"):brain.command().index("--effort") + 2]
    assert 'model_reasoning_effort="xhigh"' in brain.codex_command()
    reloaded_brain = Brain(workspace=workspace, state_dir=state, claude="claude")
    assert reloaded_brain.effort == "max"

    with pytest.raises(assistant.ModelError):
        brain.set_model("anthropic", "opus", effort="turbo")

    # Crow effort is independent of Raven's effort
    murder = Murder(reloaded_brain)
    assert murder.effort == ""
    assert "--effort" not in murder.command(workers.CrowRun(task(), "m1"))

    murder.set_role("anthropic", "sonnet", effort="low")
    argv = murder.command(workers.CrowRun(task(), "m1"))
    assert argv[argv.index("--effort"):argv.index("--effort") + 2] == ["--effort", "low"]
    assert murder._augur_extra_body() == {"reasoning_effort": "low"}

    # thinking=False still takes precedence over effort for local AUGUR crows
    murder.set_role("custom_openai", "qwen3:4b", thinking=False)
    assert murder.effort == "low"
    assert murder._augur_extra_body() == {"reasoning_effort": "none"}

    reloaded_murder = Murder(reloaded_brain)
    assert reloaded_murder.effort == "low"
    assert reloaded_murder.thinking is False


# -- the process itself: started, read and ended by the shared CLI code ----------------------------
# Nothing below starts a process, waits on a clock or reads a credential: asyncio's spawn and the
# group signal are replaced, the pipes are asyncio's own readers fed by the test, and the only
# timers are the limits under test, set to a hundredth of a second.

class Child:
    """A CLI as asyncio hands it over: real pipe readers, a process id, and a record of how it was
    ended. A `stubborn` one has a child of its own: its leader exits on SIGTERM, and the group --
    and with it the pipes -- lasts until SIGKILL."""

    def __init__(self, pid: int, limit: int, stubborn: bool = False) -> None:
        self.pid, self.stubborn = pid, stubborn
        self.returncode: int | None = None
        self.stdin = Stdin()
        self.stdout, self.stderr = asyncio.StreamReader(limit=limit), asyncio.StreamReader(limit=limit)
        self.exited = asyncio.Event()
        self.alive = True            # whether anything of its process group is left
        self.signals: list = []

    def say(self, data: bytes, pieces: int = 0) -> None:
        """Write to its output: at once, or `pieces` bytes at a time over as many turns of the loop."""
        if not pieces:
            return self.stdout.feed_data(data)
        loop = asyncio.get_running_loop()
        for at in range(0, len(data), pieces):
            loop.call_soon(self.stdout.feed_data, data[at:at + pieces])

    def _gone(self) -> None:
        self.alive = False
        self.stdout.feed_eof()
        self.stderr.feed_eof()

    def exit(self, code: int = 0) -> None:
        self.returncode = code
        self.exited.set()
        self._gone()

    async def wait(self) -> int:
        await self.exited.wait()
        return self.returncode

    def signalled(self, sig: int) -> None:
        if not self.alive:
            raise ProcessLookupError
        if sig == 0:
            return
        self.signals.append(sig)
        if self.returncode is None:
            self.returncode = -sig
            self.exited.set()
        if not self.stubborn or sig == signal.SIGKILL:
            self._gone()

    def terminate(self) -> None:     # where there are no process groups
        self.signals.append("terminate")
        self.exit(-15)

    def kill(self) -> None:
        self.signals.append("kill")
        self.exit(-9)


class Cli:
    """Every process asked for is a Child, and a signal to a group reaches the Child with that id."""

    def __init__(self, monkeypatch, script=None, *, groups: bool = True, stubborn: bool = False,
                 hold: bool = False) -> None:
        self.script, self.stubborn = script, stubborn
        self.children: list[Child] = []
        self.calls: list[dict] = []
        self.hold = hold
        monkeypatch.setattr(asyncio, "create_subprocess_exec", self.spawn)
        monkeypatch.setattr("turboharness.codex_cli._POSIX_GROUPS", groups)
        monkeypatch.setattr("turboharness.codex_cli.CLI_STOP_GRACE", 0.01)
        monkeypatch.setattr(signal, "SIGKILL", 9, raising=False)
        monkeypatch.setattr(os, "killpg", self.killpg, raising=False)

    async def spawn(self, *argv, **kwargs):
        self.calls.append({"argv": list(argv), **kwargs})
        if self.hold:
            self.spawning, self.release = getattr(self, "spawning", asyncio.Event()), getattr(self, "release", asyncio.Event())
            self.spawning.set()
            await self.release.wait()
        child = Child(4100 + len(self.children), kwargs["limit"], self.stubborn)
        self.children.append(child)
        if self.script:
            self.script(child)
        return child

    def killpg(self, pid: int, sig: int) -> None:
        next(c for c in self.children if c.pid == pid).signalled(sig)


def flock(tmp_path, **kw) -> Murder:
    """A murder whose crows are started by the shared CLI code (no spawner handed in)."""
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    (workspace / ".mcp.json").write_text(json.dumps({"mcpServers": {"turboharness": {
        "type": "http", "url": "http://127.0.0.1:8787/mcp"}}}), encoding="utf-8")
    limits, clock = kw.pop("limits", None), kw.pop("clock", None)
    murder = Murder(Brain(workspace=workspace, state_dir=tmp_path / "state", claude="claude", **kw), clock=clock)
    if limits is not None:
        murder.limits = limits
    return murder


def play(scenario):
    """Run a scenario to its end, or fail: a crow that is never reaped must not hang the suite."""
    async def bounded():
        result = await asyncio.wait_for(scenario(), 10)
        left = [t for t in asyncio.all_tasks() if t is not asyncio.current_task() and not t.done()]
        assert left == [], f"tasks still running after the crows ended: {left}"
        return result
    return asyncio.run(bounded())


async def until(holds) -> None:
    for _ in range(2000):
        if holds():
            return
        await asyncio.sleep(0)
    raise AssertionError("the condition never held")


def at_the_end(murder: Murder, cli: Cli) -> list[bool]:
    """Whether anything was left of a crow's process group at the moment that crow was reported
    finished: one entry per crow that had a process."""
    seen: list[bool] = []
    real = murder._emit

    def emit(run, event, **extra):
        if event == "finished" and run.proc is not None:
            seen.append(run.proc.alive)
        real(run, event, **extra)

    murder._emit = emit
    return seen


def ndjson(*events) -> bytes:
    return b"".join(json.dumps(e, ensure_ascii=False).encode("utf-8") + b"\n" for e in events)


def test_a_crows_output_is_read_whole_however_it_is_cut_and_junk_is_skipped(tmp_path, monkeypatch):
    written = (
        ndjson(call(1))
        + b"this line is not JSON\n" + b"[1, 2, 3]\n" + b'{"type": "assistant", "message": \n' + b"\n" + b"\xff\xfe\n"
        + ndjson(answer("plan-crow7"))
        # the last record has no line end, and a character of two bytes in it
        + json.dumps(report("REPORT\nDONE: yes\nFOUND: caf\u00e9 share"), ensure_ascii=False).encode("utf-8")
    )

    def script(child: Child) -> None:
        child.say(written, pieces=7)          # no read ends where a record does
        asyncio.get_running_loop().call_soon(child.exit, 0)

    cli = Cli(monkeypatch, script)
    murder = flock(tmp_path)
    alive = at_the_end(murder, cli)

    async def scenario():
        runs = murder.dispatch("m-1", [task()], tokens={"triage": "crow-token"})
        await settled(murder)
        return runs

    (run,) = play(scenario)
    assert (run.status, run.reason, run.calls, run.plans) == (DONE, "", 1, ["plan-crow7"])
    assert run.report == "REPORT\nDONE: yes\nFOUND: caf\u00e9 share"
    (child,), (started,) = cli.children, cli.calls
    # its own process group, a line as long as a tool answer can be, and the task on its input
    assert started["start_new_session"] is True and started["limit"] == LINE_LIMIT
    assert started["cwd"] == murder.brain.workspace and started["argv"][:2] == ["claude", "-p"]
    assert child.stdin.written.decode() == murder.prompt(run) and child.stdin.closed
    assert child.signals == [] and alive == [False]   # it ended by itself, and was gone when reported


def test_a_codex_crow_is_read_the_same_way(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex-home"))
    records = [
        {"type": "thread.started", "thread_id": "thr-1"},
        {"type": "item.started", "item": {"id": "c1", "type": "mcp_tool_call", "server": "turboharness",
                                          "tool": "host_details", "arguments": {"address": ADDRESS}}},
        {"type": "item.completed", "item": {"id": "c1", "type": "mcp_tool_call", "server": "turboharness",
                                            "tool": "host_details",
                                            "result": {"content": [{"type": "text", "text": json.dumps({"plan_id": "plan-crow9"})}]}}},
        {"type": "item.completed", "item": {"id": "m1", "type": "agent_message", "text": "REPORT\nDONE: yes"}},
        {"type": "turn.completed", "usage": {"input_tokens": 50, "cached_input_tokens": 10, "output_tokens": 20}},
    ]

    def script(child: Child) -> None:
        child.say(ndjson(records[0]) + b"not a record\n" + ndjson(*records[1:]), pieces=11)
        asyncio.get_running_loop().call_soon(child.exit, 0)

    cli = Cli(monkeypatch, script)
    murder = flock(tmp_path, allow_third_party=True)
    murder.set_role("codex", "gpt-5.4")

    async def scenario():
        runs = murder.dispatch("m-1", [task()], tokens={"triage": "crow-lease"})
        await settled(murder)
        return runs

    (run,) = play(scenario)
    assert (run.status, run.calls, run.plans, run.runtime) == (DONE, 1, ["plan-crow9"], "codex_cli")
    (child,), (started,) = cli.children, cli.calls
    assert "--ephemeral" in started["argv"] and started["env"][CODEX_BEARER_ENV] == "crow-lease"
    assert started["start_new_session"] is True and started["limit"] == LINE_LIMIT
    assert child.stdin.written.decode() == f"{workers.CROW_RULES.strip()}\n\n{murder.prompt(run)}"
    assert not child.alive and child.signals == []


def test_a_record_longer_than_a_line_may_be_fails_the_crow_and_ends_its_process(tmp_path, monkeypatch):
    monkeypatch.setattr(workers, "LINE_LIMIT", 4096)
    cli = Cli(monkeypatch, lambda child: child.say(ndjson(call(1)) + b'{"type": "user", "pad": "' + b"x" * 20000))
    murder = flock(tmp_path)
    alive = at_the_end(murder, cli)

    async def scenario():
        runs = murder.dispatch("m-1", [task()])
        await settled(murder)
        return runs

    (run,) = play(scenario)
    assert run.status == FAILED and run.reason == "ValueError: CLI JSON record exceeds the stream size limit"
    assert run.calls == 1 and cli.children[0].signals == [signal.SIGTERM] and alive == [False]


def test_what_a_cli_says_on_its_error_output_is_read_and_its_end_kept(tmp_path, monkeypatch):
    def script(child: Child) -> None:
        # more than any pipe holds: unread, a real CLI would stop here with its pipe full
        child.stderr.feed_data(b"debug: retrying\n" * 40000 + b"\x1b[31merror:\x1b[0m not signed in\n")
        asyncio.get_running_loop().call_soon(child.exit, 3)

    cli = Cli(monkeypatch, script)
    murder = flock(tmp_path)

    async def scenario():
        runs = murder.dispatch("m-1", [task()])
        await settled(murder)
        return runs

    (run,) = play(scenario)
    assert run.status == FAILED and run.reason.startswith("the run ended with code 3: ")
    assert run.reason.endswith("debug: retrying error: not signed in") and "\x1b" not in run.reason
    assert len(run.reason) <= len("the run ended with code 3: ") + 200
    assert not cli.children[0].alive


@pytest.mark.parametrize("stubborn", [False, True])
@pytest.mark.parametrize("cap", ["calls", "tokens", "seconds", "refused"])
def test_a_cap_ends_the_whole_process_group_before_the_crow_is_reported(tmp_path, monkeypatch, cap, stubborn):
    said = {
        "calls": ndjson(call(1, tokens=10), answer(), call(2, tokens=10)),
        "tokens": ndjson(call(1, tokens=6000, spent=500)),
        "seconds": ndjson(call(1, tokens=10)),
        "refused": ndjson(call(1, tokens=10), refused(json.dumps(
            {"error": "crow crow-1 (triage) refused: 10.9.9.9 is outside the addresses this task was given"}))),
    }[cap]
    cli = Cli(monkeypatch, lambda child: child.say(said), stubborn=stubborn)   # it says that, and stays
    limits = {"calls": CrowLimits(calls=1), "tokens": CrowLimits(tokens=1000), "seconds": CrowLimits(seconds=10),
              "refused": CrowLimits()}[cap]
    # for the time cap: the clock jumps once the process is there, past the limit
    murder = flock(tmp_path, limits=limits,
                   clock=(lambda: 50.0 if cli.children else 0.0) if cap == "seconds" else None)
    alive = at_the_end(murder, cli)

    async def scenario():
        runs = murder.dispatch("m-1", [task()])
        await settled(murder)
        return runs

    (run,) = play(scenario)
    expected = {"calls": (CAPPED, "tool-call cap (1)"), "tokens": (CAPPED, "token cap (1000)"),
                "seconds": (CAPPED, "time cap (10s)")}.get(cap)
    if expected:
        assert (run.status, run.reason) == expected
    else:
        assert run.status == STOPPED and "refused" in run.reason
    (child,) = cli.children
    assert child.signals == ([signal.SIGTERM, signal.SIGKILL] if stubborn else [signal.SIGTERM])
    assert alive == [False] and child.exited.is_set() and murder.status()["active"] == 0


def test_a_silent_crow_is_ended_with_its_process_group(tmp_path, monkeypatch):
    monkeypatch.setattr(workers, "IDLE_SECONDS", 0.01)
    cli = Cli(monkeypatch, lambda child: child.say(ndjson(call(1))), stubborn=True)   # one call, then nothing
    murder = flock(tmp_path)
    alive = at_the_end(murder, cli)

    async def scenario():
        runs = murder.dispatch("m-1", [task()])
        await settled(murder)
        return runs

    (run,) = play(scenario)
    assert (run.status, run.reason, run.calls) == (CAPPED, "no output for 0.01s", 1)
    assert cli.children[0].signals == [signal.SIGTERM, signal.SIGKILL] and alive == [False]


def test_a_cli_that_closes_its_output_and_stays_is_still_ended(tmp_path, monkeypatch):
    monkeypatch.setattr(workers, "EXIT_SECONDS", 0.01)

    def script(child: Child) -> None:
        child.say(ndjson(call(1), answer(), report()))
        child.stdout.feed_eof()                # the answer is whole; the process does not go

    cli = Cli(monkeypatch, script)
    murder = flock(tmp_path)
    alive = at_the_end(murder, cli)

    async def scenario():
        runs = murder.dispatch("m-1", [task()])
        await settled(murder)
        return runs

    (run,) = play(scenario)
    assert (run.status, run.report) == (DONE, REPORT)
    assert cli.children[0].signals == [signal.SIGTERM] and alive == [False]


def test_where_there_are_no_process_groups_the_process_is_terminated(tmp_path, monkeypatch):
    cli = Cli(monkeypatch, lambda child: child.say(ndjson(call(1), answer(), call(2))), groups=False)
    murder = flock(tmp_path, limits=CrowLimits(calls=1))

    async def scenario():
        runs = murder.dispatch("m-1", [task()])
        await settled(murder)
        return runs

    (run,) = play(scenario)
    assert (run.status, run.reason) == (CAPPED, "tool-call cap (1)")
    assert cli.calls[0]["start_new_session"] is False and cli.children[0].signals == ["terminate"]


def test_stopping_many_crows_at_once_ends_every_process_and_starts_none(tmp_path, monkeypatch):
    cli = Cli(monkeypatch, lambda child: child.say(ndjson(call(1))))
    murder = flock(tmp_path, limits=CrowLimits(parallel=3))
    alive = at_the_end(murder, cli)

    async def scenario():
        runs = murder.dispatch("m-1", [task(name) for name in ("a", "b", "c", "d", "e")])
        other, = murder.dispatch("m-2", [task("f")])
        await until(lambda: [r.calls for r in runs[:3]] == [1, 1, 1])
        assert [r.status for r in runs] == [RUNNING] * 3 + [QUEUED] * 2 and len(cli.children) == 3
        assert await murder.stop("m-1") == 5
        assert [(r.status, r.reason) for r in runs] == [(STOPPED, "stopped")] * 5
        assert [c.signals for c in cli.children[:3]] == [[signal.SIGTERM]] * 3
        # the two that waited were never started; the other murder's crow took a freed place
        await until(lambda: other.calls == 1)
        assert len(cli.children) == 4 and other.status == RUNNING
        assert await murder.stop() == 1 and await murder.stop() == 0
        return runs + [other]

    runs = play(scenario)
    assert all(not child.alive for child in cli.children) and murder.status()["active"] == 0
    assert alive == [False] * 4              # each was gone when its crow was reported stopped
    assert [r.status for r in runs] == [STOPPED] * 6


def test_a_stop_that_arrives_while_the_process_is_being_started_still_ends_it(tmp_path, monkeypatch):
    cli = Cli(monkeypatch, hold=True)
    murder = flock(tmp_path)

    async def scenario():
        (run,) = murder.dispatch("m-1", [task()])
        await until(lambda: getattr(cli, "spawning", None) is not None and cli.spawning.is_set())
        assert cli.children == [] and run.proc is None      # asked for, not yet handed over
        stopping = asyncio.create_task(murder.stop())
        for _ in range(5):
            await asyncio.sleep(0)
        assert not stopping.done()                           # the stop waits for what it must end
        cli.release.set()
        assert await stopping == 1
        return run

    run = play(scenario)
    assert (run.status, run.reason) == (STOPPED, "stopped")
    assert cli.children[0].signals == [signal.SIGTERM] and not cli.children[0].alive


def test_a_crow_stopped_before_its_first_step_is_recorded_and_frees_its_place(tmp_path, monkeypatch):
    def script(child: Child) -> None:
        child.say(ndjson(call(1), answer(), report()))
        asyncio.get_running_loop().call_soon(child.exit, 0)

    cli = Cli(monkeypatch, script)
    murder = flock(tmp_path, limits=CrowLimits(parallel=1))

    async def scenario():
        (first,) = murder.dispatch("m-1", [task("a")])
        assert await murder.stop() == 1                      # in the same turn of the loop: it never ran
        assert (first.status, first.reason, bool(first.finished)) == (STOPPED, "stopped", True)
        assert cli.children == [] and murder.status()["active"] == 0
        (second,) = murder.dispatch("m-2", [task("b")])      # the one place under the cap is free
        await settled(murder)
        return first, second

    first, second = play(scenario)
    assert second.status == DONE and len(cli.children) == 1
    finished = [e for e in murder.brain.events if e.get("kind") == "crow" and e["event"] == "finished"]
    assert [(e["crow"], e["status"]) for e in finished] == [(first.id, STOPPED), (second.id, DONE)]
