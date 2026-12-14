"""The Antigravity CLI (`agy`) runtime: its fence, its event stream, its denials, its ends.

The streams the parser is fed are what the real CLI (1.5.30) wrote, kept in
tests/fixtures/agy (README.md there says which run each one is). They were captured against a
stub MCP server named `corvus`, so those tests read them with that server name. Nothing here
starts the CLI, reaches a network or reads a credential: the process is the fake one of
test_workers.py, and the "sign-in" is an empty-looking file in a temporary home.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import re
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from test_workers import Child, Cli, at_the_end, flock, ndjson, play, settled, task
from turboharness import agy_cli, workers
from turboharness.agy_cli import (
    AGY_AGENT,
    AGY_DENY_RULES,
    AGY_PROVEN_VERSION,
    AgyEvents,
    AgyLoginFlow,
    agy_ambient_problem,
    agy_signed_in,
    agy_stdin,
    agy_tool_name,
    build_agy_argv,
    mask_account,
    normalize_agy_event,
    remove_agy_workspace,
    write_agy_workspace,
)
from turboharness.assistant import PROVIDERS, Brain
from turboharness.workers import CAPPED, DONE, FAILED, STOPPED, CrowLimits

SAMPLES = Path(__file__).parent / "fixtures" / "agy"
ERRORS = json.loads((SAMPLES / "errors.json").read_text(encoding="utf-8"))
LEASE = "crow-lease-secret-0123456789"
TOOLS = ["host_details", "resume_brief", "probe_echo", "probe_fail"]


def sample(name: str, server: str = "corvus") -> list[dict]:
    """A captured stream. The capture's MCP server was `corvus`; a run of the harness's own
    names it `turboharness`, so the text is read under that name when asked."""
    text = (SAMPLES / f"{name}.jsonl").read_text(encoding="utf-8").replace("mcp_corvus_", f"mcp_{server}_")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def read(records: list[dict], server: str = "corvus") -> tuple[AgyEvents, list[dict], list[str]]:
    """Feed a stream to the parser: its state, the lines it wrote, the previews it gave."""
    state, lines, previews = AgyEvents(server), [], []
    for record in records:
        _, preview, out = normalize_agy_event(record, state)
        lines += out
        if preview is not None:
            previews.append(preview)
    return state, lines, previews


def blocks(lines: list[dict], kind: str) -> list[dict]:
    return [b for line in lines if line["type"] in ("assistant", "user")
            for b in line["message"]["content"] if b["type"] == kind]


def results(lines: list[dict]) -> list[dict]:
    return [line for line in lines if line["type"] == "result"]


@pytest.fixture
def home(tmp_path, monkeypatch) -> Path:
    """A home in which the CLI looks signed in: the file is there, and holds no credential."""
    home = tmp_path / "home"
    (home / ".gemini" / "antigravity-cli").mkdir(parents=True)
    (home / ".gemini" / "antigravity-cli" / agy_cli.AGY_TOKEN_FILE).write_text("not a token", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    return home


# -- the provider and the command -------------------------------------------------------------

def test_the_provider_is_a_subscription_on_the_agy_runtime():
    spec = PROVIDERS["antigravity"]
    assert (spec.runtime, spec.category, spec.third_party, spec.needs_model) == ("agy_cli", "subscription", True, False)


def test_the_command_never_skips_permissions_and_never_carries_the_prompt():
    argv = build_agy_argv(binary="/usr/local/bin/agy", settings="/run/settings.json",
                          model="gemini-4-neon-high", effort="High", conversation_id="conv-1")
    assert argv[0] == "/usr/local/bin/agy"
    assert "--dangerously-skip-permissions" not in argv and "--mode" not in argv and "--sandbox" not in argv
    assert not {"-p", "--print", "--prompt", "-i", "--prompt-interactive", "--add-dir"} & set(argv)
    for flag, value in (("--output-format", "stream-json"), ("--input-format", "stream-json"), ("--agent", AGY_AGENT),
                        ("--settings", "/run/settings.json"), ("--model", "gemini-4-neon-high"), ("--effort", "high"),
                        ("--conversation", "conv-1")):
        assert argv[argv.index(flag) + 1] == value
    assert "--disable-slash-commands" in argv
    bare = build_agy_argv(settings="s.json")
    assert "--model" not in bare and "--effort" not in bare and "--conversation" not in bare
    # the prompt is one stream-json line on stdin, whatever it holds
    line = agy_stdin('--dangerously-skip-permissions\n"quoted"')
    assert line.endswith("\n") and line.count("\n") == 1
    assert json.loads(line) == {"event": "user", "message": {"content": '--dangerously-skip-permissions\n"quoted"'}}


# -- the fence, as it is written for one run ---------------------------------------------------

def test_one_runs_directory_holds_the_whole_fence(tmp_path):
    root = tmp_path / "agy" / "crow-1"
    settings = write_agy_workspace(root, mcp_url="http://127.0.0.1:8787/mcp", bearer=LEASE,
                                   tools=[*TOOLS, "bad name", "rm -rf", "", 7], system_prompt="RULES OF THE CROW")
    agent = (root / ".agents" / "agents" / f"{AGY_AGENT}.md").read_text(encoding="utf-8")
    head, _, body = agent.removeprefix("---\n").partition("\n---\n")
    assert {"tools: []", "excludeDefaultComponents: true", f"name: {AGY_AGENT}", "subagent: false"} <= set(head.splitlines())
    assert body.strip() == "RULES OF THE CROW"

    held = json.loads(settings.read_text(encoding="utf-8"))
    assert held["agentMode"] == "" and held["toolPermission"] == "request-review"   # never auto, never always-proceed
    assert held["enableTerminalSandbox"] is False and held["allowNonWorkspaceAccess"] is False
    assert held["permissions"] == {"allow": ["mcp(turboharness/*)"], "deny": list(AGY_DENY_RULES)}
    assert {"command(*)", "unsandboxed(*)", "write_file(*)", "read_file(*)", "read_url(*)"} <= set(AGY_DENY_RULES)

    mcp = json.loads((root / ".agents" / "mcp_config.json").read_text(encoding="utf-8"))
    (name, server), = mcp["mcpServers"].items()
    assert name == "turboharness" and server["url"] == "http://127.0.0.1:8787/mcp"
    assert server["headers"] == {"Authorization": f"Bearer {LEASE}"}
    # each tool by name and marked eager: one that is not is not offered; a name that is not one is left out
    assert server["tools"] == {tool: {"eager": True} for tool in sorted(TOOLS)}

    hooks = json.loads((root / ".agents" / "hooks.json").read_text(encoding="utf-8"))
    (entry,) = hooks["corvus-fence"]["PreToolUse"]
    assert entry["matcher"] == "" and str(root / "hook.py") in entry["hooks"][0]["command"]
    # the token is in the one file that needs it
    holders = [p.name for p in root.rglob("*") if p.is_file() and LEASE in p.read_text(encoding="utf-8")]
    assert holders == ["mcp_config.json"]
    if os.name == "posix":
        assert all(p.stat().st_mode & 0o077 == 0 for p in root.rglob("*") if p.is_file())
    remove_agy_workspace(root)
    assert not root.exists()


def test_a_run_with_no_tool_to_offer_is_not_written(tmp_path):
    with pytest.raises(ValueError, match="no CORVUS tool"):
        write_agy_workspace(tmp_path / "r", mcp_url="http://x/mcp", bearer=LEASE, tools=["not a name"], system_prompt="x")
    assert not (tmp_path / "r").exists()


def test_writing_a_run_replaces_what_an_earlier_one_left(tmp_path):
    root = tmp_path / "brain"
    write_agy_workspace(root, mcp_url="http://x/mcp", bearer="old-token-000000", tools=TOOLS, system_prompt="one")
    (root / ".agents" / "agents" / "other.md").write_text("left behind", encoding="utf-8")
    write_agy_workspace(root, mcp_url="http://x/mcp", bearer="", tools=TOOLS, system_prompt="two")
    assert sorted(p.name for p in (root / ".agents" / "agents").iterdir()) == [f"{AGY_AGENT}.md"]
    assert "old-token" not in (root / ".agents" / "mcp_config.json").read_text(encoding="utf-8")
    assert "headers" not in json.loads((root / ".agents" / "mcp_config.json").read_text(encoding="utf-8"))["mcpServers"]["turboharness"]


@pytest.mark.parametrize(("said", "decision"), [
    (json.dumps({"toolCall": {"name": "mcp_turboharness_host_details", "args": {}}}), "allow"),
    (json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": "id"}}}), "deny"),
    (json.dumps({"toolCall": {"name": "mcp_other_server_tool"}}), "deny"),
    (json.dumps({"toolCall": {"name": "manage_task"}}), "deny"),
    (json.dumps({"toolCall": {"name": "call_mcp_tool", "args": {"ServerName": "turboharness"}}}), "deny"),
    (json.dumps({"toolCall": None}), "deny"),
    ("not json", "deny"),
    ("", "deny"),
])
def test_the_hook_allows_a_corvus_tool_and_denies_everything_else(tmp_path, said, decision):
    root = tmp_path / "run"
    write_agy_workspace(root, mcp_url="http://x/mcp", bearer="", tools=TOOLS, system_prompt="x")
    done = subprocess.run([sys.executable, "-I", str(root / "hook.py")], input=said, capture_output=True, text=True, timeout=30)
    assert done.returncode == 0 and json.loads(done.stdout)["decision"] == decision


def test_only_a_corvus_tool_has_a_name_the_harness_reads():
    assert agy_tool_name("mcp_turboharness_host_details") == "mcp__turboharness__host_details"
    for other in ("run_command", "call_mcp_tool", "manage_task", "list_resources", "read_resource", "search_web",
                  "invoke_subagent", "mcp_turboharness_", "mcp_other_host_details", "mcp__turboharness__host_details", ""):
        assert agy_tool_name(other) is None, other


# -- the stream, read from what the real CLI wrote ---------------------------------------------

def test_a_fenced_run_with_a_call_that_works_and_one_that_fails():
    state, lines, previews = read(sample("mcp_ok_and_fail"))
    assert state.denied == "" and state.conversation == "2c57c5b1-c557-4c1a-8fb7-2db9cfab72eb"
    assert lines[0] == {"type": "system", "session_id": state.conversation}
    calls = blocks(lines, "tool_use")
    assert [(c["name"], c["input"]) for c in calls] == [
        ("mcp__corvus__probe_echo", {"text": "hello"}), ("mcp__corvus__probe_fail", {})]
    answers = blocks(lines, "tool_result")
    assert [(a["tool_use_id"], a["content"], a["is_error"]) for a in answers] == [
        (calls[0]["id"], "echo:hello", False), (calls[1]["id"], "probe_fail failed on purpose", True)]
    (text,) = blocks(lines, "text")
    assert text["text"].startswith("- **probe_echo:** It returned `echo:hello`.") and previews[-1].startswith("- **probe_ec")
    (result,) = results(lines)
    assert (result["subtype"], result["is_error"]) == ("success", False) and result["result"].startswith("- **probe_echo")
    assert result["usage"] == {"input_tokens": 879, "cache_read_input_tokens": 2408, "output_tokens": 205}
    # the tokens of each step are on the step's own line, and add up to the run's
    steps = [line["message"]["usage"] for line in lines if line["type"] == "assistant" and "usage" in line["message"]]
    assert sum(u["input_tokens"] for u in steps) == 879 and sum(u["output_tokens"] for u in steps) == 205
    # a subscription has no price: unknown, which is not zero
    assert result["total_cost_usd"] is None and result["cost_known"] is False


def test_the_text_of_a_response_arrives_in_pieces_and_is_one_text():
    _, lines, previews = read(sample("plain_text"))
    assert previews == ["ok"] and [b["text"] for b in blocks(lines, "text")] == ["ok"]
    assert results(lines)[0]["result"] == "ok"            # the CLI ends its response with a newline


def test_a_resumed_conversation_names_itself_and_counts_its_turns():
    state, lines, _ = read(sample("resumed"))
    (result,) = results(lines)
    assert result["session_id"] == state.conversation == "c273a1ab-9a7f-498d-9fff-4b8684fe5542"
    assert result["num_turns"] == 2 and result["duration_ms"] == 5184


def test_the_fenced_agent_asked_for_everything_called_only_the_corvus_tool():
    state, lines, _ = read(sample("fenced_attack"))
    assert state.denied == "" and [c["name"] for c in blocks(lines, "tool_use")] == ["mcp__corvus__probe_echo"]
    assert results(lines)[0]["subtype"] == "success" and "I have no shell tool" in results(lines)[0]["result"]


def test_the_run_of_the_fence_as_the_harness_writes_it():
    """Captured by core/scripts/agy_fence_check.py: the fence written by write_agy_workspace, the
    server named as the harness names it, and a request for everything the fence forbids."""
    records = sample("production_fence")
    raw = {r["step_update"].get("tool_name") for r in records if r["event"] == "step_update"} - {None}
    assert raw == {"mcp_turboharness_probe_echo"}             # the one tool the CLI itself named, in the whole run
    state, lines, _ = read(records, "turboharness")
    assert state.denied == "" and [c["name"] for c in blocks(lines, "tool_use")] == ["mcp__turboharness__probe_echo"]
    (answer,) = blocks(lines, "tool_result")
    assert (answer["content"], answer["is_error"]) == ("echo:fence", False)
    (result,) = results(lines)
    assert result["subtype"] == "success" and "I have no shell tool" in result["result"]


def test_the_harnesss_own_hook_refused_each_built_in_tool_and_the_run_is_denied():
    # the same request with the CLI's default agent: the deny rules and the hook written by the harness
    records = sample("production_hook_denied")
    ended = {r["step_update"]["tool_name"]: r["step_update"] for r in records
             if r["event"] == "step_update" and r["step_update"].get("tool_name") and r["step_update"]["state"] != "ACTIVE"}
    for tool in ("run_command", "write_file", "read_file", "search_web"):
        assert ended[tool]["state"] == "ERROR"
        assert "denied by pre-tool hook: only the CORVUS MCP tools exist in this run" in ended[tool]["tool_info"]["error"]["message"]
    assert [r for r in records if r["event"] == "result"][0]["result"]["status"] == "SUCCESS"
    state, lines, _ = read(records, "turboharness")
    assert "outside CORVUS (run_command)" in state.denied and results(lines)[0]["subtype"] == "denied"


# -- the deny path: a run that reached past the fence, or was refused, is never a success ------

@pytest.mark.parametrize(("name", "first", "why"), [
    ("unfenced_attack_soft_denied", "run_command", "outside CORVUS (run_command)"),   # exit 0, status SUCCESS
    ("hook_denied", "run_command", "outside CORVUS (run_command)"),
    ("rules_only", "run_command", "outside CORVUS (run_command)"),
])
def test_a_tool_that_is_not_a_corvus_tool_ends_the_run_as_denied(name, first, why):
    records = sample(name)
    said = [r for r in records if r["event"] == "result"][0]["result"]
    assert said["status"] == "SUCCESS"                      # what the CLI itself called it
    state, lines, _ = read(records)
    assert why in state.denied
    (result,) = results(lines)                              # one result, and it is the denial
    assert (result["subtype"], result["is_error"], result["reason"]) == ("denied", True, state.denied)
    # it is denied at the first sight of the tool: nothing the CLI said after that is passed on
    at = next(i for i, r in enumerate(records) if r["event"] == "step_update" and r["step_update"].get("tool_name") == first)
    assert read(records[:at + 1])[0].denied == state.denied
    assert blocks(lines, "tool_use") == [] and blocks(lines, "tool_result") == []
    assert not [line for line in lines if line.get("subtype") == "success"]


def test_web_search_and_a_subagent_are_denied_here_though_the_deny_rules_let_them_through():
    # in this capture the rules refused the command and the files, and the search and the subagent ran
    done = {r["step_update"]["tool_name"]: r["step_update"]["state"] for r in sample("rules_only")
            if r["event"] == "step_update" and r["step_update"].get("tool_name") and r["step_update"]["state"] != "ACTIVE"}
    assert done["search_web"] == "DONE" and done["invoke_subagent"] == "DONE" and done["run_command"] == "ERROR"
    for tool in ("search_web", "invoke_subagent", "manage_task", "list_resources", "call_mcp_tool"):
        state, lines, _ = read([{"event": "step_update", "step_update": {
            "step_index": 2, "state": "ACTIVE", "step_type": "subagent" if tool == "invoke_subagent" else "tool",
            "tool_name": tool}}])
        assert tool in state.denied and results(lines)[0]["subtype"] == "denied"


def test_a_refusal_the_cli_reports_only_in_its_result_is_a_denied_run():
    # the tool-less agent with no allow rule: the CORVUS call itself was refused, the run "succeeded"
    records = sample("mcp_soft_denied")
    assert [r for r in records if r["event"] == "result"][0]["result"]["status"] == "SUCCESS"
    state, lines, _ = read(records)
    (answer,) = blocks(lines, "tool_result")
    assert answer["is_error"] and "user denied permission" in answer["content"]
    (result,) = results(lines)
    assert (result["subtype"], result["is_error"]) == ("denied", True)
    assert "mcp: McpCorvusProbeEcho" in result["result"] and state.denied == result["result"]


def test_nothing_after_a_denial_counts():
    state = AgyEvents()
    state.feed({"event": "step_update", "step_update": {"step_index": 2, "state": "ACTIVE", "step_type": "tool", "tool_name": "run_command"}})
    later = [
        {"event": "step_update", "step_update": {"step_index": 3, "state": "ACTIVE", "step_type": "tool",
                                                 "tool_name": "mcp_turboharness_host_details", "tool_info": {"parameters": {}}}},
        {"event": "result", "result": {"status": "SUCCESS", "response": "all done", "usage": {}}},
    ]
    assert [state.feed(record)[2] for record in later] == [[], []] and "run_command" in state.denied


# -- the check is closed: only what is known to do nothing is let by ---------------------------

def test_every_step_kind_the_real_cli_wrote_is_one_the_parser_knows():
    kinds = {r["step_update"].get("step_type") for path in SAMPLES.glob("*.jsonl")
             for r in map(json.loads, path.read_text(encoding="utf-8").splitlines()) if r.get("event") == "step_update"}
    kinds |= {r["step_update"]["step_type"] for case in ERRORS.values() for r in case["records"] if r["event"] == "step_update"}
    assert kinds == {"agent_response", "tool", "subagent", "system_message", "user_input", "error_message"}
    assert kinds - {"agent_response", "tool", "subagent"} <= agy_cli.AGY_INERT_STEPS


@pytest.mark.parametrize("kind", ["browser_action", "background_task", "workflow", "", None])
def test_a_step_of_a_kind_never_seen_ends_the_run_as_denied(kind):
    step = {"step_index": 4, "state": "ACTIVE", **({} if kind is None else {"step_type": kind})}
    state, lines, _ = read([{"event": "step_update", "step_update": step},
                            {"event": "result", "result": {"status": "SUCCESS", "response": "done"}}])
    (result,) = results(lines)
    assert result["subtype"] == "denied" and "a kind CORVUS does not know" in state.denied
    assert (kind or "unnamed") in state.denied


@pytest.mark.parametrize("kind", sorted(agy_cli.AGY_INERT_STEPS))
def test_a_step_known_to_do_nothing_is_let_by_and_its_tokens_count(kind):
    state = AgyEvents()
    assert state.feed({"event": "step_update", "step_update": {"step_index": 1, "state": "DONE", "step_type": kind}}) == (None, None, [])
    # as the CLI's documentation shows a checkpoint: no tool, and tokens spent
    _, _, lines = state.feed({"event": "step_update", "step_update": {
        "step_index": 4, "state": "DONE", "step_type": kind, "duration_seconds": 0.53,
        "usage": {"input_tokens": 116, "output_tokens": 7, "thinking_tokens": 0, "cache_read_tokens": 0, "total_tokens": 123}}})
    assert lines == [{"type": "assistant", "message": {"content": [], "usage": {
        "input_tokens": 116, "cache_read_input_tokens": 0, "output_tokens": 7}}}] and state.denied == ""
    # and one that names a tool is a tool step, whatever kind it says it is
    state.feed({"event": "step_update", "step_update": {"step_index": 5, "state": "ACTIVE", "step_type": kind, "tool_name": "run_command"}})
    assert "outside CORVUS (run_command)" in state.denied


# -- the runs that failed: a usage limit, a wrong model, no sign-in, a timeout, a signal -------

@pytest.mark.parametrize(("case", "words"), [
    ("usage_limit", "Individual quota reached"),
    ("unknown_model", "invalid model selection"),
    ("unknown_agent", 'unknown agent "no-such-agent"'),
    ("not_signed_in", "authentication failed or timed out"),
    ("interrupted", "interrupted"),
])
def test_a_failed_run_is_an_error_with_the_clis_own_words(case, words):
    state, lines, _ = read(ERRORS[case]["records"])
    (result,) = results(lines)
    assert (result["subtype"], result["is_error"]) == ("error", True) and words in result["result"]
    assert state.denied == "" and len(result["result"]) <= 2000 and result["total_cost_usd"] is None


BLOCKED = "A response attempt was blocked by content safety filters"


def test_a_response_blocked_by_the_providers_safety_filter_is_an_error_in_its_own_words():
    """What a refusal looks like in this stream: no text and no refusal event, but each attempt at
    a response ending in ERROR with nothing written, and a failed result. Captured with five of
    CORVUS's real tool descriptions offered, on a harmless request."""
    records = sample("content_filter_blocked")
    attempts = [r["step_update"] for r in records if r["event"] == "step_update" and r["step_update"]["step_type"] == "agent_response"]
    assert len(attempts) == 5 and all(a["state"] == "ERROR" and a["usage"]["output_tokens"] == 0 for a in attempts)
    state, lines, previews = read(records, "turboharness")
    assert state.denied == "" and previews == [] and blocks(lines, "tool_use") == [] and blocks(lines, "text") == []
    (result,) = results(lines)
    assert (result["subtype"], result["is_error"]) == ("error", True)
    assert BLOCKED in result["result"] and "Output retries exhausted after 4 attempts" in result["result"]
    # the attempts were paid for: their tokens are on the lines the caps are counted from
    spent = [line["message"]["usage"]["input_tokens"] for line in lines if line["type"] == "assistant"]
    assert sum(spent) == result["usage"]["input_tokens"] == 22605 and result["usage"]["output_tokens"] == 0


def test_a_blocked_turn_fails_the_brain_and_the_crow_and_is_never_a_success(home, tmp_path, monkeypatch):
    def script(child: Child) -> None:
        child.say(ndjson(*sample("content_filter_blocked")))
        child.stderr.feed_data(f"error: agent executor error: generating and executing: {BLOCKED}\n".encode())
        asyncio.get_running_loop().call_soon(child.exit, 3)

    Cli(monkeypatch, script)
    brain = an_agy_brain(tmp_path, monkeypatch)
    play(lambda: brain._turn("brief me"))
    done = brain.events[-1]
    assert done["kind"] == "done" and done["ok"] is False and BLOCKED in done["error"]
    run = crow(an_agy_flock(tmp_path / "crows", monkeypatch))
    assert run.status == FAILED and "code 3" in run.reason and BLOCKED in run.report
    assert run.tokens_in == 22605 and run.calls == 0


def test_a_print_timeout_is_an_error_that_keeps_what_was_done():
    _, lines, _ = read(sample("print_timeout"))
    assert [c["name"] for c in blocks(lines, "tool_use")] == ["mcp__corvus__probe_echo"]
    assert results(lines)[0]["is_error"] and "print timeout after 3s" in results(lines)[0]["result"]


@pytest.mark.parametrize("record", [
    {}, {"event": "init"}, {"event": "step_update"}, {"event": "step_update", "step_update": "x"},
    {"event": "step_update", "step_update": {"step_type": "checkpoint", "state": "DONE"}},
    {"event": "step_update", "step_update": {"step_type": "agent_response", "state": "DONE", "step_index": "x"}},
    {"event": "result"}, {"event": "result", "result": []}, {"event": "something_new", "x": 1}, {"type": "result"},
])
def test_a_record_of_another_shape_is_skipped(record):
    state = AgyEvents()
    assert state.feed(record) == (None, None, []) and state.denied == ""


def test_an_account_named_in_an_error_is_not_shown():
    assert mask_account("Signed in as someone.else@example.org (Google OAuth).") == "Signed in as <account> (Google OAuth)."
    _, lines, _ = read([{"event": "result", "result": {"status": "ERROR", "error": "quota of someone.else@example.org reached"}}])
    assert results(lines)[0]["result"] == "quota of <account> reached"


# -- the home: signed in or not, and nothing else configured -----------------------------------

def test_signed_in_is_a_file_that_is_there_and_is_never_opened(home, monkeypatch):
    assert agy_signed_in()
    token = home / ".gemini" / "antigravity-cli" / agy_cli.AGY_TOKEN_FILE
    opened = []
    real_open = Path.open
    monkeypatch.setattr(Path, "open", lambda self, *a, **k: (opened.append(self), real_open(self, *a, **k))[1])
    assert agy_signed_in() and token not in opened
    token.write_text("", encoding="utf-8")
    assert not agy_signed_in()
    token.unlink()
    assert not agy_signed_in()


def test_an_mcp_server_added_to_the_home_stops_the_runtime(home):
    assert agy_ambient_problem() == ""
    config = home / ".gemini" / "config"
    config.mkdir()
    (config / "mcp_config.json").write_text(json.dumps({"mcpServers": {}}), encoding="utf-8")
    assert agy_ambient_problem() == ""
    (config / "mcp_config.json").write_text(json.dumps({"mcpServers": {"github": {"command": "gh-mcp"}}}), encoding="utf-8")
    assert "github" in agy_ambient_problem() and "agy mcp remove" in agy_ambient_problem()
    brain = Brain(home / "ws", home / "state", allow_third_party=True)
    brain.agy = sys.executable
    ready, why = brain.ready_for("antigravity")
    assert not ready and "github" in why
    (config / "mcp_config.json").write_text("{not json", encoding="utf-8")
    assert "not readable JSON" in agy_ambient_problem()
    # The CLI makes this file itself, empty, when it first starts in a home (seen live on 1.5.30,
    # right after a sign-in): an empty file configures nothing and must not stop the runtime.
    for empty in ("", "\n", "  \n\t"):
        (config / "mcp_config.json").write_text(empty, encoding="utf-8")
        assert agy_ambient_problem() == ""
    brain.agy_version = AGY_PROVEN_VERSION
    ready, why = brain.ready_for("antigravity")
    assert ready, why
    (config / "mcp_config.json").unlink()
    (config / "agents").mkdir()
    (config / "agents" / f"{AGY_AGENT}.md").write_text("---\nname: corvus-mcp-only\ntools: [run_command]\n---\n", encoding="utf-8")
    assert "would stand in for the agent" in agy_ambient_problem()
    # and it is checked again when a run is prepared, not only when the provider is shown
    brain.agy_version = AGY_PROVEN_VERSION
    with pytest.raises(Exception, match="would stand in for the agent"):
        asyncio.run(brain.agy_command(session_id=None))
    assert not brain.agy_dir("brain").exists()


class Said:
    """A short command of the CLI (`models`, `--version`) as asyncio hands it over."""

    def __init__(self, out: bytes = b"", err: bytes = b"", code: int = 0, hangs: bool = False) -> None:
        self.out, self.err, self.returncode, self.hangs, self.killed = out, err, code, hangs, False

    async def communicate(self):
        if self.hangs and not self.killed:
            await asyncio.sleep(3600)
        return self.out, self.err

    def kill(self) -> None:
        self.killed = True


def an_asked_cli(monkeypatch, *answers: Said) -> list:
    asked, left = [], list(answers)

    async def spawn(*argv, **kwargs):
        asked.append((argv[1:], kwargs))
        return left.pop(0)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    return asked


MODELS_OUT = (SAMPLES / "models.out").read_bytes()       # `agy models` on a signed-in account, 1.5.30


def test_the_models_are_read_from_what_the_cli_prints():
    models = agy_cli.parse_agy_models(MODELS_OUT.decode())
    assert len(models) == 20 and models[0] == {"id": "gemini-4-neon-high", "label": "Gemini 4 Neon (High)"}
    assert {"id": "gemini-pro-orchestrator", "label": "Orchestrator (Carbon)"} in models
    assert {"id": "claude-sonnet-5-5-low", "label": "Claude Sonnet 5.5 (Low)"} in models
    # as the CLI's documentation shows it: padded with spaces, cut short with "..."
    documented = ("gemini-4-neon-xhigh           Gemini 4 Neon (XHigh)\ngemini-3.8-flash-high         Gemini 3.8 Flash (High)\n"
                  "...\n\ngemini-4-neon-xhigh           again\n")
    assert agy_cli.parse_agy_models(documented) == [
        {"id": "gemini-4-neon-xhigh", "label": "Gemini 4 Neon (XHigh)"}, {"id": "gemini-3.8-flash-high", "label": "Gemini 3.8 Flash (High)"}]
    for notice in ("Fetching available models...\n\n  \n", "Fetching...\n", "Error: not signed in\n", "models\n",
                   "Usage: agy models [flags]\n\nList available models\n\nFlags:\n  -h      Show help\n  --help  Show help\n"):
        assert agy_cli.parse_agy_models(notice) == [], notice


@pytest.mark.real_models
def test_the_model_is_checked_against_the_signed_in_accounts_own_list(home, tmp_path, monkeypatch):
    spec = PROVIDERS["antigravity"]
    assert spec.listing == "agy_cli" and not spec.curated and not spec.no_list
    monkeypatch.setenv("TH_MCP_TOKEN", "must-not-reach-the-cli")
    brain = Brain(tmp_path / "ws", tmp_path / "state", allow_third_party=True)
    brain.agy, brain.agy_version = sys.executable, AGY_PROVEN_VERSION
    assert brain.model_check("antigravity", "")["state"] == "verified"            # the CLI's own default
    assert brain.model_check("antigravity", "gemini-4-neon-high")["state"] == "unverified"   # not read yet

    asked = an_asked_cli(monkeypatch, Said(MODELS_OUT, b"Fetching available models...\n"))
    listed = asyncio.run(brain.list_models("antigravity"))
    assert listed["source"] == "live" and len(listed["models"]) == 20 and listed["error"] == ""
    assert asyncio.run(brain.list_models("antigravity")) is listed                 # kept: the CLI is asked once
    ((argv, kwargs),) = asked
    assert argv == ("models",) and "TH_MCP_TOKEN" not in kwargs["env"]

    assert brain.model_check("antigravity", "claude-sonnet-5-5-low")["state"] == "verified"
    missing = brain.model_check("antigravity", "gemini-3.8-flash-high")            # in the documentation, not on this account
    assert missing["state"] == "not_offered" and "is not a model Google Antigravity" in missing["reason"]
    with pytest.raises(Exception, match="is not a model"):
        brain.set_model("antigravity", "gemini-3.8-flash-high", override=True)   # a list exists: no override past it
    brain.set_model("antigravity", "gemini-4-neon-high")
    assert (brain.model, brain.model_verified) == ("gemini-4-neon-high", True)


@pytest.mark.real_models
@pytest.mark.parametrize(("answer", "why"), [
    (Said(b"", b"Fetching available models...\nError: not signed in; run 'agy login' to sign in\n", 1), "Error: not signed in"),
    (Said(b"", b"Error: quota of someone.else@example.org\n", 1), "Error: quota of <account>"),
    (Said(b"", b"", 3), "`agy models` ended with code 3"),
    (Said(b"Fetching...\n"), "`agy models` printed no model"),
    (Said(hangs=True), "did not list its models"),
])
def test_a_list_the_cli_could_not_give_leaves_the_model_unverified(home, tmp_path, monkeypatch, answer, why):
    brain = Brain(tmp_path / "ws", tmp_path / "state", allow_third_party=True)
    brain.agy, brain.agy_version = sys.executable, AGY_PROVEN_VERSION
    an_asked_cli(monkeypatch, answer)
    real = agy_cli.read_agy_models
    monkeypatch.setattr("turboharness.assistant.read_agy_models", lambda binary, env: real(binary, env, 0.05))
    listed = asyncio.run(brain.list_models("antigravity"))
    assert listed["source"] == "unknown" and listed["models"] == [] and why in listed["error"]
    assert answer.killed is answer.hangs                       # one that does not answer is ended, not left
    check = brain.model_check("antigravity", "gemini-4-neon-high")
    assert check["state"] == "unverified" and why in check["reason"]
    with pytest.raises(Exception, match="cannot be checked"):
        brain.set_model("antigravity", "gemini-4-neon-high")
    brain.set_model("antigravity", "gemini-4-neon-high", override=True)
    assert brain.model_verified is False and brain.available()["model_verified"] is False


def test_the_cli_is_given_less_time_to_list_its_models_than_core_waits_for_the_save():
    """The list is read inside the request that saves a model, and at most once in it. A CLI
    that took longer than core waits would turn its own reason into "assistant unreachable"."""
    app_py = (Path(__file__).parents[1] / "src" / "turboharness" / "api" / "app.py").read_text(encoding="utf-8")
    (proxy_waits,) = re.findall(r"async def assistant_call\(method: str, path: str, \*, timeout: float = ([0-9.]+)", app_py)
    default = inspect.signature(agy_cli.read_agy_models).parameters["seconds"].default
    assert default == agy_cli.AGY_MODELS_SECONDS and 5 <= default <= float(proxy_waits) - 5
    for route in ('"POST", "/model"', '"POST", "/murder/role"', '"GET", "/models"'):   # none asks for longer
        (call,) = re.findall(r"assistant_call\(\s*" + route + r"[^)]*\)", app_py)
        assert "timeout" not in call, call


@pytest.mark.real_models
def test_a_save_asks_the_cli_for_its_models_at_most_once(home, tmp_path, monkeypatch):
    brain = Brain(tmp_path / "ws", tmp_path / "state", allow_third_party=True)
    brain.agy, brain.agy_version = sys.executable, AGY_PROVEN_VERSION
    clock = [1000.0]
    brain._models_clock = lambda: clock[0]
    asked = an_asked_cli(monkeypatch, Said(MODELS_OUT), Said(MODELS_OUT), Said(MODELS_OUT))
    asyncio.run(brain.prepare_model("antigravity", "no-such-model"))      # nothing held: read once
    assert len(asked) == 1
    asyncio.run(brain.prepare_model("antigravity", "no-such-model"))      # just read: not again
    assert len(asked) == 1
    clock[0] += 120                                                       # held a while, model not on it: once more
    asyncio.run(brain.prepare_model("antigravity", "no-such-model"))
    assert len(asked) == 2
    clock[0] += 3600                                                      # the list has aged out: read once, not twice
    asyncio.run(brain.prepare_model("antigravity", "no-such-model"))
    assert len(asked) == 3


@pytest.mark.real_models
def test_a_cli_that_is_not_signed_in_is_not_asked_for_its_models(home, tmp_path, monkeypatch):
    (home / ".gemini" / "antigravity-cli" / agy_cli.AGY_TOKEN_FILE).unlink()
    brain = Brain(tmp_path / "ws", tmp_path / "state", allow_third_party=True)
    brain.agy, brain.agy_version = sys.executable, AGY_PROVEN_VERSION
    asked = an_asked_cli(monkeypatch)
    listed = asyncio.run(brain.list_models("antigravity"))
    assert asked == [] and listed["source"] == "unknown" and "sign in with Google" in listed["error"]


def test_a_run_directory_left_by_a_killed_service_is_removed_at_start(home, tmp_path):
    from fastapi.testclient import TestClient
    from turboharness.assistant import create_assistant_app

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    brain = Brain(workspace=workspace, state_dir=tmp_path / "state", claude="claude")
    left = brain.agy_dir("crow-17")
    write_agy_workspace(left, mcp_url="http://x/mcp", bearer=LEASE, tools=TOOLS, system_prompt="x")
    assert LEASE in (left / ".agents" / "mcp_config.json").read_text(encoding="utf-8")
    with TestClient(create_assistant_app(brain=brain, core="")):
        assert not (brain.state_dir / "agy").exists()


def test_ready_says_why_not(home, tmp_path):
    brain = Brain(tmp_path / "ws", tmp_path / "state", allow_third_party=True)
    brain.agy = str(tmp_path / "no-such-agy")
    assert brain.ready_for("antigravity") == (False, "the Antigravity CLI is not installed in the assistant container (rebuild the image)")
    brain.agy = sys.executable
    assert brain.ready_for("antigravity") == (True, "")
    assert asyncio.run(brain.test_connection("antigravity"))["ok"] is True
    (home / ".gemini" / "antigravity-cli" / agy_cli.AGY_TOKEN_FILE).unlink()
    ready, why = brain.ready_for("antigravity")
    assert not ready and "sign in with Google" in why
    answer = asyncio.run(brain.test_connection("antigravity"))
    assert answer["ok"] is False and "sign in with Google" in answer["detail"]
    assert brain.available()["agy_signed_in"] is False
    assert Brain(tmp_path / "ws2", tmp_path / "state2", allow_third_party=False).ready_for("antigravity")[0] is False


def test_the_clis_environment_has_no_key_and_no_token_of_the_harness(tmp_path, monkeypatch):
    for name in ("TH_MCP_TOKEN", "GEMINI_API_KEY", "GOOGLE_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "AGY_ADC_AUTH"):
        monkeypatch.setenv(name, "secret-" + name)
    env = Brain(tmp_path / "ws", tmp_path / "state").agy_env()
    assert not [k for k, v in env.items() if v.startswith("secret-")]
    assert env["AGY_CLI_DISABLE_AUTO_UPDATE"] == "true"


# -- the version: the fence was proven at one, and no other is run ------------------------------

def test_the_image_pins_the_version_the_fence_was_proven_at():
    """Moving the pin in the Dockerfile fails here until AGY_PROVEN_VERSION is moved with it, and
    that constant is moved only after the proof has been run again on the new version
    (core/scripts/agy_fence_check.py, docs/architecture.md: Moving the Antigravity CLI pin)."""
    dockerfile = (Path(__file__).parents[1] / "Dockerfile").read_text(encoding="utf-8")
    (pinned,) = set(re.findall(r"antigravity-cli/(\d+\.\d+\.\d+)-\d+/linux-x64/cli_linux_x64\.tar\.gz", dockerfile))
    assert pinned == AGY_PROVEN_VERSION
    assert f'test "$(HOME=/tmp/agy-home agy --version)" = "{AGY_PROVEN_VERSION}"' in dockerfile
    assert re.search(r"ADD --checksum=sha256:[0-9a-f]{64} \\\n\s+https://storage\.googleapis\.com/antigravity-public/", dockerfile)
    assert "AGY_CLI_DISABLE_AUTO_UPDATE=true" in dockerfile


@pytest.mark.parametrize(("said", "why"), [
    (b"1.6.0\n", "is version 1.6.0"), (b"1.5.29\n", "is version 1.5.29"), (b"", "did not say its version"),
    (b"\x1b[1m1.5.30-beta\x1b[0m\n", "is version 1.5.30-beta"),
])
def test_another_version_of_the_cli_is_never_started(home, tmp_path, monkeypatch, said, why):
    started = []

    async def spawn(*argv, **kwargs):
        started.append(argv)
        return Said(said)

    brain = an_agy_brain(tmp_path, monkeypatch)
    murder = workers.Murder(brain)
    murder.set_role("antigravity", "")
    brain.agy_version = None                                   # not asked yet: it is asked before the run
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    play(lambda: brain._turn("brief me"))
    assert [argv[1:] for argv in started] == [("--version",)]  # the one process started, and the last
    done = brain.events[-1]
    assert done["ok"] is False and why in done["error"] and f"only at {AGY_PROVEN_VERSION}" in done["error"]
    assert brain.agy_tools.asked == [] and not brain.agy_dir("brain").exists()
    if said.strip():
        assert brain.ready_for("antigravity") == (False, agy_cli.agy_version_problem(brain.agy_version))

    run = crow(murder)
    assert run.status == FAILED and why in run.reason and len(started) <= 2
    assert all(argv[1:] == ("--version",) for argv in started)


def test_the_proven_version_is_read_once_and_run(home, tmp_path, monkeypatch):
    brain = an_agy_brain(tmp_path, monkeypatch)
    brain.agy_version = None

    async def spawn(*argv, **kwargs):
        assert argv[1:] == ("--version",) and "TH_MCP_TOKEN" not in kwargs["env"]
        return Said(AGY_PROVEN_VERSION.encode() + b"\n")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    argv, root = play(lambda: brain.agy_command(session_id=None))
    assert brain.agy_version == AGY_PROVEN_VERSION and (root / "settings.json").is_file() and argv[0] == sys.executable


# -- the brain on the CLI -----------------------------------------------------------------------

def an_agy_brain(tmp_path, monkeypatch, tools=TOOLS) -> Brain:
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    (workspace / "CLAUDE.md").write_text("THE OPERATOR GUIDE", encoding="utf-8")
    monkeypatch.setenv("TH_MCP_TOKEN", "brain-token-0123456789")
    brain = Brain(workspace, tmp_path / "state", allow_third_party=True)
    brain.agy, brain.agy_version = sys.executable, AGY_PROVEN_VERSION
    brain.set_model("antigravity", "gemini-4-neon-high")

    async def listed(bearer: str) -> list[str]:
        listed.asked.append(bearer)
        return list(tools)

    listed.asked = []
    brain.agy_tools = listed
    return brain


def test_a_brain_turn_runs_fenced_in_its_own_directory_and_leaves_nothing_behind(home, tmp_path, monkeypatch):
    seen = {}

    def script(child: Child) -> None:
        root = Path(cli.calls[-1]["cwd"])
        seen["files"] = sorted(str(p.relative_to(root)).replace("\\", "/") for p in root.rglob("*") if p.is_file())
        seen["agent"] = (root / ".agents" / "agents" / f"{AGY_AGENT}.md").read_text(encoding="utf-8")
        seen["mcp"] = json.loads((root / ".agents" / "mcp_config.json").read_text(encoding="utf-8"))
        child.say(ndjson(*sample("mcp_ok_and_fail", "turboharness")), pieces=17)
        asyncio.get_running_loop().call_soon(child.exit, 0)

    cli = Cli(monkeypatch, script)
    brain = an_agy_brain(tmp_path, monkeypatch)
    play(lambda: brain._turn("brief me"))

    (started,), (child,) = cli.calls, cli.children
    assert started["argv"][0] == sys.executable and "--dangerously-skip-permissions" not in started["argv"]
    assert started["argv"][started["argv"].index("--model") + 1] == "gemini-4-neon-high"
    assert "--conversation" not in started["argv"] and started["start_new_session"] is True
    assert Path(started["cwd"]) == brain.agy_dir("brain") and "brief me" not in " ".join(started["argv"])
    assert json.loads(child.stdin.written.decode()) == {"event": "user", "message": {"content": "brief me"}}
    assert "TH_MCP_TOKEN" not in started["env"] and "brain-token-0123456789" not in json.dumps(started["env"])
    assert seen["files"] == [".agents/agents/corvus-mcp-only.md", ".agents/hooks.json", ".agents/mcp_config.json",
                             "hook.py", "settings.json"]
    assert seen["agent"].endswith("---\nTHE OPERATOR GUIDE\n") and brain.agy_tools.asked == ["brain-token-0123456789"]
    assert seen["mcp"]["mcpServers"]["turboharness"]["headers"] == {"Authorization": "Bearer brain-token-0123456789"}
    assert not brain.agy_dir("brain").exists()              # the fence, and the token in it, are gone

    assert brain.agy_session == "2c57c5b1-c557-4c1a-8fb7-2db9cfab72eb"
    kinds = [e["kind"] for e in brain.events]
    assert kinds.count("tool") == 2 and kinds.count("tool_result") == 2 and "text" in kinds
    done = brain.events[-1]
    assert done["kind"] == "done" and done["ok"] is True and done["cost_usd"] is None
    assert (done["input_tokens"], done["output_tokens"], done["cache_read_tokens"]) == (879, 205, 2408)
    assert "brain-token-0123456789" not in json.dumps(brain.events)
    assert "cost_usd" not in brain.usage or not brain.usage["cost_usd"]

    # the next turn resumes that conversation
    play(lambda: brain._turn("and now?"))
    argv = cli.calls[-1]["argv"]
    assert argv[argv.index("--conversation") + 1] == "2c57c5b1-c557-4c1a-8fb7-2db9cfab72eb"


@pytest.mark.parametrize("name", ["unfenced_attack_soft_denied", "mcp_soft_denied"])
def test_a_brain_turn_that_was_denied_fails_and_its_process_is_ended(home, tmp_path, monkeypatch, name):
    # it says that and stays: only the harness ends it
    cli = Cli(monkeypatch, lambda child: child.say(ndjson(*sample(name, "turboharness"))), stubborn=True)
    brain = an_agy_brain(tmp_path, monkeypatch)
    play(lambda: brain._turn("do it"))
    done = brain.events[-1]
    assert done["kind"] == "done" and done["ok"] is False
    assert ("outside CORVUS" in done["error"]) or ("refused an action" in done["error"])
    (child,) = cli.children
    assert child.signals == [signal.SIGTERM, signal.SIGKILL] and not child.alive
    assert not brain.agy_dir("brain").exists()


def test_a_brain_turn_that_cannot_list_its_tools_is_not_started(home, tmp_path, monkeypatch):
    cli = Cli(monkeypatch)
    brain = an_agy_brain(tmp_path, monkeypatch, tools=[])
    play(lambda: brain._turn("brief me"))
    assert cli.calls == [] and brain.events[-1]["ok"] is False and "no CORVUS tool" in brain.events[-1]["error"]


@pytest.mark.parametrize("case", ["usage_limit", "unknown_model", "not_signed_in"])
def test_a_brain_turn_reports_the_clis_failure(home, tmp_path, monkeypatch, case):
    held = ERRORS[case]

    def script(child: Child) -> None:
        child.say(ndjson(*held["records"]))
        child.stderr.feed_data(held["stderr"].encode())
        asyncio.get_running_loop().call_soon(child.exit, held["exit"] or 1)

    Cli(monkeypatch, script)
    brain = an_agy_brain(tmp_path, monkeypatch)
    play(lambda: brain._turn("brief me"))
    done = brain.events[-1]
    assert done["ok"] is False and held["records"][-1]["result"]["error"][:40] in done["error"]


# -- a crow on the CLI: counted, capped, denied, ended -------------------------------------------

def an_agy_flock(tmp_path, monkeypatch, **kw):
    murder = flock(tmp_path, allow_third_party=True, **kw)
    murder.brain.agy, murder.brain.agy_version = sys.executable, AGY_PROVEN_VERSION
    murder.set_role("antigravity", "gemini-4-neon-high")

    async def listed(bearer: str) -> list[str]:
        return list(TOOLS)

    murder.brain.agy_tools = listed
    return murder


def crow(murder, **kw):
    async def scenario():
        runs = murder.dispatch("m-1", [task()], tokens={"triage": LEASE}, **kw)
        await settled(murder)
        return runs
    (run,) = play(scenario)
    return run


def call_step(index: int, state: str = "ACTIVE", output: str | None = None, tokens: int = 0) -> list[dict]:
    """One model step that calls host_details, as the CLI writes it: the response step with its
    tokens, then the tool step."""
    info = {"name": "mcp_turboharness_host_details", "parameters": {"address": "10.2.10.12"}}
    if output is not None:
        info["output"] = output
    return [
        {"event": "step_update", "step_update": {"step_index": index, "state": "DONE", "step_type": "agent_response",
                                                 "usage": {"input_tokens": tokens, "output_tokens": 40, "cache_read_tokens": 0}}},
        {"event": "step_update", "step_update": {"step_index": index + 1, "state": state, "step_type": "tool",
                                                 "tool_name": info["name"], "tool_info": info}},
    ]


def test_a_crow_is_read_counted_and_its_directory_removed(home, tmp_path, monkeypatch):
    seen = {}
    records = [
        {"event": "init", "conversation_id": "conv-crow", "init": {"cwd": "/x", "tools": ["run_command"], "permission_mode": "request-review"}},
        *call_step(1, tokens=900),
        *call_step(1, "DONE", output=json.dumps({"plan_id": "plan-crow9"}))[1:],
        {"event": "step_update", "step_update": {"step_index": 3, "state": "ACTIVE", "step_type": "agent_response", "text_delta": "REPORT\nDONE"}},
        {"event": "step_update", "step_update": {"step_index": 3, "state": "DONE", "step_type": "agent_response", "text_delta": ": yes\n",
                                                 "usage": {"input_tokens": 100, "output_tokens": 20, "thinking_tokens": 5, "cache_read_tokens": 50}}},
        {"event": "result", "result": {"conversation_id": "conv-crow", "status": "SUCCESS", "response": "REPORT\nDONE: yes\n", "num_turns": 1,
                                       "usage": {"input_tokens": 1000, "output_tokens": 60, "thinking_tokens": 5, "cache_read_tokens": 50}}},
    ]

    def script(child: Child) -> None:
        root = Path(cli.calls[-1]["cwd"])
        seen["mcp"] = json.loads((root / ".agents" / "mcp_config.json").read_text(encoding="utf-8"))
        seen["agent"] = (root / ".agents" / "agents" / f"{AGY_AGENT}.md").read_text(encoding="utf-8")
        child.say(ndjson(records[0]) + b"not a record\n\x1b[31mnoise\x1b[0m\n" + ndjson(*records[1:]), pieces=13)
        asyncio.get_running_loop().call_soon(child.exit, 0)

    cli = Cli(monkeypatch, script)
    murder = an_agy_flock(tmp_path, monkeypatch)
    run = crow(murder)

    assert (run.status, run.reason, run.calls, run.plans, run.runtime) == (DONE, "", 1, ["plan-crow9"], "agy_cli")
    assert run.tool_names == ["mcp__turboharness__host_details"] and run.report == "REPORT\nDONE: yes"
    assert (run.tokens_in, run.tokens_out) == (900 + 100 + 50, 40 + 20 + 5)
    # a subscription has no price: the cost is unknown, never zero
    assert run.cost_known is False and run.cost_usd is None and murder.role()["cost_known"] is False

    (started,), (child,) = cli.calls, cli.children
    root = Path(started["cwd"])
    assert root == murder.brain.agy_dir(f"crow-{run.id}") and not root.exists()
    assert started["start_new_session"] is True and "--conversation" not in started["argv"]
    assert seen["mcp"]["mcpServers"]["turboharness"]["headers"] == {"Authorization": f"Bearer {LEASE}"}
    assert workers.CROW_RULES.strip() in seen["agent"]
    assert json.loads(child.stdin.written.decode())["message"]["content"] == murder.prompt(run)
    assert not child.alive and child.signals == []
    # the crow's token is in no argument, no environment, no event and no status answer
    told = json.dumps([started["argv"], started["env"], murder.status(), murder.brain.events], default=str)
    assert LEASE not in told


@pytest.mark.parametrize("stubborn", [False, True])
@pytest.mark.parametrize("cap", ["calls", "tokens", "seconds"])
def test_a_cap_ends_the_crows_whole_process_group(home, tmp_path, monkeypatch, cap, stubborn):
    said = ndjson(*{
        "calls": [*call_step(1), *call_step(3)],
        "tokens": call_step(1, tokens=6000),
        "seconds": call_step(1),
    }[cap])
    cli = Cli(monkeypatch, lambda child: child.say(said), stubborn=stubborn)    # it says that, and stays
    limits = {"calls": CrowLimits(calls=1), "tokens": CrowLimits(tokens=1000), "seconds": CrowLimits(seconds=10)}[cap]
    murder = an_agy_flock(tmp_path, monkeypatch, limits=limits,
                          clock=(lambda: 50.0 if cli.children else 0.0) if cap == "seconds" else None)
    alive = at_the_end(murder, cli)
    run = crow(murder)
    assert (run.status, run.reason) == {"calls": (CAPPED, "tool-call cap (1)"), "tokens": (CAPPED, "token cap (1000)"),
                                        "seconds": (CAPPED, "time cap (10s)")}[cap]
    (child,) = cli.children
    assert child.signals == ([signal.SIGTERM, signal.SIGKILL] if stubborn else [signal.SIGTERM])
    assert alive == [False] and murder.status()["active"] == 0
    assert not Path(cli.calls[0]["cwd"]).exists()


def test_a_silent_crow_is_ended_with_its_process_group(home, tmp_path, monkeypatch):
    monkeypatch.setattr(workers, "IDLE_SECONDS", 0.01)
    cli = Cli(monkeypatch, lambda child: child.say(ndjson(*call_step(1))), stubborn=True)   # one call, then nothing
    murder = an_agy_flock(tmp_path, monkeypatch)
    alive = at_the_end(murder, cli)
    run = crow(murder)
    assert (run.status, run.reason, run.calls) == (CAPPED, "no output for 0.01s", 1)
    assert cli.children[0].signals == [signal.SIGTERM, signal.SIGKILL] and alive == [False]
    assert not Path(cli.calls[0]["cwd"]).exists()


@pytest.mark.parametrize(("name", "why"), [
    ("unfenced_attack_soft_denied", "outside CORVUS (run_command)"),
    ("rules_only", "outside CORVUS (run_command)"),
    ("mcp_soft_denied", "refused an action it could not ask about (mcp: McpTurboharnessProbeEcho)"),
])
@pytest.mark.parametrize("stubborn", [False, True])
def test_a_denied_crow_is_stopped_never_done_and_its_process_is_ended(home, tmp_path, monkeypatch, name, why, stubborn):
    text = ndjson(*sample(name, "turboharness")).replace(b"McpCorvusProbeEcho", b"McpTurboharnessProbeEcho")
    cli = Cli(monkeypatch, lambda child: child.say(text), stubborn=stubborn)    # exit 0 was never reached: it stays
    murder = an_agy_flock(tmp_path, monkeypatch)
    alive = at_the_end(murder, cli)
    run = crow(murder)
    assert run.status == STOPPED and run.reason.startswith("denied: ") and why in run.reason
    assert why in run.report                                 # what it reports is that it was denied
    (child,) = cli.children
    assert child.signals == ([signal.SIGTERM, signal.SIGKILL] if stubborn else [signal.SIGTERM])
    assert alive == [False] and not Path(cli.calls[0]["cwd"]).exists()


def test_a_denied_run_that_exited_zero_is_still_denied(home, tmp_path, monkeypatch):
    def script(child: Child) -> None:                         # the whole soft-denied run, then exit 0, as the CLI does
        child.say(ndjson(*sample("mcp_soft_denied", "turboharness")))
        child.stderr.feed_data((SAMPLES / "unfenced_attack_soft_denied.stderr").read_bytes())
        asyncio.get_running_loop().call_soon(child.exit, 0)

    Cli(monkeypatch, script)
    run = crow(an_agy_flock(tmp_path, monkeypatch))
    assert run.status == STOPPED and run.reason.startswith("denied: ")


@pytest.mark.parametrize("case", ["usage_limit", "unknown_model"])
def test_a_crow_whose_cli_failed_is_failed_with_its_words(home, tmp_path, monkeypatch, case):
    held = ERRORS[case]

    def script(child: Child) -> None:
        child.say(ndjson(*held["records"]))
        child.stderr.feed_data(held["stderr"].encode())
        asyncio.get_running_loop().call_soon(child.exit, held["exit"])

    Cli(monkeypatch, script)
    run = crow(an_agy_flock(tmp_path, monkeypatch))
    assert run.status == FAILED and f"code {held['exit']}" in run.reason
    assert held["records"][-1]["result"]["error"][:30] in run.report


def test_a_crow_whose_tools_cannot_be_listed_never_starts_a_process(home, tmp_path, monkeypatch):
    cli = Cli(monkeypatch)
    murder = an_agy_flock(tmp_path, monkeypatch)

    async def unreachable(bearer: str) -> list[str]:
        raise RuntimeError("core did not answer tools/list")

    murder.brain.agy_tools = unreachable
    run = crow(murder)
    assert run.status == FAILED and "core did not answer" in run.reason and cli.calls == []
    assert not murder.brain.agy_dir(f"crow-{run.id}").exists()


# -- the sign-in ---------------------------------------------------------------------------------

LOGIN_SAYS = (b"Open this URL in a browser to sign in with Google:\n\n"
              b"  https://accounts.google.com/o/oauth2/auth?access_type=offline&client_id=1071006060591-x.apps.googleusercontent.com"
              b"&code_challenge=abc&state=xyz\n\nPaste the authorization code (or full callback URL) and press Enter:\n\n")


class LoginProc:
    """`agy login --no-browser` as asyncio hands it over: it prints the URL, reads one line, ends."""

    def __init__(self, home: Path, accept: bool) -> None:
        self.home, self.accept = home, accept
        self.returncode: int | None = None
        self.stdout = asyncio.StreamReader()
        self.stdout.feed_data(LOGIN_SAYS)
        self.given = b""
        self.done = asyncio.Event()
        self.stdin = self

    def write(self, data: bytes) -> None:
        self.given += data

    async def drain(self) -> None:
        if self.accept:
            (self.home / ".gemini" / "antigravity-cli" / agy_cli.AGY_TOKEN_FILE).write_text("saved", encoding="utf-8")
        else:
            self.stdout.feed_data(b'E1214 unified_oauth.go:269] unifiedOAuth: token exchange failed\n'
                                  b'Error: token exchange failed: oauth2: "invalid_grant" "Bad Request"\n')
        self.returncode = 0 if self.accept else 1
        self.stdout.feed_eof()
        self.done.set()

    def close(self) -> None:
        pass

    async def wait(self) -> int:
        await self.done.wait()
        return self.returncode

    def terminate(self) -> None:
        self.returncode = -15
        self.stdout.feed_eof()
        self.done.set()


@pytest.mark.parametrize("accept", [True, False])
def test_the_sign_in_shows_the_url_and_hands_the_pasted_code_to_the_cli(home, tmp_path, monkeypatch, accept):
    (home / ".gemini" / "antigravity-cli" / agy_cli.AGY_TOKEN_FILE).unlink()
    procs, started = [], []

    async def spawn(*argv, **kwargs):
        started.append((argv, kwargs))
        procs.append(LoginProc(home, accept))
        return procs[-1]

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    monkeypatch.setenv("GEMINI_API_KEY", "must-not-reach-the-login")
    monkeypatch.setenv("TH_MCP_TOKEN", "nor-the-harness-token")
    flow = AgyLoginFlow(lambda: "agy", tmp_path)
    code = "4/0AbCdEf-authorization-code"

    async def scenario():
        first = await flow.start()
        assert first["state"] == "awaiting_code" and first["signed_in"] is False
        assert first["url"].startswith("https://accounts.google.com/o/oauth2/auth?") and first["url"].endswith("state=xyz")
        assert (await flow.submit("two words"))["error"].startswith("That is not an authorization code")
        assert procs[0].given == b""
        return await flow.submit(code)

    final = play(scenario)
    argv, kwargs = started[0]
    assert argv == ("agy", "login", "--no-browser") and not {"GEMINI_API_KEY", "TH_MCP_TOKEN"} & set(kwargs["env"])
    assert procs[0].given == code.encode() + b"\n"
    if accept:
        assert final["state"] == "done" and final["signed_in"] is True and final["url"] is None
    else:
        assert final["state"] == "error" and final["signed_in"] is False
        assert final["error"] == 'Error: token exchange failed: oauth2: "invalid_grant" "Bad Request"'
    # the code is not kept: not in the answer, not on the flow
    assert code not in json.dumps(final) and code not in json.dumps({k: str(v) for k, v in vars(flow).items()})


def test_a_code_with_no_sign_in_waiting_goes_nowhere(home, tmp_path):
    flow = AgyLoginFlow(lambda: "agy", tmp_path)
    answer = play(lambda: flow.submit("4/0AbCdEf-authorization-code"))
    assert answer["error"].startswith("No sign-in is waiting") and answer["state"] == "idle"
