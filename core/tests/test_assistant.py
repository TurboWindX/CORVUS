import asyncio
import json
import os
import signal
import sys
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest

from turboharness.assistant import Brain, ClaudeOAuthFlow, ModelError, _OAUTH_URL_RE, _strip_ansi, reduce

from test_api import client, sign_in

FAKE = str(Path(__file__).with_name("fake_claude.py"))


class FakeBrain(Brain):
    """Same arguments as the real thing, handed to a script that plays Claude Code."""

    def command(self):
        self.last_command = super().command()
        return [sys.executable, FAKE, *self.last_command[1:]]


def make(tmp_path, **kw) -> FakeBrain:
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    return FakeBrain(workspace=workspace, state_dir=tmp_path / "state", **kw)


async def turn(brain: Brain, text: str) -> list[dict]:
    before = brain.seq
    brain.start(text)
    await asyncio.wait_for(brain.task, 30)
    return [event for event in brain.events if event["seq"] > before]


@pytest.mark.parametrize("provider", ["anthropic", "codex"])
@pytest.mark.parametrize("stubborn", [False, True])
def test_stop_reaps_cli_group_even_if_leader_exits(tmp_path, monkeypatch, provider, stubborn):
    monkeypatch.setenv("CODEX_API_KEY", "test")
    async def run():
        brain = make(tmp_path, allow_third_party=True)
        brain.set_model(provider, "test")
        proc = Mock(pid=31111, returncode=None)
        proc.stdout = asyncio.StreamReader()
        proc.stderr = asyncio.StreamReader()
        reading = asyncio.Event()
        exited = asyncio.Event()
        proc.stdin.drain = AsyncMock(side_effect=reading.set)
        proc.wait = AsyncMock(side_effect=exited.wait)

        spawn = AsyncMock(return_value=proc)
        monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
        signals = []
        alive = True
        def signal_group(pid, sig):
            nonlocal alive
            assert pid == proc.pid
            if not alive:
                raise ProcessLookupError
            if sig == 0:
                return
            signals.append(sig)
            proc.returncode = -sig
            exited.set()
            if not stubborn or sig == signal.SIGKILL:
                alive = False
                proc.stdout.feed_eof()
                proc.stderr.feed_eof()

        monkeypatch.setattr("turboharness.codex_cli._POSIX_GROUPS", True)
        monkeypatch.setattr("turboharness.codex_cli.CLI_STOP_GRACE", 0.02)
        monkeypatch.setattr(signal, "SIGKILL", 9, raising=False)
        monkeypatch.setattr(os, "killpg", signal_group, raising=False)
        brain.start("wait")
        await asyncio.wait_for(reading.wait(), 2)
        brain.start("queued")
        assert await asyncio.wait_for(brain.stop(), 2)
        assert spawn.call_args.kwargs["start_new_session"]
        assert signals == ([signal.SIGTERM, signal.SIGKILL] if stubborn else [signal.SIGTERM])
        assert proc.wait.await_count and not alive
        assert not brain.busy and not brain.queued and brain.proc is None
        assert [e["error"] for e in brain.events if e["kind"] == "done"] == ["stopped by the operator"]
    asyncio.run(run())


def test_claude_resume_preserves_cost_high_after_lower_snapshot(tmp_path, monkeypatch):
    from test_codex_cli import _mock_cli

    async def run():
        for cost, expected in [(2.5, 2.5), (1, 0), (3, 0.5)]:
            brain = make(tmp_path)
            _mock_cli(monkeypatch, [{"session_id": "a", "type": "result",
                                     "total_cost_usd": cost, "usage": {"input_tokens": 10}}])
            await brain._turn("hello")
            assert brain.events[-1]["cost_usd"] == expected
        assert brain.usage["input_tokens"] == 30
        assert brain.usage["cost_usd"] == 3
        saved = json.loads(brain._usage_file.read_text(encoding="utf-8"))
        assert saved["_session_costs"] == {"a": 3}
    asyncio.run(run())


def test_stop_during_spawn_reaps_unpublished_process(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEX_API_KEY", "test")
    async def run():
        brain = make(tmp_path, allow_third_party=True)
        brain.set_model("codex", "test")
        spawning, release, exited = asyncio.Event(), asyncio.Event(), asyncio.Event()
        proc = Mock(returncode=None)
        proc.stdout = asyncio.StreamReader()
        proc.stderr = asyncio.StreamReader()
        proc.wait = AsyncMock(side_effect=exited.wait)

        def terminate():
            proc.returncode = 1
            proc.stdout.feed_eof()
            proc.stderr.feed_eof()
            exited.set()

        proc.terminate.side_effect = terminate
        async def spawn(*args, **kwargs):
            spawning.set()
            await release.wait()
            return proc

        monkeypatch.setattr("turboharness.codex_cli._POSIX_GROUPS", False)
        monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
        brain.start("wait")
        await asyncio.wait_for(spawning.wait(), 2)
        assert brain.proc is None
        stopping = asyncio.create_task(brain.stop())
        await asyncio.sleep(0)
        release.set()
        assert await asyncio.wait_for(stopping, 2)
        proc.terminate.assert_called_once()
        proc.wait.assert_awaited()
        assert not brain.busy and brain.events[-1]["error"] == "stopped by the operator"
    asyncio.run(run())


def test_stream_lines_become_gui_events():
    said = reduce({"type": "assistant", "message": {"content": [
        {"type": "text", "text": "  "},
        {"type": "text", "text": "hello"},
        {"type": "tool_use", "id": "t1", "name": "mcp__turboharness__coverage", "input": {}},
        {"type": "tool_use", "id": "t2", "name": "Bash", "input": {"command": "nmap 10.0.0.1"}},
    ]}})
    assert [e["kind"] for e in said] == ["text", "tool", "tool"]
    assert said[1]["name"] == "coverage" and said[1]["harness"] is True
    assert said[2]["name"] == "Bash" and said[2]["harness"] is False  # shown for what it is
    answer = reduce({"type": "user", "message": {"content": [
        {"type": "tool_result", "tool_use_id": "t2", "is_error": True, "content": "permission denied"},
    ]}})
    assert answer == [{"kind": "tool_result", "id": "t2", "ok": False, "text": "permission denied"}]
    assert reduce({"type": "user", "message": {"content": "plain text from the operator"}}) == []
    done = reduce({"type": "result", "subtype": "success", "is_error": False, "result": "ok", "num_turns": 3})
    assert done[-1]["kind"] == "done" and done[-1]["ok"] and done[-1]["turns"] == 3
    failed = reduce({"type": "result", "subtype": "error_max_turns", "is_error": True, "errors": ["too many turns"],
                     "permission_denials": [{"tool_name": "Bash"}]})
    assert failed[0] == {"kind": "notice", "text": "Refused, not a harness tool: Bash."}
    assert failed[1]["ok"] is False and failed[1]["error"] == "too many turns"
    down = reduce({"type": "system", "subtype": "init", "mcp_servers": [{"name": "turboharness", "status": "failed"}]})
    assert "no harness tools" in down[0]["text"]
    assert reduce({"type": "system", "subtype": "init", "mcp_servers": [{"name": "turboharness", "status": "connected"}]}) == []
    long = reduce({"type": "assistant", "message": {"content": [{"type": "text", "text": "x" * 50000}]}})[0]["text"]
    assert len(long) < 21000 and "more characters not shown" in long


def test_a_conversation_runs_and_is_kept(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-should-never-reach-the-child")

    async def scenario():
        brain = make(tmp_path)
        first = await turn(brain, "scan 10.2.10.0/24")
        assert [e["kind"] for e in first] == ["user", "text", "tool", "tool_result", "text", "done"]
        assert first[1]["text"] == "heard: scan 10.2.10.0/24 | resumed=False | key=False"  # no API key in the child
        assert first[2]["name"] == "propose_scan" and first[3]["text"] == "plan p-1 created" and first[5]["ok"]
        argv = brain.last_command
        assert argv[argv.index("--tools") + 1] == ""  # none of Claude Code's own tools
        assert argv[argv.index("--allowedTools") + 1] == "mcp__turboharness"
        assert argv[argv.index("--permission-mode") + 1] == "dontAsk"
        assert "--strict-mcp-config" in argv and "--resume" not in argv and "scan 10.2.10.0/24" not in argv
        assert not brain.busy and brain.session == "11111111-1111-4111-8111-111111111111"

        second = await turn(brain, "-p looks like a flag")  # goes in on stdin, so it is just text
        assert second[1]["text"].startswith("heard: -p looks like a flag | resumed=True")
        assert brain.last_command[-2:] == ["--resume", "11111111-1111-4111-8111-111111111111"]

        again = make(tmp_path)  # the container restarted: the conversation is still there
        assert [e["seq"] for e in again.events] == list(range(1, 13)) and again.session == brain.session
        assert again.state(after=10)["events"] == again.events[10:]

        await again.reset()
        assert again.session == "" and [e["kind"] for e in again.events] == ["notice"]
        assert len(list((tmp_path / "state").glob("transcript-*.jsonl"))) == 1  # set aside, not deleted

    asyncio.run(scenario())


def test_turns_end_with_a_reason(tmp_path):
    async def scenario():
        brain = make(tmp_path)
        crashed = await turn(brain, "crash")
        assert crashed[-1]["kind"] == "done" and not crashed[-1]["ok"]
        assert "exit 3" in crashed[-1]["error"] and "Login expired" in crashed[-1]["error"]
        refused = await turn(brain, "budget")
        assert refused[-1]["error"] == "too many turns"

        assert brain.start("slow") == "started"
        # a harness (auto) message is still refused while a turn runs
        with pytest.raises(RuntimeError, match="still working"):
            brain.start("auto nudge", origin="harness")
        # an operator message is queued instead of refused, and shows as a queued event
        assert brain.start("do this next") == "queued"
        assert brain.queued == "do this next"
        assert brain.events[-1]["kind"] == "queued" and brain.state()["queued"] is True
        await asyncio.sleep(1.0)
        assert brain.busy and await brain.stop()
        assert brain.queued == ""  # stopping clears the queue; nothing is auto-sent
        await asyncio.wait_for(brain.task, 15)
        assert brain.events[-1]["error"] == "stopped by the operator" and not brain.busy
        assert not await brain.stop()

    asyncio.run(scenario())


def test_a_message_queued_during_a_turn_is_sent_when_it_ends(tmp_path):
    async def scenario():
        brain = make(tmp_path)
        assert brain.start("first") == "started"
        assert brain.start("second") == "queued"  # queued while the first turn runs
        first = brain.task
        await asyncio.wait_for(first, 15)  # first turn ends; its tail auto-sends what was queued
        assert brain.queued == "" and brain.task is not first
        await asyncio.wait_for(brain.task, 15)  # the queued turn runs to completion on its own
        users = [event["text"] for event in brain.events if event["kind"] == "user"]
        assert users == ["first", "second"] and not brain.busy

    asyncio.run(scenario())


def test_only_the_operator_talks_to_the_assistant(settings, runner):
    c = client(settings, runner)
    assert c.get("/api/assistant").json() == {"configured": False}  # no assistant container in this set-up
    assert c.post("/api/assistant/turn", json={"text": "scan"}).status_code == 401
    assert c.post("/api/assistant/stop").status_code == 401
    assert c.post("/api/assistant/reset").status_code == 401
    assert c.post("/api/assistant/config", json={"allow_third_party": True}).status_code == 401
    assert c.post("/api/assistant/test", json={}).status_code == 401
    assert c.get("/api/assistant/oauth/status").status_code == 401
    assert c.post("/api/assistant/oauth/start").status_code == 401
    assert c.post("/api/assistant/oauth/code", json={"code": "abc"}).status_code == 401
    assert c.post("/api/assistant/oauth/cancel").status_code == 401
    assert c.post("/api/assistant/oauth/logout").status_code == 401

    there = client(settings.model_copy(update={"assistant_url": "http://127.0.0.1:9"}), runner)
    sign_in(there)
    state = there.get("/api/assistant").json()
    assert state["configured"] and state["reachable"] is False and "unreachable" in state["problem"]
    headers = {"X-Operator-Token": there.token}
    assert there.post("/api/assistant/turn", json={"text": "  "}, headers=headers).status_code == 400
    assert there.post("/api/assistant/turn", json={"text": "scan"}, headers=headers).status_code == 502
    assert not [r for r in there.harness.evidence.read() if r["kind"] == "assistant_prompt"]  # nothing sent, nothing logged


def test_default_model_is_anthropic_subscription_and_adds_no_flag(tmp_path):
    brain = make(tmp_path)
    assert (brain.provider, brain.model) == ("anthropic", "")
    assert "--model" not in brain.command()  # no flag => Claude Code's own default
    avail = brain.available()
    assert avail["third_party_allowed"] is False
    # third-party providers are hidden entirely until the operator opts in
    assert [p["name"] for p in avail["providers"]] == ["anthropic"]


def test_switching_model_adds_the_flag_and_survives_restart(tmp_path):
    brain = make(tmp_path)
    brain.set_model("anthropic", "sonnet")
    argv = brain.command()
    assert argv[argv.index("--model") + 1] == "sonnet"
    # the choice is persisted: a restarted container keeps it
    again = make(tmp_path)
    assert (again.provider, again.model) == ("anthropic", "sonnet")


def test_third_party_providers_are_gated_and_need_creds(tmp_path, monkeypatch):
    # Off by default: even a valid name is refused, nothing leaves Anthropic.
    locked = make(tmp_path)
    with pytest.raises(ModelError):
        locked.set_model("glm", "glm-4.6")

    # Opt in, but with no endpoint/token the provider is offered yet not ready.
    monkeypatch.delenv("TH_ASSISTANT_GLM_BASE_URL", raising=False)
    monkeypatch.delenv("TH_ASSISTANT_GLM_TOKEN", raising=False)
    opted = make(tmp_path / "b", allow_third_party=True)
    glm = next(p for p in opted.available()["providers"] if p["name"] == "glm")
    assert glm["third_party"] and not glm["ready"] and "TH_ASSISTANT_GLM" in glm["reason"]
    with pytest.raises(ModelError):
        opted.set_model("glm", "glm-4.6")  # missing creds
    with pytest.raises(ModelError):
        opted.set_model("glm", "")  # third party needs an explicit model id

    # With endpoint + token present it becomes usable and shapes the child's env.
    monkeypatch.setenv("TH_ASSISTANT_GLM_BASE_URL", "https://example.test/anthropic")
    monkeypatch.setenv("TH_ASSISTANT_GLM_TOKEN", "tok-xyz")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-should-be-dropped")
    ready = make(tmp_path / "c", allow_third_party=True)
    ready.set_model("glm", "glm-4.6")
    env = ready._env()
    assert env["ANTHROPIC_BASE_URL"] == "https://example.test/anthropic"
    assert env["ANTHROPIC_AUTH_TOKEN"] == "tok-xyz"
    assert "ANTHROPIC_API_KEY" not in env  # a stray key still never reaches the child

    # Switching back to the subscription clears the third-party env.
    ready.set_model("anthropic", "opus")
    back = ready._env()
    assert "ANTHROPIC_BASE_URL" not in back and "ANTHROPIC_AUTH_TOKEN" not in back


def test_bad_model_id_is_refused(tmp_path):
    brain = make(tmp_path)
    with pytest.raises(ModelError):
        brain.set_model("anthropic", "has spaces")
    with pytest.raises(ModelError):
        brain.set_model("nope", "sonnet")


def test_the_answer_is_visible_while_it_is_being_written(tmp_path):
    async def go():
        brain = make(tmp_path)
        brain.start("stream")
        for _ in range(300):
            if brain.state()["partial"] == "Three hosts answered.":
                break
            await asyncio.sleep(0.02)
        during = brain.state()
        assert during["partial"] == "Three hosts answered." and during["busy"]  # thinking text is not part of it
        assert [e["kind"] for e in during["events"]] == ["user"]  # nothing is an event before the message is whole
        await asyncio.wait_for(brain.task, 30)
        after = brain.state()
        assert after["partial"] == "" and not after["busy"]
        assert [e["kind"] for e in after["events"]] == ["user", "text", "done"] and after["events"][1]["text"] == "Three hosts answered."
        assert "--include-partial-messages" in brain.last_command

    asyncio.run(go())


def test_in_gui_provider_config_persistence_and_local_ollama(tmp_path, monkeypatch):
    monkeypatch.delenv("CLAUDE_CODE_OAUTH_TOKEN", raising=False)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "empty-claude-home"))

    brain = make(tmp_path)
    assert brain.signed_in() is False

    # Local Ollama works WITHOUT enabling third-party providers (data stays local).
    avail = brain.update_config(
        provider="ollama",
        base_url="http://host.docker.internal:11434/",
        activate=True,
        model="qwen3-coder",
    )
    assert avail["third_party_allowed"] is False
    assert avail["provider"] == "ollama"
    assert avail["model"] == "qwen3-coder"
    assert brain.signed_in() is True
    env = brain._env()
    assert env["ANTHROPIC_BASE_URL"] == "http://host.docker.internal:11434"
    assert env["ANTHROPIC_AUTH_TOKEN"] == "ollama"
    assert "ANTHROPIC_API_KEY" not in env

    # Direct Anthropic API key mode passes ANTHROPIC_API_KEY only when explicitly activated.
    brain.update_config(provider="anthropic_api", token="sk-ant-explicit-key", activate=True, model="sonnet")
    api_env = brain._env()
    assert api_env["ANTHROPIC_API_KEY"] == "sk-ant-explicit-key"
    assert "ANTHROPIC_BASE_URL" not in api_env
    # Returned catalog must NEVER expose the saved token value.
    serialized = str(brain.available())
    assert "sk-ant-explicit-key" not in serialized

    # Opt in to third-party providers via GUI config and activate Z.ai GLM; survives restart.
    brain.update_config(
        allow_third_party=True,
        provider="glm",
        base_url="https://api.z.ai/api/anthropic",
        token="zai-secret-token",
        activate=True,
        model="glm-4.7",
    )
    assert brain.signed_in() is True
    assert brain._env()["ANTHROPIC_BASE_URL"] == "https://api.z.ai/api/anthropic"
    assert brain._env()["ANTHROPIC_AUTH_TOKEN"] == "zai-secret-token"
    assert "zai-secret-token" not in str(brain.available())

    restarted = make(tmp_path)
    assert restarted.allow_third_party is True
    assert (restarted.provider, restarted.model) == ("glm", "glm-4.7")
    assert restarted.signed_in() is True

    # Turning third-party off falls back safely to anthropic subscription.
    restarted.update_config(allow_third_party=False)
    assert restarted.provider == "anthropic"
    assert restarted.signed_in() is False


def test_bedrock_config_and_bad_url_validation(tmp_path):
    brain = make(tmp_path)
    with pytest.raises(ModelError, match="http://"):
        brain.update_config(provider="ollama", base_url="file:///etc/passwd")

    brain.update_config(
        allow_third_party=True,
        provider="bedrock",
        aws_region="us-east-1",
        token="bedrock-bearer-123",
        activate=True,
        model="us.anthropic.claude-sonnet-4-6-v1:0",
    )
    env = brain._env()
    assert env["CLAUDE_CODE_USE_BEDROCK"] == "1"
    assert env["AWS_REGION"] == "us-east-1"
    assert env["AWS_BEARER_TOKEN_BEDROCK"] == "bedrock-bearer-123"
    assert "bedrock-bearer-123" not in str(brain.available())


def test_claude_oauth_url_extraction_and_code_guard(tmp_path, monkeypatch):
    monkeypatch.delenv("CLAUDE_CODE_OAUTH_TOKEN", raising=False)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude-cfg"))

    raw = "\x1b[1mOpening browser to sign in…\x1b[0m\r\nIf the browser didn't open, visit:\r\nhttps://claude.ai/oauth/authorize?abc123_XYZ-9\r\nPaste code here > "
    cleaned = _strip_ansi(raw)
    m = _OAUTH_URL_RE.search(cleaned)
    assert m and m.group(0) == "https://claude.ai/oauth/authorize?abc123_XYZ-9"

    brain = make(tmp_path)
    flow = ClaudeOAuthFlow(brain)
    assert flow.status()["state"] == "idle" and flow.status()["signed_in"] is False

    async def checks():
        with pytest.raises(ModelError, match="no active sign-in"):
            await flow.submit_code("valid-code")
        with pytest.raises(ModelError, match="plain text"):
            await flow.submit_code("bad\ncode")
        # Logout removes credentials cleanly
        cred = tmp_path / "claude-cfg" / ".credentials.json"
        cred.parent.mkdir(parents=True, exist_ok=True)
        cred.write_text('{"access_token":"x"}', encoding="utf-8")
        assert flow.status()["signed_in"] is True
        await flow.logout()
        assert not cred.exists()
        assert flow.status()["signed_in"] is False

    asyncio.run(checks())
