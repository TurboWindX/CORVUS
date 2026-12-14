"""Tests for OpenAI Codex CLI (ChatGPT subscription) runtime, device-auth login, and Crow execution."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest

from turboharness.assistant import Brain, PROVIDERS
from turboharness.codex_cli import (
    CODEX_BEARER_ENV,
    CODEX_DISABLED_FEATURES,
    CodexLoginFlow,
    build_codex_argv,
    codex_item_problem,
    codex_signed_in,
    normalize_codex_event,
    parse_device_auth,
)
from turboharness.workers import CrowTask, Murder


def test_codex_provider_registered_with_codex_cli_runtime():
    assert "codex" in PROVIDERS
    spec = PROVIDERS["codex"]
    assert spec.runtime == "codex_cli"
    assert spec.category == "subscription"
    assert spec.third_party is True
    assert spec.needs_model is False


def test_build_codex_argv_hardens_sandbox_and_disables_builtin_tools():
    argv = build_codex_argv(
        binary="/usr/local/bin/codex",
        model="gpt-5.4",
        mcp_url="http://127.0.0.1:8787/mcp",
        bearer_env_var=CODEX_BEARER_ENV,
        session_id=None,
        ephemeral=True,
    )
    assert argv[:2] == ["/usr/local/bin/codex", "exec"]
    assert "--json" in argv
    assert "--ephemeral" in argv
    assert "--ignore-user-config" in argv
    assert "--ignore-rules" in argv
    assert "--skip-git-repo-check" in argv
    assert "--sandbox" in argv and "read-only" in argv
    assert 'web_search="disabled"' in argv
    assert 'mcp_servers.turboharness.url="http://127.0.0.1:8787/mcp"' in argv
    assert f'mcp_servers.turboharness.bearer_token_env_var="{CODEX_BEARER_ENV}"' in argv
    for feat in CODEX_DISABLED_FEATURES:
        idx = [i for i, tok in enumerate(argv) if tok == "--disable" and i + 1 < len(argv) and argv[i + 1] == feat]
        assert idx, f"expected --disable {feat} in argv"
    assert argv[-3:] == ["-m", "gpt-5.4", "-"]

    # Resume omits --sandbox (exec resume reads sandbox_mode via -c) and appends session_id before "-"
    res = build_codex_argv(
        binary="/usr/local/bin/codex",
        model="",
        mcp_url="http://127.0.0.1:8787/mcp",
        session_id="0199a0b1-1234-7000-8000-000000000001",
    )
    assert res[:3] == ["/usr/local/bin/codex", "exec", "resume"]
    assert "--sandbox" not in res
    assert 'sandbox_mode="read-only"' in res
    assert res[-2:] == ["0199a0b1-1234-7000-8000-000000000001", "-"]


def test_codex_argv_makes_corvus_tools_direct_calls_and_runs_no_code_of_the_models():
    fresh = build_codex_argv(model="gpt-6.3-astra", mcp_url="http://core:8787/mcp", bearer_env_var=CODEX_BEARER_ENV)
    resumed = build_codex_argv(mcp_url="http://core:8787/mcp", session_id="0199a0b1-1234-7000-8000-000000000001")
    for argv in (fresh, resumed):
        settings = [argv[i + 1] for i, tok in enumerate(argv) if tok == "-c"]
        disabled = [argv[i + 1] for i, tok in enumerate(argv) if tok == "--disable"]
        # the CLI has nobody to ask in `exec`: the tools of the CORVUS server, and of it alone, are not put to a human
        assert 'mcp_servers.turboharness.default_tools_approval_mode="approve"' in settings
        # and a run that cannot reach CORVUS is to end with an error, not go on with no tools
        assert "mcp_servers.turboharness.required=true" in settings
        assert not any(s.startswith(("approval_policy", "approvals_reviewer")) for s in settings)
        assert sum("approval" in s for s in settings) == 1
        # plain function calls for the CORVUS tools, and the program that would run the model's own code is off
        assert 'features.code_mode.direct_only_tool_namespaces=["mcp__turboharness"]' in settings
        assert {"code_mode_host", "view_image", "goals"} <= set(disabled)
        assert "code_mode_host" in CODEX_DISABLED_FEATURES
        # subagents are switched off by their own key: the model's catalog entry overrides the feature flag
        assert "agents.enabled=false" in settings and "multi_agent" in disabled
        assert 'sandbox_mode="read-only"' in settings and 'web_search="disabled"' in settings
        # the whole workspace guide is read: the CLI's own limit cut it short
        guide = Path(__file__).resolve().parents[2] / "operator" / "CLAUDE.md"
        limit = next(int(s.split("=", 1)[1]) for s in settings if s.startswith("project_doc_max_bytes="))
        assert limit >= 2 * guide.stat().st_size


def test_the_image_does_not_carry_the_program_that_runs_the_models_code():
    dockerfile = (Path(__file__).resolve().parents[1] / "Dockerfile").read_text(encoding="utf-8")
    code = [line for line in dockerfile.splitlines() if not line.lstrip().startswith("#")]
    assert any("codex-x86_64-unknown-linux-musl" in line for line in code)
    assert not any("code-mode-host" in line for line in code)


def test_an_item_of_the_codex_stream_is_harmless_only_when_it_is_known_to_be():
    for item in (
        {"type": "agent_message", "text": "hello"},
        {"type": "reasoning", "text": "..."},
        {"type": "todo_list", "items": []},
        {"type": "error", "message": "Code Mode is unavailable because code-mode host is disabled."},
        {"type": "mcp_tool_call", "server": "turboharness", "tool": "resume_brief", "status": "completed"},
    ):
        assert codex_item_problem(item) is None, item
    # every one of these was seen from the real CLI at 0.177.3, or is a kind its stream can carry
    assert codex_item_problem({"type": "file_change", "changes": [{"path": "/tmp/x", "kind": "add"}]}) == "file_change"
    assert codex_item_problem({"type": "collab_tool_call", "tool": "spawn_agent"}) == "collab_tool_call spawn_agent"
    assert codex_item_problem({"type": "command_execution", "command": "id"}) == "command_execution"
    assert codex_item_problem({"type": "web_search", "query": "x"}) == "web_search"
    assert codex_item_problem({"type": "mcp_tool_call", "server": "codex", "tool": "list_mcp_resources"}) == "mcp_tool_call codex/list_mcp_resources"
    assert codex_item_problem({"type": "mcp_tool_call", "tool": "x"}) == "mcp_tool_call ?/x"
    assert codex_item_problem({"type": "a_kind_of_a_later_version"}) == "a_kind_of_a_later_version"
    assert codex_item_problem({}) == "an item with no type" and codex_item_problem("text") == "an item that is not an object"


def test_normalize_codex_events_full_turn():
    sid, partial, lines = normalize_codex_event({"type": "thread.started", "thread_id": "thr-123"})
    assert sid == "thr-123"
    assert partial is None
    assert lines == [{"type": "system", "session_id": "thr-123"}]

    _, partial2, lines2 = normalize_codex_event(
        {"type": "item.updated", "item": {"type": "agent_message", "text": "Checking hosts..."}}
    )
    assert partial2 == "Checking hosts..."
    assert lines2 == []

    _, _, lines3 = normalize_codex_event(
        {
            "type": "item.started",
            "item": {
                "id": "call-1",
                "type": "mcp_tool_call",
                "server": "turboharness",
                "tool": "resume_brief",
                "arguments": {"limit": 5},
            },
        }
    )
    assert lines3[0]["type"] == "assistant"
    assert lines3[0]["message"]["content"][0]["name"] == "mcp__turboharness__resume_brief"

    _, _, lines4 = normalize_codex_event(
        {
            "type": "item.completed",
            "item": {
                "id": "call-1",
                "type": "mcp_tool_call",
                "result": {"content": [{"type": "text", "text": '{"ok": true}'}]},
            },
        }
    )
    assert lines4[0]["type"] == "user"
    assert lines4[0]["message"]["content"][0]["content"] == '{"ok": true}'

    _, _, lines5 = normalize_codex_event(
        {
            "type": "turn.completed",
            "usage": {"input_tokens": 120, "cached_input_tokens": 30, "output_tokens": 45},
        }
    )
    assert lines5[0]["type"] == "result"
    assert lines5[0]["is_error"] is False
    assert lines5[0]["usage"] == {
        "input_tokens": 120,
        "cache_read_input_tokens": 30,
        "output_tokens": 45,
    }


def test_parse_device_auth_and_signed_in_detection(tmp_path: Path, monkeypatch):
    sample = (
        "\x1b[32mFollow these steps to sign in with ChatGPT:\x1b[0m\n"
        "1. Open this link in your browser:\n"
        "   https://auth.openai.com/codex/device\n"
        "2. Enter this one-time code (expires in 15 minutes)\n"
        "   XTR2-LTRDG\n"
    )
    url, code = parse_device_auth(sample)
    assert url == "https://auth.openai.com/codex/device"
    assert code == "XTR2-LTRDG"

    codex_dir = tmp_path / ".codex"
    monkeypatch.setenv("CODEX_HOME", str(codex_dir))
    monkeypatch.delenv("CODEX_API_KEY", raising=False)
    assert codex_signed_in() is False

    codex_dir.mkdir()
    (codex_dir / "auth.json").write_text(
        json.dumps({"tokens": {"access_token": "tok-abc", "refresh_token": "ref-xyz"}}),
        encoding="utf-8",
    )
    assert codex_signed_in() is True


def test_brain_codex_turn_and_murder_crow_codex(tmp_path: Path, monkeypatch):
    async def _run() -> None:
        codex_dir = tmp_path / ".codex"
        codex_dir.mkdir()
        (codex_dir / "auth.json").write_text(json.dumps({"tokens": {"access_token": "tok"}}), encoding="utf-8")
        monkeypatch.setenv("CODEX_HOME", str(codex_dir))

        brain = Brain(tmp_path / "ws", tmp_path / "state", allow_third_party=True)
        brain.set_model("codex", "gpt-5.4")
        assert brain.signed_in() is True
        assert brain.available()["codex_signed_in"] is True

        codex_jsonl = [
            {"type": "thread.started", "thread_id": "codex-thr-99"},
            {
                "type": "item.started",
                "item": {
                    "id": "c1",
                    "type": "mcp_tool_call",
                    "server": "turboharness",
                    "tool": "resume_brief",
                    "arguments": {},
                },
            },
            {
                "type": "item.completed",
                "item": {
                    "id": "c1",
                    "type": "mcp_tool_call",
                    "server": "turboharness",
                    "tool": "resume_brief",
                    "result": {"content": [{"type": "text", "text": '{"hosts": 3}'}]},
                },
            },
            {"type": "item.completed", "item": {"id": "m1", "type": "agent_message", "text": "Found 3 hosts."}},
            {"type": "turn.completed", "usage": {"input_tokens": 50, "cached_input_tokens": 10, "output_tokens": 20}},
        ]
        seen_env: list[dict] = []
        seen_argv: list[tuple] = []

        class _FakeProc:
            def __init__(self, lines):
                self._lines = [json.dumps(x).encode() + b"\n" for x in lines]
                self.returncode = 0

                class _Stdin:
                    def write(self, data): pass
                    async def drain(self): pass
                    def close(self): pass

                class _Stdout:
                    def __init__(self, items):
                        self._items = list(items)

                    def __aiter__(self):
                        return self

                    async def __anext__(self):
                        if not self._items:
                            raise StopAsyncIteration
                        return self._items.pop(0)

                    async def readline(self):
                        return self._items.pop(0) if self._items else b""

                class _Stderr:
                    async def read(self, size):
                        return b""

                    def __aiter__(self):
                        return self

                    async def __anext__(self):
                        raise StopAsyncIteration

                self.stdin = _Stdin()
                self.pid = 7123
                self.stdout = _Stdout(self._lines)
                self.stderr = _Stderr()

            async def wait(self):
                return 0

            def kill(self):
                pass

        async def fake_spawn(*args, **kwargs):
            seen_argv.append(args)
            seen_env.append(dict(kwargs.get("env") or {}))
            return _FakeProc(codex_jsonl)

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_spawn)
        if os.name == "posix":
            def process_gone(pid, sig):
                raise ProcessLookupError
            monkeypatch.setattr(os, "killpg", process_gone)

        # 1. Raven turn via Codex CLI remembers codex_session and emits normalized text/tool/done events
        await brain._turn("brief me")
        assert brain.codex_session == "codex-thr-99"
        kinds = [e["kind"] for e in brain.events]
        assert "tool" in kinds
        assert "text" in kinds
        assert "done" in kinds

        # 2. Murder Crow via Codex CLI passes per-crow bearer token in TH_CORVUS_MCP_TOKEN and runs --ephemeral
        murder = Murder(brain, spawn=fake_spawn)
        murder.set_role(provider="codex", model="gpt-5.4")
        rec = murder.dispatch(
            "m-codex",
            [CrowTask(name="scout", brief="Check hosts", addresses=["10.213.77.0/24"], tools=["resume_brief"])],
            tokens={"scout": "crow-lease-secret"},
        )
        await asyncio.sleep(0.15)
        crow = rec[0]
        assert crow.status == "done"
        assert crow.calls == 1
        assert "--ephemeral" in seen_argv[-1]
        assert seen_env[-1].get(CODEX_BEARER_ENV) == "crow-lease-secret"

    asyncio.run(_run())


def _mock_cli(monkeypatch, records, *, code=0, stderr=b""):
    """Feed actual asyncio pipe readers in chunks, honoring the driver's line limit."""
    async def spawn(*argv, **kwargs):
        proc = Mock(returncode=code)
        proc.stdin.drain = AsyncMock()
        proc.wait = AsyncMock(return_value=code)
        proc.stdout = asyncio.StreamReader(limit=kwargs["limit"])
        proc.stderr = asyncio.StreamReader(limit=kwargs["limit"])
        proc.stderr.feed_data(stderr)
        proc.stderr.feed_eof()
        data = b"\n".join(
            r if isinstance(r, bytes) else json.dumps(r, ensure_ascii=False).encode() for r in records
        )
        # End the first read inside a multibyte character whenever one is present.
        cut = data.index(b"\xc3") + 1 if b"\xc3" in data else len(data) // 2
        proc.stdout.feed_data(data[:cut])
        loop = asyncio.get_running_loop()
        loop.call_soon(proc.stdout.feed_data, data[cut:])
        loop.call_soon(proc.stdout.feed_eof)
        return proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    if os.name == "posix":
        monkeypatch.setattr(os, "killpg", Mock(side_effect=ProcessLookupError))


def test_resumed_codex_counts_only_new_usage_after_restart(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEX_API_KEY", "test")
    async def run():
        def load():
            return Brain(tmp_path / "ws", tmp_path / "state", allow_third_party=True)

        brain = load()
        brain.set_model("codex", "test")
        for total, cached, written, output, expected in [
            (100, 25, 6, 12, (100, 25, 6, 12)),
            (130, 30, 8, 20, (30, 5, 2, 8)),
            (130, 30, 8, 20, (0, 0, 0, 0)),
        ]:
            brain = load()
            _mock_cli(monkeypatch, [
                {"type": "thread.started", "thread_id": "thread-A"},
                {"type": "turn.completed", "usage": {
                    "input_tokens": total, "cached_input_tokens": cached,
                    "cache_write_input_tokens": written, "output_tokens": output,
                }},
            ])
            await brain._turn("hello")
            done = brain.events[-1]
            assert done["ok"] and done["cost_usd"] is None
            assert tuple(done[k] for k in (
                "input_tokens", "cache_read_tokens", "cache_creation_tokens", "output_tokens"
            )) == expected
        assert brain.usage["input_tokens"] == 130
        assert brain.usage["turns"] == 3
    asyncio.run(run())


def test_legacy_codex_resume_establishes_baseline_without_recharging_history(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEX_API_KEY", "test")
    async def run():
        brain = Brain(tmp_path / "ws", tmp_path / "state", allow_third_party=True)
        brain.set_model("codex", "test")
        brain._remember_codex("legacy")
        brain._usage_file.write_text('{"input_tokens":160}', encoding="utf-8")
        for snapshot, expected in [(0, 160), (120, 160), (145, 185)]:
            brain = Brain(tmp_path / "ws", tmp_path / "state", allow_third_party=True)
            _mock_cli(monkeypatch, [{"type": "turn.completed", "usage": {"input_tokens": snapshot}}])
            await brain._turn("hello")
            assert brain.usage["input_tokens"] == expected
    asyncio.run(run())


@pytest.mark.parametrize(("end", "code", "error"), [
    ([{"type": "turn.completed"}], 0, ""),
    ([{"type": "turn.completed"}], 7, "exit 7"),
    ([b'{"type":'], 0, "without a terminal result"),
    ([b"x" * 512], 0, "exceeds the stream size limit"),
])
def test_codex_stream_framing_and_terminal_errors(tmp_path, monkeypatch, end, code, error):
    monkeypatch.setenv("CODEX_API_KEY", "test")
    async def run():
        brain = Brain(tmp_path / "ws", tmp_path / "state", allow_third_party=True)
        brain.set_model("codex", "test")
        monkeypatch.setattr("turboharness.assistant.LINE_LIMIT", 256)
        _mock_cli(monkeypatch, [
            b"junk", b"[]", b"\xff", {"type": "item.completed", "item": {
                "type": "agent_message", "text": "café",
            }}, *end,
        ], code=code, stderr=b"x" * 4096 + b"diagnostic")
        await brain._turn("hello")
        assert [(e["kind"], e.get("text")) for e in brain.events] == [("text", "café"), ("done", None)]
        done = brain.events[-1]
        assert done["ok"] is (not error)
        assert error in done["error"]
        if code:
            assert done["error"].endswith("diagnostic") and len(done["error"]) < 1600
        assert brain.proc is None and not brain.busy
    asyncio.run(run())
