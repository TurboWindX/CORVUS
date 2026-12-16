"""Synthetic credentials only. Child processes run an inert Python fixture."""

import asyncio
import json
import os
import sys

import pytest

from turboharness.agy_cli import AgyLoginFlow
from turboharness.assistant import Brain, ClaudeOAuthFlow
from turboharness.codex_cli import CODEX_BEARER_ENV, CodexLoginFlow


_CHILD = """
import json, os, sys, time
names = sorted(k for k, v in os.environ.items() if v.startswith("fixture-marker-"))
print(json.dumps(names), flush=True)
if sys.argv[1] == "cancel":
    time.sleep(30)
sys.exit(7 if sys.argv[1] == "fail" else 0)
"""


@pytest.mark.parametrize("mode", ["success", "fail", "cancel"])
def test_real_child_receives_only_its_provider_markers(tmp_path, monkeypatch, caplog, mode):
    for key in ("TH_MCP_TOKEN", "UNRELATED_PRIVATE_VALUE", "CLAUDE_CODE_OAUTH_TOKEN", "CODEX_API_KEY"):
        monkeypatch.setenv(key, "fixture-marker-" + key)
    brain = Brain(tmp_path / "ws", tmp_path / "state", allow_third_party=True)
    cases = [
        (brain._env("anthropic"), ["CLAUDE_CODE_OAUTH_TOKEN"]),
        (brain.codex_env(bearer_token="fixture-marker-scoped"), sorted([CODEX_BEARER_ENV, "CODEX_API_KEY"])),
        (brain.agy_env(), []),
        (ClaudeOAuthFlow(brain)._login_env(), []),
    ]
    async def check(env, expected):
        child = await asyncio.create_subprocess_exec(
            sys.executable, "-I", "-c", _CHILD, mode, cwd=tmp_path, env=env,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            # Confirm the environment arrived before requesting cancellation.
            line = await asyncio.wait_for(child.stdout.readline(), 10)
            assert json.loads(line) == expected
            if mode == "cancel":
                assert child.returncode is None
                child.terminate()
            out, err = await asyncio.wait_for(child.communicate(), 10)
            assert not out and not err
            if mode == "cancel":
                assert child.returncode != 0
            else:
                assert child.returncode == (7 if mode == "fail" else 0)
        finally:
            if child.returncode is None:
                child.kill()
                await child.wait()

    async def run():
        for env, expected in cases:
            await check(env, expected)

    asyncio.run(run())
    assert "fixture-marker-" not in caplog.text
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert b"fixture-marker-" not in path.read_bytes()


def test_child_environments_expose_only_the_selected_provider(tmp_path, monkeypatch):
    names = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_BEARER_TOKEN_BEDROCK",
             "TH_ASSISTANT_OPENAI_API_KEY", "TH_ASSISTANT_FUTURE_TOKEN", "OPENROUTER_API_KEY",
             "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "GEMINI_API_KEY", "GOOGLE_API_KEY",
             "CODEX_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "OPENAI_API_KEY", CODEX_BEARER_ENV, "TH_MCP_TOKEN",
             "UNRELATED_PRIVATE_VALUE")
    for name in names:
        monkeypatch.setenv(name, "synthetic-" + name)
    brain = Brain(tmp_path / "ws", tmp_path / "state", allow_third_party=True)
    flows = [ClaudeOAuthFlow(brain), CodexLoginFlow(lambda: "codex", tmp_path),
             AgyLoginFlow(lambda: "agy", tmp_path)]
    for flow in flows:
        env = flow._login_env()
        assert env["BROWSER"] == "false" and env["PATH"] == os.environ["PATH"]
        assert not any(value.startswith("synthetic-") for value in env.values())
    assert not set(names).intersection(brain.agy_env())
    assert set(names).intersection(brain._env("anthropic")) == {"CLAUDE_CODE_OAUTH_TOKEN"}
    assert set(names).intersection(brain._env("bedrock")) == {"AWS_BEARER_TOKEN_BEDROCK"}
    codex = brain.codex_env(bearer_token="scoped")
    assert set(names).intersection(codex) == {"CODEX_API_KEY", CODEX_BEARER_ENV}
    assert codex[CODEX_BEARER_ENV] == "scoped"
    assert CODEX_BEARER_ENV not in brain.codex_env(bearer_token="")
    monkeypatch.delenv("AWS_BEARER_TOKEN_BEDROCK")
    assert set(names).intersection(brain._env("bedrock")) == {
        "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"}


def test_validation_error_omits_rejected_secret():
    from pydantic import TypeAdapter, ValidationError
    from turboharness.playbooks.engine import PlaybookEngine

    value = "synthetic-sensitive-value"
    try:
        TypeAdapter(int).validate_python(value)
    except ValidationError as exc:
        assert value in str(exc)
        message = PlaybookEngine._failure_text(exc, {"password": value})
        assert message and value not in message and "input_value" not in message
    else:
        raise AssertionError("expected a validation error")


def test_version_probes_get_no_credentials(tmp_path, monkeypatch):
    monkeypatch.setenv("TH_MCP_TOKEN", "synthetic-token")
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "synthetic-token")
    brain = Brain(tmp_path / "ws", tmp_path / "state")
    brain.claude = brain.codex = brain.agy = sys.executable
    seen = []

    class Result:
        returncode = 0

        async def communicate(self):
            return b"1.5.30", b""

    async def fake(*args, **kwargs):
        seen.append(kwargs["env"])
        return Result()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake)
    asyncio.run(brain.probe())
    assert len(seen) == 3
    assert all("synthetic-token" not in env.values() for env in seen)
