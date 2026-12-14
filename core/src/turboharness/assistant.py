"""The assistant: unmodified Claude Code, run headless in its own container, for the GUI's chat panel.

Why its own container
- The core holds the approval API in-process and the depot keys in memory.  The
  assistant is another process on another filesystem, reached over HTTP only, so
  what it can do to the harness is exactly what the MCP endpoint offers.
- It needs a way out to Anthropic.  The runner must have none but the egress adapter.

How
- This service sits next to the `claude` binary.  The core hands it the operator's
  message (POST /turn); it starts `claude -p` with stream-json output in the
  operator workspace and keeps what comes back, reduced to what the GUI shows, as
  a numbered list of events.  The GUI asks for "everything after number N".
- Claude Code gets none of its built-in tools (`--tools ""`): no shell, no file
  writes, no web fetch.  It has the harness MCP tools and nothing else, so the
  only place engagement data can go from here is the model.
- One conversation per engagement.  Its session id is kept on disk next to Claude
  Code's own session files, so the conversation survives a restart.
- The MCP endpoint answers to its loopback name only, so this service carries a
  loopback port to the core (plain TCP relay) and the workspace's .mcp.json is
  used unchanged.
- Sign-in is the operator's: `claude` once, by hand, in this container.  No API
  key: ANTHROPIC_API_KEY never reaches the child process.
- Model choice is the operator's too (GET/POST /model).  The default provider,
  `anthropic`, runs on that sign-in and sends engagement data only to Anthropic.
  Other providers (Bedrock, GLM, OpenRouter, a custom Anthropic-compatible
  endpoint) are THIRD PARTIES: the conversation leaves Anthropic, so they are
  offered only when this container has TH_ASSISTANT_ALLOW_THIRD_PARTY=1 and the
  provider's own endpoint/token env set.  See the Provider table below.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import json
import os
import re
import shutil
import time
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, Header, HTTPException
import httpx
from pydantic import BaseModel, Field

from . import model_list
from .agy_cli import (
    AgyEvents,
    AgyLoginFlow,
    AgyModelsError,
    agy_ambient_problem,
    agy_signed_in,
    agy_stdin,
    agy_version_problem,
    build_agy_argv,
    read_agy_models,
    read_agy_version,
    remove_agy_workspace,
    write_agy_workspace,
)
from .augur.types import NetGuardConfig
from .codex_cli import (
    CODEX_BEARER_ENV,
    CodexEvents,
    CodexLoginFlow,
    build_codex_argv,
    cli_process,
    cli_records,
    codex_signed_in,
    stream_tail,
)

MCP_SERVER = "turboharness"
TOOL_PREFIX = f"mcp__{MCP_SERVER}__"
KEEP_EVENTS = 4000  # in memory and offered to the GUI; the file on disk keeps everything
MAX_TEXT = 20000  # characters of one text block or tool answer kept in an event
LINE_LIMIT = 32 * 1024 * 1024  # one stream-json line can carry a whole tool answer
PARTIAL_LIMIT = 200_000  # characters of an answer in progress kept for the console
TOKEN_FIELDS = ("input_tokens", "output_tokens", "cache_read_tokens", "cache_creation_tokens")

_MODEL_RE = re.compile(r"^[A-Za-z0-9._:/\-]{1,200}$")  # alias, full id, or a Bedrock ARN
_URL_RE = re.compile(r"^https?://[^\s\x00-\x1f]{1,480}$")
_REGION_RE = re.compile(r"^[a-z0-9-]{2,40}$")
_ANSI_RE = re.compile(r"\x1b(?:\[[0-9;?]*[A-Za-z]|\][^\x07\x1b]*(?:\x07|\x1b\\))")
_OAUTH_URL_RE = re.compile(r"https://(?:claude\.ai|console\.anthropic\.com|platform\.claude\.com)/[^\s\"'<>]+")
OAUTH_TTL_S = 600.0


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text).replace("\r", "")


class ClaudeOAuthFlow:
    """Drives `claude auth login --claudeai` in a headless PTY so the operator can sign in
    from the browser without opening a terminal."""

    def __init__(self, brain: Brain) -> None:
        self.brain = brain
        self.state: Literal["idle", "starting", "awaiting_code", "completing", "done", "error"] = "idle"
        self.url: str | None = None
        self.error: str = ""
        self._proc: asyncio.subprocess.Process | None = None
        self._master_fd: int | None = None
        self._reader: asyncio.Task | None = None
        self._started_at: float = 0.0
        self._buf: str = ""

    def status(self) -> dict:
        if self._started_at and self.state in ("starting", "awaiting_code") and (time.monotonic() - self._started_at > OAUTH_TTL_S):
            self._close_sync()
            self.state = "error"
            self.error = "Sign-in session timed out after 10 minutes. Click Sign in to start again."
        signed_in = self.brain._claude_oauth_signed_in()
        if signed_in and self.state in ("starting", "awaiting_code", "completing"):
            self.state = "done"
            self.url = None
            self.error = ""
        return {
            "state": self.state,
            "url": self.url,
            "error": self.error,
            "signed_in": signed_in,
        }

    def _close_sync(self) -> None:
        proc, fd = self._proc, self._master_fd
        self._proc, self._master_fd = None, None
        if proc is not None and proc.returncode is None:
            with contextlib.suppress(ProcessLookupError, OSError):
                proc.terminate()
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)

    async def cancel(self) -> dict:
        task = self._reader
        self._reader = None
        self._close_sync()
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        self.state = "idle"
        self.url = None
        self.error = ""
        self._buf = ""
        self._started_at = 0.0
        return self.status()

    def _login_env(self) -> dict[str, str]:
        drop = (
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "ANTHROPIC_BASE_URL",
            "ANTHROPIC_MODEL",
            "CLAUDE_CODE_USE_BEDROCK",
            "AWS_BEARER_TOKEN_BEDROCK",
        )
        env = {k: v for k, v in os.environ.items() if k not in drop}
        env["BROWSER"] = "false"
        env["NO_COLOR"] = "1"
        env["TERM"] = "dumb"
        env.setdefault("DISABLE_AUTOUPDATER", "1")
        return env

    async def start(self) -> dict:
        await self.cancel()
        try:
            import fcntl
            import pty
            import select
            import struct
            import termios
        except ImportError:
            self.state = "error"
            self.error = "Browser-driven Claude sign-in requires the Linux assistant container (PTY unavailable on this OS)."
            return self.status()

        master_fd, slave_fd = pty.openpty()
        with contextlib.suppress(OSError):
            # Wide terminal (500 cols) so the OAuth URL is never wrapped across lines.
            fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 500, 0, 0))

        self.state = "starting"
        self.url = None
        self.error = ""
        self._buf = ""
        self._started_at = time.monotonic()
        self._master_fd = master_fd

        try:
            self._proc = await asyncio.create_subprocess_exec(
                self.brain.claude, "auth", "login", "--claudeai",
                cwd=self.brain.workspace,
                env=self._login_env(),
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                start_new_session=True,
            )
        except OSError as exc:
            os.close(slave_fd)
            self._close_sync()
            self.state = "error"
            self.error = f"Could not start Claude Code login: {exc}"
            return self.status()
        finally:
            with contextlib.suppress(OSError):
                os.close(slave_fd)

        def read_chunk(fd: int) -> bytes | None:
            try:
                r, _, _ = select.select([fd], [], [], 0.25)
                if not r:
                    return b""
                return os.read(fd, 4096)
            except OSError:
                return None

        async def pump() -> None:
            try:
                while self._master_fd is not None:
                    fd = self._master_fd
                    chunk = await asyncio.to_thread(read_chunk, fd)
                    if chunk is None:
                        break
                    if chunk:
                        self._buf = (self._buf + _strip_ansi(chunk.decode("utf-8", errors="replace")))[-12000:]
                        if not self.url:
                            m = _OAUTH_URL_RE.search(self._buf)
                            if m:
                                self.url = m.group(0).rstrip(".,);")
                                if self.state == "starting":
                                    self.state = "awaiting_code"
                    if self._proc is not None and self._proc.returncode is not None:
                        break
                proc = self._proc
                if proc is not None:
                    code = await proc.wait()
                    if code == 0 or self.brain._claude_oauth_signed_in():
                        self.state = "done"
                        self.url = None
                        self.error = ""
                    elif self.state not in ("idle", "done"):
                        tail = [ln.strip() for ln in self._buf.splitlines() if ln.strip() and "https://" not in ln]
                        self.state = "error"
                        self.error = (tail[-1][:300] if tail else f"Claude Code login exited with code {code}")
            except asyncio.CancelledError:
                raise
            finally:
                self._close_sync()

        self._reader = asyncio.get_running_loop().create_task(pump())
        # Wait briefly so the initial response already carries the OAuth URL.
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline and self.state == "starting":
            await asyncio.sleep(0.1)
        if self.state == "starting":
            self.error = "Still waiting for Claude Code to print the sign-in link…"
        return self.status()

    async def submit_code(self, code: str) -> dict:
        cleaned = code.strip()
        if not cleaned or any(ord(c) < 32 or ord(c) == 127 for c in cleaned):
            raise ModelError("authorization code must be non-empty plain text")
        if self._master_fd is None or self._proc is None or self._proc.returncode is not None:
            raise ModelError("no active sign-in session; click Sign in with Claude first")
        self.state = "completing"
        self.error = ""
        try:
            os.write(self._master_fd, (cleaned + "\r\n").encode("utf-8"))
        except OSError as exc:
            self.state = "error"
            self.error = f"Could not send code to login session: {exc}"
            return self.status()

        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline and self.state == "completing":
            if self.brain._claude_oauth_signed_in():
                self.state = "done"
                self.url = None
                break
            await asyncio.sleep(0.15)
        if self.state == "completing":
            self.state = "awaiting_code"
            self.error = "Still waiting for confirmation — check that you pasted the complete code, or retry."
        return self.status()

    async def logout(self) -> dict:
        await self.cancel()
        try:
            proc = await asyncio.create_subprocess_exec(
                self.brain.claude, "auth", "logout",
                cwd=self.brain.workspace,
                env=self._login_env(),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.wait_for(proc.communicate(), 15)
        except (OSError, asyncio.TimeoutError):
            pass
        home = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
        with contextlib.suppress(OSError):
            (home / ".credentials.json").unlink()
        self.state = "idle"
        self.url = None
        self.error = ""
        return self.status()


# What `claude --model` takes, for the curated lists below. The aliases are the ones in the alias
# table of code.claude.com/docs/en/model-config (read 2026-12-13), without `default` (an empty
# model already means it) and the `[1m]` forms (a model id here has no brackets). `mythos` is not
# in that table and the CLI refuses it ("There's an issue with the selected model (mythos)", seen
# at 2.1.332 on 2026-12-14, where `claude-mythos-5-2` answered): it was offered here until then, so
# a role saved with it is told the name to use (CLAUDE_FORMER_NAMES).
# The full ids are the ones in Anthropic's model table (platform.claude.com/docs/en/about-claude/
# models/overview, as cached 2026-11-03); the CLI takes a full model name as well as an alias.
CLAUDE_CODE_ALIASES: tuple[str, ...] = ("opus", "sonnet", "haiku", "fable", "best", "opusplan")
# A name this harness once offered for Claude Code and the CLI does not take: the id to use instead.
CLAUDE_FORMER_NAMES: dict[str, str] = {"mythos": "claude-mythos-5-2"}
CLAUDE_MODEL_IDS: tuple[str, ...] = (
    "claude-fable-5-2", "claude-mythos-5-2", "claude-fable-5-1", "claude-mythos-5-1",
    "claude-fable-5", "claude-mythos-5",
    "claude-opus-5-5", "claude-opus-5", "claude-opus-4-8", "claude-opus-4-7", "claude-opus-4-6",
    "claude-sonnet-5-5", "claude-sonnet-5", "claude-sonnet-4-6",
    "claude-haiku-5-5", "claude-haiku-4-5",
)
# Codex with a ChatGPT sign-in has no command or API that lists models (the `/model` picker is
# interactive only). These are the ids on learn.chatgpt.com/docs/models, read 2026-12-13; that
# page lists gpt-5.5, gpt-5.4, gpt-5.4-mini and gpt-5.3-codex-spark as retired for ChatGPT
# sign-in and gpt-5.3-codex and gpt-5.2 as deprecated. gpt-6.3-astra is shown to some accounts only.
CODEX_MODELS: tuple[str, ...] = (
    "gpt-6.3-astra", "gpt-6.2-sol", "gpt-6.2-astra", "gpt-6.1-sol", "gpt-6.1-terra", "gpt-6-astra", "gpt-6-luna",
)


@dataclasses.dataclass(frozen=True)
class Provider:
    """Where the Claude Code child sends the conversation.

    The default, `anthropic`, is the operator's own sign-in: no API key reaches
    the child and engagement data goes only to Anthropic. Local providers
    (`ollama`, `lmstudio`) keep data on the operator's machine/LAN. External
    third-party providers (`glm`, `gemini`, `bedrock`, `openrouter`, `custom`)
    send engagement data outside Anthropic, so they are gated behind an explicit
    operator opt-in (either `TH_ASSISTANT_ALLOW_THIRD_PARTY=1` or toggled in the
    Assistant tab and recorded in the evidence log).
    """

    name: str
    label: str
    third_party: bool
    category: Literal["subscription", "api", "local"] = "api"
    local: bool = False
    suggested: tuple[str, ...] = ()
    base_url_env: str = ""  # operator env holding the API base URL
    token_env: str = ""  # operator env whose value becomes ANTHROPIC_AUTH_TOKEN (or ANTHROPIC_API_KEY)
    default_base_url: str = ""  # pre-filled suggestion in the GUI (never auto-used without opt-in/save)
    default_token: str = ""  # placeholder auth token for local servers like Ollama/LM Studio
    use_api_key: bool = False  # send token as ANTHROPIC_API_KEY (for direct Anthropic API mode)
    use_bedrock: bool = False  # set CLAUDE_CODE_USE_BEDROCK=1; auth via AWS env or saved bearer/keys
    needs_model: bool = True  # whether an explicit model id is required
    runtime: Literal["claude_cli", "codex_cli", "agy_cli", "augur_openai"] = "claude_cli"
    note: str = ""  # short operator-facing guidance shown in the Assistant tab
    # How the models this provider offers are found (model_list.py): "curated" is the closed list
    # in `curated`; "ollama", "v1_models", "models" and "anthropic" ask the endpoint; "agy_cli"
    # asks the Antigravity CLI, which lists what the signed-in account may use (agy_cli.py);
    # "none" has no list, and a model saved for it is stored as unverified.
    listing: Literal["none", "curated", "ollama", "v1_models", "models", "anthropic", "agy_cli"] = "none"
    curated: tuple[str, ...] = ()
    aliases: tuple[str, ...] = ()  # names the runtime takes besides the ids an endpoint lists
    no_list: str = ""  # for "none": why there is no list


PROVIDERS: dict[str, Provider] = {
    "anthropic": Provider(
        "anthropic",
        "Claude (Subscription)",
        third_party=False,
        category="subscription",
        suggested=("opus", "sonnet", "haiku", "fable", "claude-mythos-5-2"),
        listing="curated",
        curated=CLAUDE_CODE_ALIASES + CLAUDE_MODEL_IDS,
        needs_model=False,
        note="Uses your Claude Code subscription OAuth login. Engagement data stays within Anthropic.",
    ),
    "codex": Provider(
        "codex",
        "OpenAI Codex (ChatGPT Subscription)",
        third_party=True,
        category="subscription",
        suggested=("gpt-6.2-sol", "gpt-6.2-astra", "gpt-6.1-terra"),
        listing="curated",
        curated=CODEX_MODELS,
        needs_model=False,
        runtime="codex_cli",
        note="Uses your ChatGPT Plus/Pro subscription via OpenAI Codex CLI (device-code sign-in, zero shell tools) — works for both Raven and Murder of Crows.",
    ),
    "antigravity": Provider(
        "antigravity",
        "Google Antigravity (Subscription)",
        third_party=True,
        category="subscription",
        # each of these is in the CLI's documentation or was run; none is promised to an account
        suggested=("gemini-4-neon-high", "gemini-4-carbon-medium", "gemini-4-hydrogen-medium", "claude-sonnet-5-5-low"),
        listing="agy_cli",  # the models depend on the account: the signed-in CLI is asked (`agy models`)
        needs_model=False,
        runtime="agy_cli",
        note=("Runs the official Antigravity CLI headless on your Google Antigravity plan, with the CORVUS tools "
              "and none of its own, for both Raven and Murder of Crows. In testing, with CORVUS's real tools offered, "
              "Antigravity's content safety filters blocked every response on the one model tried: expect turns to fail. "
              "No price per run is reported."),
    ),
    "glm": Provider(
        "glm",
        "Z.ai GLM (Coding Plan)",
        third_party=True,
        category="subscription",
        suggested=("glm-5.4",),  # the one id Z.ai's API introduction names (read 2026-12-13); the older ones could not be verified
        listing="v1_models",
        base_url_env="TH_ASSISTANT_GLM_BASE_URL",
        token_env="TH_ASSISTANT_GLM_TOKEN",
        default_base_url="https://api.z.ai/api/anthropic",
        note="Works with your Z.ai GLM subscription API key via Z.ai's Anthropic-compatible endpoint.",
    ),
    "gemini": Provider(
        "gemini",
        "Google Gemini (via Bridge / Proxy)",
        third_party=True,
        category="subscription",
        suggested=("gemini-2.5-pro", "gemini-2.5-flash"),  # not verified: current Gemini ids were not confirmed
        listing="v1_models",
        base_url_env="TH_ASSISTANT_GEMINI_BASE_URL",
        token_env="TH_ASSISTANT_GEMINI_TOKEN",
        note="Claude Code speaks the Anthropic Messages API: point this at a local LiteLLM / Gemini-to-Anthropic bridge (or use OpenRouter below). Native direct Gemini login is planned for Phase 2.",
    ),
    "anthropic_api": Provider(
        "anthropic_api",
        "Claude (Anthropic API)",
        third_party=False,
        category="api",
        suggested=("opus", "sonnet", "haiku", "fable", "claude-mythos-5-2"),
        listing="anthropic",
        aliases=CLAUDE_CODE_ALIASES,
        token_env="TH_ASSISTANT_ANTHROPIC_API_KEY",
        default_base_url="https://api.anthropic.com",
        use_api_key=True,
        needs_model=False,
        note="Direct Anthropic API billing via an sk-ant-... key instead of a subscription login.",
    ),
    "bedrock": Provider(
        "bedrock",
        "AWS Bedrock",
        third_party=True,
        category="api",
        no_list=("listing what an AWS account may use (ListFoundationModels, ListInferenceProfiles) needs a signed "
                 "AWS request, which this harness does not make"),
        use_bedrock=True,
        suggested=("us.anthropic.claude-sonnet-4-6-v1:0", "us.anthropic.claude-opus-4-6-v1:0"),  # not verified
        note="Routes Claude Code through AWS Bedrock using a Bedrock API bearer token or AWS credentials.",
    ),
    "openrouter": Provider(
        "openrouter",
        "OpenRouter",
        third_party=True,
        category="api",
        suggested=("anthropic/claude-sonnet-4", "google/gemini-2.5-pro", "z-ai/glm-4.7"),  # not verified: the live list replaces them
        listing="v1_models",
        base_url_env="TH_ASSISTANT_OPENROUTER_BASE_URL",
        token_env="TH_ASSISTANT_OPENROUTER_TOKEN",
        default_base_url="https://openrouter.ai/api",
        note="Single API key for Claude, Gemini, GLM, and other models via OpenRouter's Anthropic-compatible endpoint.",
    ),
    "ollama": Provider(
        "ollama",
        "Ollama (Local)",
        third_party=False,
        category="local",
        local=True,
        suggested=("qwen3-coder", "qwen2.5-coder:32b", "llama3.3", "deepseek-r1:32b"),
        listing="ollama",
        base_url_env="TH_ASSISTANT_OLLAMA_BASE_URL",
        token_env="TH_ASSISTANT_OLLAMA_TOKEN",
        default_base_url="http://host.docker.internal:11434",
        default_token="ollama",
        note="Connects to Ollama (>= 0.14 Anthropic API support) on your host machine. Engagement data stays local.",
    ),
    "lmstudio": Provider(
        "lmstudio",
        "LM Studio (Local)",
        third_party=False,
        category="local",
        local=True,
        suggested=(),
        listing="v1_models",
        base_url_env="TH_ASSISTANT_LMSTUDIO_BASE_URL",
        token_env="TH_ASSISTANT_LMSTUDIO_TOKEN",
        default_base_url="http://host.docker.internal:1234",
        default_token="lmstudio",
        note="Connects to LM Studio's local Anthropic-compatible server on your host machine. Engagement data stays local.",
    ),
    "custom": Provider(
        "custom",
        "Custom Anthropic-compatible",
        third_party=True,
        category="local",
        suggested=(),
        listing="v1_models",
        base_url_env="TH_ASSISTANT_CUSTOM_BASE_URL",
        token_env="TH_ASSISTANT_CUSTOM_TOKEN",
        note="Any self-hosted or gateway endpoint speaking the Anthropic Messages API (LiteLLM, vLLM, corporate proxy).",
    ),
    "openai": Provider(
        "openai",
        "OpenAI API (AUGUR)",
        third_party=True,
        category="api",
        suggested=("gpt-4.1-mini", "gpt-4.1", "o4-mini"),  # not verified: the live list replaces them
        listing="models",
        base_url_env="TH_ASSISTANT_OPENAI_BASE_URL",
        token_env="TH_ASSISTANT_OPENAI_API_KEY",
        default_base_url="https://api.openai.com/v1",
        runtime="augur_openai",
        note="Direct OpenAI Chat Completions via AUGUR (zero bridge) — works for both Raven and Murder of Crows.",
    ),
    "gemini_api": Provider(
        "gemini_api",
        "Google Gemini Direct (AUGUR)",
        third_party=True,
        category="api",
        suggested=("gemini-2.5-flash", "gemini-2.5-pro"),  # not verified: the live list replaces them
        listing="models",
        base_url_env="TH_ASSISTANT_GEMINI_API_BASE_URL",
        token_env="TH_ASSISTANT_GEMINI_API_KEY",
        default_base_url="https://generativelanguage.googleapis.com/v1beta/openai",
        runtime="augur_openai",
        note="Direct Google Gemini API via Google's OpenAI-compatible endpoint (zero bridge) — works for both Raven and Murder of Crows.",
    ),
    "deepseek": Provider(
        "deepseek",
        "DeepSeek API (AUGUR)",
        third_party=True,
        category="api",
        suggested=("deepseek-flash", "deepseek-v4-pro"),  # api-docs.deepseek.com on 2026-12-14; the live list replaces them
        listing="v1_models",  # GET {base}/v1/models, where the run's own requests go to {base}/v1/chat/completions
        base_url_env="TH_ASSISTANT_DEEPSEEK_BASE_URL",
        token_env="TH_ASSISTANT_DEEPSEEK_API_KEY",
        default_base_url="https://api.deepseek.com",
        runtime="augur_openai",
        note="DeepSeek's own API (OpenAI-compatible) via AUGUR, pay per token. The model list is read from the endpoint. The endpoint reports no dollar cost for a run, so tokens are counted and the cost shown as unknown. Works for both Raven and Murder of Crows.",
    ),
    "deploy": Provider(
        "deploy",
        "Deploy.com API (AUGUR)",
        third_party=True,
        category="api",
        # docs.deploy.com/models-and-pricing on 2026-12-14; the live list replaces them
        suggested=("deepseek-ai/deepseek-v4.1-flash-1017", "zai-org/glm-5.3-flash"),
        listing="models",  # GET {base}/models: the base already ends in its version (/api/v1)
        base_url_env="TH_ASSISTANT_DEPLOY_BASE_URL",
        token_env="TH_ASSISTANT_DEPLOY_API_KEY",
        default_base_url="https://api.deploy.com/api/v1",
        runtime="augur_openai",
        note="Deploy.com's OpenAI-compatible API via AUGUR, pay per token, US servers. Hosts DeepSeek and GLM models; an id carries its creator's name (deepseek-ai/…). The model list is read from the endpoint. Works for both Raven and Murder of Crows.",
    ),
    "custom_openai": Provider(
        "custom_openai",
        "Custom OpenAI-Compatible (AUGUR)",
        third_party=False,
        category="local",
        local=True,
        suggested=("qwen2.5:7b", "qwen3:4b", "qwen2.5-coder:32b", "llama3.3", "deepseek-r1:32b"),
        listing="models",
        base_url_env="TH_ASSISTANT_CUSTOM_OPENAI_BASE_URL",
        token_env="TH_ASSISTANT_CUSTOM_OPENAI_TOKEN",
        default_base_url="http://host.docker.internal:8000/v1",
        default_token="local",
        runtime="augur_openai",
        note="Any local or self-hosted OpenAI-compatible server (vLLM, llama.cpp, Ollama /v1, LM Studio /v1) via AUGUR — works for both Raven and Murder of Crows.",
    ),
}


EFFORT_LEVELS: tuple[str, ...] = ("", "low", "medium", "high", "max")


class ModelError(ValueError):
    pass


class ModelUnverified(ModelError):
    """The model cannot be checked against a list. Saving it needs the caller's explicit override,
    and it is then stored as unverified."""


MODEL_LIST_TTL_S = 300.0   # how long a list read from an endpoint answers without being read again
MODEL_LIST_RETRY_S = 5.0   # a list younger than this is not read again because a model is missing from it


def normalize_effort(raw: str | None) -> str:
    """Validate and normalize an effort level (`""` = provider default, or low/medium/high/max)."""
    cleaned = (raw or "").strip().lower()
    if cleaned == "default":
        cleaned = ""
    if cleaned not in EFFORT_LEVELS:
        raise ModelError(f"unknown effort level {raw!r}; expected one of: default, low, medium, high, max")
    return cleaned


def _clip(text: str, limit: int = MAX_TEXT) -> str:
    return text if len(text) <= limit else text[:limit] + f"\n… ({len(text) - limit} more characters not shown)"


def _plain(content) -> str:
    """Text of a tool answer, whatever shape Claude Code reports it in."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text":
                parts.append(str(block.get("text", "")))
            elif isinstance(block, dict):
                parts.append(f"[{block.get('type', 'data')}]")
        return "\n".join(parts)
    return "" if content is None else json.dumps(content, ensure_ascii=False)


def reduce(line: dict) -> list[dict]:
    """One stream-json line from `claude -p` -> the events the GUI shows (often none)."""
    kind = line.get("type")
    events: list[dict] = []
    if kind == "assistant":
        for block in (line.get("message") or {}).get("content") or []:
            if not isinstance(block, dict):
                continue
            if block.get("type") == "text" and str(block.get("text", "")).strip():
                events.append({"kind": "text", "text": _clip(str(block["text"]))})
            elif block.get("type") == "tool_use":
                name = str(block.get("name", ""))
                events.append({
                    "kind": "tool",
                    "id": str(block.get("id", "")),
                    "name": name.removeprefix(TOOL_PREFIX),
                    "harness": name.startswith(TOOL_PREFIX),
                    "input": _clip(json.dumps(block.get("input") or {}, ensure_ascii=False), 4000),
                })
    elif kind == "user":
        content = (line.get("message") or {}).get("content")
        for block in content if isinstance(content, list) else []:
            if isinstance(block, dict) and block.get("type") == "tool_result":
                events.append({
                    "kind": "tool_result",
                    "id": str(block.get("tool_use_id", "")),
                    "ok": not block.get("is_error"),
                    "text": _clip(_plain(block.get("content"))),
                })
    elif kind == "result":
        failed = bool(line.get("is_error")) or str(line.get("subtype", "success")) != "success"
        errors = line.get("errors")  # the error subtypes carry a list instead of a result text
        why = line.get("result") or ("; ".join(map(str, errors)) if isinstance(errors, list) else "") or line.get("subtype")
        denied = line.get("permission_denials")
        if isinstance(denied, list) and denied:
            names = sorted({str(d.get("tool_name", "?")) for d in denied if isinstance(d, dict)})
            events.append({"kind": "notice", "text": f"Refused, not a harness tool: {', '.join(names)}."})
        usage = line.get("usage") if isinstance(line.get("usage"), dict) else {}
        events.append({
            "kind": "done",
            "ok": not failed,
            "error": _clip(str(why or "the turn failed"), 2000) if failed else "",
            "turns": line.get("num_turns"),
            "duration_ms": line.get("duration_ms"),
            "cost_usd": line.get("total_cost_usd"),
            "input_tokens": int(usage.get("input_tokens") or 0),
            "output_tokens": int(usage.get("output_tokens") or 0),
            "cache_read_tokens": int(usage.get("cache_read_input_tokens") or 0),
            "cache_creation_tokens": int(usage.get("cache_creation_input_tokens") or 0),
        })
    elif kind == "cli_notice":
        # a warning the CLI wrote in its own stream (codex_cli.CodexEvents)
        if str(line.get("text") or "").strip():
            events.append({"kind": "notice", "text": _clip(str(line["text"]), 600)})
    elif kind == "system" and line.get("subtype") == "init":
        servers = line.get("mcp_servers") or []
        down = [str(s.get("name")) for s in servers if isinstance(s, dict) and s.get("status") not in ("connected", None)]
        if down:
            events.append({"kind": "notice", "text": f"MCP server not connected: {', '.join(down)}. The assistant has no harness tools this turn."})
    return events


class Brain:
    """Runs one `claude -p` at a time and keeps the conversation's events."""

    def __init__(
        self,
        workspace: Path,
        state_dir: Path,
        claude: str = "claude",
        extra_args: tuple[str, ...] = (),
        allow_third_party: bool | None = None,
        augur_runner=None,
    ) -> None:
        self.workspace = workspace
        self.state_dir = state_dir
        self.claude = claude
        self.codex = os.environ.get("TH_CODEX_BIN") or shutil.which("codex") or "codex"
        self.codex_version: str | None = None
        self.agy = os.environ.get("TH_AGY_BIN") or shutil.which("agy") or "agy"
        self.agy_version: str | None = None
        self.extra_args = extra_args
        self._augur_runner = augur_runner
        state_dir.mkdir(parents=True, exist_ok=True)
        self._session_file = state_dir / "session"
        self._model_file = state_dir / "model.json"
        self._config_file = state_dir / "config.json"
        self._creds_file = state_dir / "providers.json"
        self._usage_file = state_dir / "usage.json"
        self._threads_file = state_dir / "threads.json"
        self._threads_dir = state_dir / "threads"
        self._threads_dir.mkdir(parents=True, exist_ok=True)
        self._log = state_dir / "transcript.jsonl"
        self._creds: dict[str, dict[str, str]] = self._load_creds()
        self._session_costs: dict[str, float] = {}
        self._session_tokens: dict[str, dict[str, int]] = {}
        self._legacy_token_totals = False
        self.usage: dict[str, int | float | str | None] = self._load_usage()
        self.threads: dict[str, dict] = {}
        self.active_thread_id: str = ""
        if allow_third_party is None:
            env_opt = os.environ.get("TH_ASSISTANT_ALLOW_THIRD_PARTY", "") not in ("", "0", "false", "no")
            allow_third_party = env_opt or self._load_third_party_opt_in()
        self.allow_third_party = allow_third_party
        self.events: list[dict] = []
        self.seq = 0
        self.busy = False
        self.queued = ""  # an operator message typed while a turn runs; sent when this one ends
        self.partial = ""  # the answer being written right now; never an event
        self.proc: asyncio.subprocess.Process | None = None
        self.task: asyncio.Task | None = None
        self.version: str | None = None
        self.problem = ""
        self._stopped = False
        self.provider, self.model, self.effort = self._load_model()
        self.model_verified = self._load_model_verified()
        # The lists read from endpoints, by provider: (when, by the clock below; the answer).
        self._model_lists: dict[str, tuple[float, dict]] = {}
        self._models_clock: Callable[[], float] = time.monotonic
        self._models_transport: httpx.AsyncBaseTransport | None = None  # a stand-in endpoint, in tests
        self._models_resolver = None
        self._brain_mcp_token: str = ""
        self._init_threads()
        if self._legacy_token_totals:
            # Old usage files summed Codex reports but kept no per-thread baseline.
            for thread in self.threads.values():
                if sid := thread.get("codex_session"):
                    self._session_tokens[sid] = {}
        self._load()

    # -- what is kept ------------------------------------------------------

    def _thread_log(self, thread_id: str) -> Path:
        return self._threads_dir / f"{thread_id}.jsonl"

    def _save_threads(self) -> None:
        tmp = self._threads_file.with_suffix(".tmp")
        tmp.write_text(
            json.dumps({"active": self.active_thread_id, "threads": self.threads}, indent=1),
            encoding="utf-8",
        )
        os.replace(tmp, self._threads_file)

    def _init_threads(self) -> None:
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        loaded = None
        if self._threads_file.is_file():
            with contextlib.suppress(OSError, ValueError):
                loaded = json.loads(self._threads_file.read_text(encoding="utf-8"))
        if isinstance(loaded, dict) and isinstance(loaded.get("threads"), dict) and loaded["threads"]:
            self.threads = {k: v for k, v in loaded["threads"].items() if isinstance(v, dict)}
            active = str(loaded.get("active") or "")
            self.active_thread_id = active if active in self.threads else next(iter(self.threads))
        else:
            # First run or upgrade from legacy single-transcript state: adopt existing session/log cleanly
            tid = "th-main"
            legacy_session = ""
            with contextlib.suppress(OSError):
                legacy_session = self._session_file.read_text(encoding="utf-8").strip()
            tlog = self._thread_log(tid)
            if self._log.is_file() and not tlog.is_file():
                with contextlib.suppress(OSError):
                    shutil.copy2(self._log, tlog)
            self.threads = {
                tid: {
                    "id": tid,
                    "title": "Main conversation",
                    "session": legacy_session,
                    "pinned": False,
                    "created_at": now,
                    "updated_at": now,
                    "message_count": 0,
                }
            }
            self.active_thread_id = tid
            self._save_threads()
        self._log = self._thread_log(self.active_thread_id)

    def _load(self) -> None:
        self.events = []
        self.seq = 0
        with contextlib.suppress(OSError):
            for raw in self._log.read_text(encoding="utf-8").splitlines()[-KEEP_EVENTS:]:
                with contextlib.suppress(ValueError):
                    event = json.loads(raw)
                    self.events.append(event)
                    self.seq = max(self.seq, int(event.get("seq", 0)))
        cur = self.threads.get(self.active_thread_id)
        if cur is not None:
            cur["message_count"] = sum(1 for e in self.events if e.get("kind") == "user")

    @property
    def session(self) -> str:
        cur = self.threads.get(self.active_thread_id)
        if cur is not None and isinstance(cur.get("session"), str) and cur["session"]:
            return cur["session"]
        with contextlib.suppress(OSError):
            return self._session_file.read_text(encoding="utf-8").strip()
        return ""

    def _remember(self, session: str) -> None:
        if session and session != self.session:
            self._session_file.write_text(session, encoding="utf-8")
            cur = self.threads.get(self.active_thread_id)
            if cur is not None:
                cur["session"] = session
                cur["updated_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
                self._save_threads()

    @property
    def codex_session(self) -> str:
        cur = self.threads.get(self.active_thread_id)
        if cur is not None and isinstance(cur.get("codex_session"), str):
            return cur["codex_session"]
        return ""

    def _remember_codex(self, session: str) -> None:
        if session and session != self.codex_session:
            cur = self.threads.get(self.active_thread_id)
            if cur is not None:
                cur["codex_session"] = session
                cur["updated_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
                self._save_threads()

    @property
    def agy_session(self) -> str:
        cur = self.threads.get(self.active_thread_id)
        if cur is not None and isinstance(cur.get("agy_session"), str):
            return cur["agy_session"]
        return ""

    def _remember_agy(self, session: str) -> None:
        if session and session != self.agy_session:
            cur = self.threads.get(self.active_thread_id)
            if cur is not None:
                cur["agy_session"] = session
                cur["updated_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
                self._save_threads()

    def list_threads(self) -> dict:
        ordered = sorted(
            self.threads.values(),
            key=lambda t: (1 if t.get("pinned") else 0, str(t.get("updated_at") or "")),
            reverse=True,
        )
        return {
            "active": self.active_thread_id,
            "threads": [
                {
                    "id": t["id"],
                    "title": t.get("title") or "New conversation",
                    "pinned": bool(t.get("pinned")),
                    "has_session": bool(t.get("session")),
                    "message_count": int(t.get("message_count") or 0),
                    "created_at": t.get("created_at"),
                    "updated_at": t.get("updated_at"),
                    "active": t["id"] == self.active_thread_id,
                }
                for t in ordered
            ],
        }

    def create_thread(self, title: str = "") -> dict:
        if self.busy:
            raise RuntimeError("assistant is busy; stop or wait before starting a new conversation")
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        tid = f"th-{uuid.uuid4().hex[:8]}"
        clean_title = (title or "").strip()[:80] or "New conversation"
        self.threads[tid] = {
            "id": tid,
            "title": clean_title,
            "session": "",
            "pinned": False,
            "created_at": now,
            "updated_at": now,
            "message_count": 0,
        }
        self.active_thread_id = tid
        self._log = self._thread_log(tid)
        with contextlib.suppress(OSError):
            self._session_file.unlink()
        self.events = []
        self.seq = 0
        self._save_threads()
        return self.list_threads()

    def read_thread(self, thread_id: str) -> dict:
        """Read any saved conversation's events without changing the active thread (works while busy)."""
        if thread_id not in self.threads:
            raise KeyError(f"unknown conversation: {thread_id}")
        meta = dict(self.threads[thread_id])
        if thread_id == self.active_thread_id:
            events = list(self.events)
        else:
            events = []
            log_path = self._thread_log(thread_id)
            with contextlib.suppress(OSError):
                for line in log_path.read_text(encoding="utf-8").splitlines():
                    with contextlib.suppress(ValueError):
                        item = json.loads(line)
                        if isinstance(item, dict):
                            events.append(item)
            events = events[-2000:]
        return {
            "thread": meta,
            "events": events,
            "active_thread": self.active_thread_id,
            "busy": self.busy,
        }

    def select_thread(self, thread_id: str) -> dict:
        if self.busy:
            raise RuntimeError("assistant is busy; stop or wait before switching conversations")
        if thread_id not in self.threads:
            raise KeyError(f"unknown conversation: {thread_id}")
        self.active_thread_id = thread_id
        self._log = self._thread_log(thread_id)
        sess = str(self.threads[thread_id].get("session") or "")
        if sess:
            with contextlib.suppress(OSError):
                self._session_file.write_text(sess, encoding="utf-8")
        else:
            with contextlib.suppress(OSError):
                self._session_file.unlink()
        self._load()
        self._save_threads()
        return self.list_threads()

    def update_thread(self, thread_id: str, *, title: str | None = None, pinned: bool | None = None) -> dict:
        if thread_id not in self.threads:
            raise KeyError(f"unknown conversation: {thread_id}")
        rec = self.threads[thread_id]
        if title is not None:
            clean = title.strip()[:80]
            if not clean:
                raise ValueError("title cannot be empty")
            rec["title"] = clean
        if pinned is not None:
            rec["pinned"] = bool(pinned)
        self._save_threads()
        return self.list_threads()

    def delete_thread(self, thread_id: str) -> dict:
        if self.busy and thread_id == self.active_thread_id:
            raise RuntimeError("stop the running turn before deleting the active conversation")
        if thread_id not in self.threads:
            raise KeyError(f"unknown conversation: {thread_id}")
        self.threads.pop(thread_id, None)
        with contextlib.suppress(OSError):
            self._thread_log(thread_id).unlink()
        with contextlib.suppress(OSError):
            self._thread_messages_path(thread_id).unlink()
        if not self.threads:
            return self.create_thread("New conversation")
        if self.active_thread_id == thread_id:
            nxt = sorted(
                self.threads.values(),
                key=lambda t: (1 if t.get("pinned") else 0, str(t.get("updated_at") or "")),
                reverse=True,
            )[0]["id"]
            return self.select_thread(nxt)
        self._save_threads()
        return self.list_threads()

    def _thread_messages_path(self, thread_id: str) -> Path:
        return self._threads_dir / f"{thread_id}.messages.json"

    def _load_thread_messages(self, thread_id: str, *, target_provider: str | None = None) -> list[dict]:
        """Load canonical AUGUR conversation history for `thread_id` (sanitizing on provider switch)."""
        from .augur import sanitize_for_provider_switch

        path = self._thread_messages_path(thread_id)
        if not path.is_file():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        if isinstance(data, dict) and isinstance(data.get("messages"), list):
            msgs = [m for m in data["messages"] if isinstance(m, dict)]
            prev_provider = str(data.get("provider") or "")
            if target_provider and prev_provider and prev_provider != target_provider:
                msgs = sanitize_for_provider_switch(msgs)
            return msgs
        if isinstance(data, list):
            return [m for m in data if isinstance(m, dict)]
        return []

    def _save_thread_messages(self, thread_id: str, messages: list[dict], *, provider: str) -> None:
        path = self._thread_messages_path(thread_id)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(
            json.dumps({"provider": provider, "messages": messages}, ensure_ascii=False),
            encoding="utf-8",
        )
        with contextlib.suppress(OSError):
            os.chmod(tmp, 0o600)
        os.replace(tmp, path)

    # -- which model & provider credentials --------------------------------

    def _load_third_party_opt_in(self) -> bool:
        with contextlib.suppress(OSError, ValueError):
            data = json.loads(self._config_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return bool(data.get("allow_third_party", False))
        return False

    def _save_config(self) -> None:
        with contextlib.suppress(OSError):
            self._config_file.write_text(
                json.dumps({"allow_third_party": self.allow_third_party}), encoding="utf-8"
            )

    def _load_creds(self) -> dict[str, dict[str, str]]:
        with contextlib.suppress(OSError, ValueError):
            data = json.loads(self._creds_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {
                    str(k): {str(fk): str(fv) for fk, fv in v.items() if isinstance(fv, str)}
                    for k, v in data.items()
                    if isinstance(v, dict) and k in PROVIDERS
                }
        return {}

    def _save_creds(self) -> None:
        with contextlib.suppress(OSError):
            self.state_dir.mkdir(parents=True, exist_ok=True)
            tmp = self._creds_file.with_name(f"{self._creds_file.name}.{uuid.uuid4().hex[:8]}.tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(json.dumps(self._creds))
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp, self._creds_file)
            except BaseException:
                with contextlib.suppress(OSError):
                    tmp.unlink(missing_ok=True)
                raise
            with contextlib.suppress(OSError):
                os.chmod(self._creds_file, 0o600)

    def _resolved_base_url(self, provider: Provider) -> tuple[str, str]:
        """Return (url, source) where source is 'saved' | 'env' | 'none'."""
        saved = (self._creds.get(provider.name) or {}).get("base_url", "").strip()
        if saved:
            return saved, "saved"
        if provider.base_url_env:
            env_val = os.environ.get(provider.base_url_env, "").strip()
            if env_val:
                return env_val, "env"
        return "", "none"

    def _resolved_token(self, provider: Provider) -> tuple[str, str]:
        """Return (token, source) where source is 'saved' | 'env' | 'default' | 'none'."""
        saved = (self._creds.get(provider.name) or {}).get("token", "").strip()
        if saved:
            return saved, "saved"
        if provider.token_env:
            env_val = os.environ.get(provider.token_env, "").strip()
            if env_val:
                return env_val, "env"
        if provider.use_bedrock:
            env_bearer = os.environ.get("AWS_BEARER_TOKEN_BEDROCK", "").strip()
            if env_bearer:
                return env_bearer, "env"
        if provider.default_token:
            return provider.default_token, "default"
        return "", "none"

    def _resolved_bedrock_aws(self) -> tuple[bool, str, str]:
        """Return (has_creds, region, source)."""
        saved = self._creds.get("bedrock") or {}
        region = saved.get("aws_region", "").strip() or os.environ.get("AWS_REGION", "").strip() or os.environ.get("AWS_DEFAULT_REGION", "").strip()
        if saved.get("token", "").strip():
            return True, region, "saved"
        if saved.get("aws_access_key_id", "").strip() and saved.get("aws_secret_access_key", "").strip():
            return True, region, "saved"
        if os.environ.get("AWS_BEARER_TOKEN_BEDROCK") or os.environ.get("AWS_ACCESS_KEY_ID") or os.environ.get("AWS_PROFILE"):
            return True, region, "env"
        return False, region, "none"

    def _load_model(self) -> tuple[str, str, str]:
        with contextlib.suppress(OSError, ValueError):
            saved = json.loads(self._model_file.read_text(encoding="utf-8"))
            provider = str(saved.get("provider", "anthropic"))
            model = str(saved.get("model", ""))
            raw_effort = str(saved.get("effort", "") or "").strip().lower()
            effort = raw_effort if raw_effort in EFFORT_LEVELS else ""
            if provider in PROVIDERS and (not PROVIDERS[provider].third_party or self.allow_third_party):
                return provider, model, effort
        return "anthropic", "", ""

    def _load_model_verified(self) -> bool:
        """Whether the saved model was checked against a list when it was saved. A file written
        before the check existed says nothing, which reads as not verified."""
        with contextlib.suppress(OSError, ValueError, AttributeError):
            saved = json.loads(self._model_file.read_text(encoding="utf-8"))
            if saved.get("provider") == self.provider and saved.get("model") == self.model:
                return bool(saved.get("verified", False))
        return not self.model

    def _ready(self, provider: Provider) -> tuple[bool, str]:
        """Whether a provider can actually run, and why not."""
        if provider.name == "anthropic":
            return True, ""
        if provider.third_party and not self.allow_third_party:
            return False, "third-party providers are off (enable in Assistant settings or set TH_ASSISTANT_ALLOW_THIRD_PARTY=1)"
        if provider.name == "codex":
            if self._codex_oauth_signed_in():
                return True, ""
            return False, "sign in with ChatGPT (device code) in Assistant settings or run `docker compose exec assistant codex login --device-auth`"
        if provider.name == "antigravity":
            return self._agy_ready()
        if provider.use_bedrock:
            has_aws, _, _ = self._resolved_bedrock_aws()
            if has_aws:
                return True, ""
            return False, "no AWS credentials configured (save a Bedrock bearer token / AWS keys or set AWS_ACCESS_KEY_ID / AWS_PROFILE)"
        if provider.use_api_key:
            tok, _ = self._resolved_token(provider)
            if tok:
                return True, ""
            return False, f"save an Anthropic API key or set {provider.token_env} in the assistant container"
        missing: list[str] = []
        url, _ = self._resolved_base_url(provider)
        if not url and provider.runtime == "augur_openai" and provider.default_base_url and not provider.local:
            url = provider.default_base_url
        if provider.base_url_env and not url:
            missing.append(provider.base_url_env)
        tok, _ = self._resolved_token(provider)
        if provider.token_env and not tok:
            missing.append(provider.token_env)
        if missing:
            return False, f"configure in Assistant settings or set {' and '.join(missing)} in the assistant container"
        return True, ""

    def _provider_entry(self, provider: Provider) -> dict:
        ready, reason = self._ready(provider)
        url, url_src = self._resolved_base_url(provider)
        tok, tok_src = self._resolved_token(provider)
        has_token = bool(tok) and tok_src != "default"
        aws_region = ""
        if provider.use_bedrock:
            has_aws, aws_region, aws_src = self._resolved_bedrock_aws()
            has_token = has_aws
            tok_src = aws_src
        return {
            "name": provider.name,
            "label": provider.label,
            "category": provider.category,
            "local": provider.local,
            "third_party": provider.third_party,
            "ready": ready,
            "reason": reason,
            "suggested": list(provider.suggested),
            "base_url": url,
            "base_url_source": url_src,
            "default_base_url": provider.default_base_url,
            "has_token": has_token,
            "token_source": tok_src,
            "aws_region": aws_region,
            "needs_base_url": bool(provider.base_url_env),
            "needs_token": bool(provider.token_env) and not provider.default_token,
            "needs_model": provider.needs_model,
            "use_bedrock": provider.use_bedrock,
            "runtime": provider.runtime,
            "cost_known": True if (provider.runtime == "claude_cli" or provider.local) else False,
            "note": provider.note,
        }

    def available(self) -> dict:
        """Providers the operator may pick and whether each is ready to run."""
        catalog = [self._provider_entry(p) for p in PROVIDERS.values()]
        # Legacy `providers` list stays strictly scoped to active/opted-in providers:
        # when third-party opt-in is off and no local/api credentials are saved, only `anthropic` appears.
        providers = []
        for entry in catalog:
            spec = PROVIDERS[entry["name"]]
            if spec.name == "anthropic":
                providers.append(entry)
            elif spec.third_party:
                if self.allow_third_party:
                    providers.append(entry)
            else:
                if self.allow_third_party or entry["ready"] or spec.name == self.provider:
                    providers.append(entry)
        check = self.model_check(self.provider, self.model)
        ready, reason = self._ready(PROVIDERS[self.provider])
        if ready and check["state"] == "not_offered":
            ready, reason = False, check["reason"]
        return {
            "provider": self.provider,
            "model": self.model,
            "effort": self.effort,
            "model_state": check["state"],
            "model_verified": check["verified"],
            "model_reason": check["reason"],
            "ready": ready,
            "reason": reason,
            "third_party_allowed": self.allow_third_party,
            "oauth_signed_in": self._claude_oauth_signed_in(),
            "codex_signed_in": self._codex_oauth_signed_in(),
            "agy_signed_in": agy_signed_in(),
            "signed_in": self.signed_in(),
            "providers": providers,
            "catalog": catalog,
        }

    def update_config(
        self,
        *,
        allow_third_party: bool | None = None,
        provider: str | None = None,
        base_url: str | None = None,
        token: str | None = None,
        clear_token: bool = False,
        aws_region: str | None = None,
        aws_access_key_id: str | None = None,
        aws_secret_access_key: str | None = None,
        activate: bool = False,
        model: str | None = None,
        override: bool = False,
    ) -> dict:
        """Update third-party policy and/or save per-provider settings (never returns secrets)."""
        if allow_third_party is not None:
            self.allow_third_party = bool(allow_third_party)
            self._save_config()
            if not self.allow_third_party and PROVIDERS[self.provider].third_party:
                self.provider, self.model, self.model_verified = "anthropic", "", True
                with contextlib.suppress(OSError):
                    self._model_file.write_text(
                        json.dumps({"provider": self.provider, "model": self.model, "effort": self.effort,
                                    "verified": True}),
                        encoding="utf-8",
                    )

        if provider is not None:
            name = provider.strip()
            spec = PROVIDERS.get(name)
            if spec is None:
                raise ModelError(f"unknown provider: {name}")
            rec = dict(self._creds.get(name) or {})
            if base_url is not None:
                cleaned = base_url.strip().rstrip("/")
                if cleaned:
                    if not _URL_RE.match(cleaned):
                        raise ModelError("base_url must start with http:// or https:// and contain no whitespace")
                    rec["base_url"] = cleaned
                else:
                    rec.pop("base_url", None)
            if clear_token:
                rec.pop("token", None)
                rec.pop("aws_access_key_id", None)
                rec.pop("aws_secret_access_key", None)
            elif token is not None:
                cleaned_tok = token.strip()
                if any(ord(c) < 32 or ord(c) == 127 for c in cleaned_tok):
                    raise ModelError("token contains control characters")
                if cleaned_tok:
                    rec["token"] = cleaned_tok
            if aws_region is not None:
                reg = aws_region.strip().lower()
                if reg and not _REGION_RE.match(reg):
                    raise ModelError("aws_region must look like us-east-1")
                if reg:
                    rec["aws_region"] = reg
                else:
                    rec.pop("aws_region", None)
            if aws_access_key_id is not None:
                ak = aws_access_key_id.strip()
                if ak:
                    rec["aws_access_key_id"] = ak
            if aws_secret_access_key is not None:
                sk = aws_secret_access_key.strip()
                if sk:
                    rec["aws_secret_access_key"] = sk
            if rec:
                self._creds[name] = rec
            else:
                self._creds.pop(name, None)
            self._save_creds()
            self._model_lists.pop(name, None)  # another address or key may offer other models
            if activate:
                self.set_model(name, model if model is not None else self.model, override=override)

        return self.available()

    # -- which models a provider offers ----------------------------------------------------

    @staticmethod
    def _listed(spec: Provider, models: list[dict], source: str, *, at: str | None = None, error: str = "") -> dict:
        return {"provider": spec.name, "models": models, "source": source, "checked_at": at, "error": error}

    def _no_list(self, spec: Provider) -> str:
        """Why nobody can be asked for this provider's models right now, or "" when one can."""
        if spec.listing == "none":
            return spec.no_list or f"{spec.label} has no model list"
        ready, reason = self._ready(spec)  # third-party providers that are off, a missing key or address
        return "" if ready else reason

    async def list_models(self, provider_name: str | None = None, *, refresh: bool = False) -> dict:
        """The models a provider offers: {"provider", "models": [{"id", "label"?}], "source",
        "checked_at", "error"}. `source` is "curated" (this harness's own closed list), "live"
        (the endpoint was asked, or for Antigravity its signed-in CLI) or "unknown" (there is no
        list, or it could not be read: `error` says which). A list that was read answers for
        MODEL_LIST_TTL_S before it is read again; `refresh` reads it now. Never a token or an
        address."""
        name = (provider_name or self.provider).strip()
        spec = PROVIDERS.get(name)
        if spec is None:
            raise ModelError(f"unknown provider: {name}")
        if spec.listing == "curated":
            return self._listed(spec, [{"id": model} for model in spec.curated], "curated")
        if why := self._no_list(spec):
            return self._listed(spec, [], "unknown", error=why)
        now = self._models_clock()
        held = self._model_lists.get(name)
        if held is not None and not refresh and now - held[0] < MODEL_LIST_TTL_S:
            return held[1]
        if spec.listing == "agy_cli":
            # not an endpoint of ours to ask: the CLI asks Google itself, on its own sign-in
            at = datetime.now(timezone.utc).isoformat(timespec="seconds")
            try:
                result = self._listed(spec, await read_agy_models(self.agy, self.agy_env()), "live", at=at)
            except AgyModelsError as exc:
                result = self._listed(spec, [], "unknown", at=at, error=str(exc))
            self._model_lists[name] = (now, result)
            return result
        base = self._resolved_base_url(spec)[0] or spec.default_base_url
        token, _ = self._resolved_token(spec)
        # An AUGUR provider is asked under the rule its own requests run under. A provider the
        # Claude Code child talks to has an address the operator chose, which may be a bridge on
        # this machine: local addresses are allowed, the always-refused and the denied ones are not.
        guard = NetGuardConfig(denied_cidrs=self._augur_denied_cidrs(),
                               allow_local=spec.local or spec.runtime != "augur_openai")
        at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        try:
            models = await model_list.fetch(spec.listing, base, token, guard, transport=self._models_transport,
                                            resolver=self._models_resolver)
            result = self._listed(spec, models, "live", at=at)
        except model_list.ModelListError as exc:
            result = self._listed(spec, [], "unknown", at=at, error=str(exc))
        self._model_lists[name] = (now, result)
        return result

    async def prepare_model(self, provider_name: str, model: str) -> None:
        """Before a save: have a list to check the model against. One that was read a while ago
        and does not hold this model is read once more, for a model installed since."""
        name = (provider_name or "anthropic").strip()
        spec = PROVIDERS.get(name)
        if spec is None or spec.listing in ("none", "curated") or self._no_list(spec):
            return
        await self.list_models(name)
        held = self._model_lists.get(name)
        if (held is not None and self.model_check(name, model)["state"] != "verified"
                and self._models_clock() - held[0] > MODEL_LIST_RETRY_S):
            await self.list_models(name, refresh=True)

    async def warm_models(self, *provider_names: str) -> None:
        """Read the lists the saved choices are checked against, once, in the background."""
        for name in dict.fromkeys(provider_names):
            with contextlib.suppress(Exception):
                await self.list_models(name)

    def model_check(self, provider_name: str, model: str) -> dict:
        """Is this model one the provider offers, as far as is known now? Asks nobody: it reads
        the curated list or the list last read from the endpoint.

        state "verified":    on the list (or the provider's default, an empty model);
              "not_offered": there is a list and the model is not on it;
              "unverified":  there is no list to check against, and `reason` says why."""
        spec = PROVIDERS.get((provider_name or "").strip())
        model = (model or "").strip()

        def answer(state: str, source: str, reason: str = "", at: str | None = None) -> dict:
            return {"state": state, "verified": state == "verified", "source": source, "reason": reason,
                    "checked_at": at}

        if spec is None:
            return answer("unverified", "unknown", f"unknown provider: {provider_name}")
        if not model:
            if spec.needs_model:
                return answer("unverified", "unknown", f"{spec.label} needs an explicit model id")
            return answer("verified", "default")
        missing = f"{model!r} is not a model {spec.label} offers"
        if model in CLAUDE_FORMER_NAMES and (CLAUDE_CODE_ALIASES[0] in spec.curated + spec.aliases):
            missing += f": Claude Code takes no such name, use {CLAUDE_FORMER_NAMES[model]!r}"
        if spec.listing == "curated":
            return answer("verified", "curated") if model in spec.curated else answer("not_offered", "curated", missing)
        if spec.listing == "none":
            return answer("unverified", "unknown", spec.no_list or f"{spec.label} has no model list")
        held = self._model_lists.get(spec.name)
        if held is None:
            return answer("unverified", "unknown", f"the model list of {spec.label} has not been read yet")
        listed = held[1]
        if listed["source"] != "live":
            return answer("unverified", "unknown",
                          f"the model list of {spec.label} could not be read: {listed['error']}", listed["checked_at"])
        offered = {entry["id"] for entry in listed["models"]} | set(spec.aliases)
        if spec.listing == "ollama":  # `name` and `name:latest` are one model
            offered |= {ident.removesuffix(":latest") for ident in offered}
            offered |= {f"{ident}:latest" for ident in offered if ":" not in ident}
        if model in offered:
            return answer("verified", "live", at=listed["checked_at"])
        return answer("not_offered", "live", missing, listed["checked_at"])

    def admit_model(self, provider_name: str, model: str, *, override: bool = False, kept: bool | None = None) -> bool:
        """The rule for saving a model, for the brain and for the crows. Returns whether the model
        is verified; raises when it may not be saved.

        On the provider's list: saved, verified. A list exists and the model is not on it:
        refused. No list to check against: refused as ModelUnverified unless the caller says
        `override`, and then saved as unverified. `kept` is given when the provider and the model
        are the ones already saved (an effort or a limit is what changes): nothing is refused,
        and the model stays as verified as it was unless the list now confirms it."""
        check = self.model_check(provider_name, model)
        if check["state"] == "verified":
            return True
        if kept is not None:
            return kept
        if check["state"] == "not_offered":
            raise ModelError(f"{check['reason']}. Choose one from its list, or refresh the list if it was added since.")
        if not override:
            raise ModelUnverified(
                f"{model!r} cannot be checked: {check['reason']}. Confirm to save it as an unverified model.")
        return False

    def set_model(self, provider: str, model: str, *, effort: str | None = None, override: bool = False) -> dict:
        provider = (provider or "anthropic").strip()
        model = (model or "").strip()
        spec = PROVIDERS.get(provider)
        if spec is None:
            raise ModelError(f"unknown provider: {provider}")
        if spec.third_party and not self.allow_third_party:
            raise ModelError(
                f"{spec.label} would send engagement data outside Anthropic; "
                "enable third-party providers in Assistant settings or set TH_ASSISTANT_ALLOW_THIRD_PARTY=1"
            )
        ready, reason = self._ready(spec)
        if not ready:
            raise ModelError(reason)
        if model and not _MODEL_RE.match(model):
            raise ModelError("model id has unexpected characters")
        if spec.needs_model and not model:
            raise ModelError(f"{spec.label} needs an explicit model id")
        next_effort = normalize_effort(effort) if effort is not None else self.effort
        unchanged = provider == self.provider and model == self.model
        verified = self.admit_model(provider, model, override=override, kept=self.model_verified if unchanged else None)
        self.provider, self.model, self.effort, self.model_verified = provider, model, next_effort, verified
        with contextlib.suppress(OSError):
            self._model_file.write_text(
                json.dumps({"provider": provider, "model": model, "effort": self.effort, "verified": verified}),
                encoding="utf-8",
            )
        return {"provider": self.provider, "model": self.model, "effort": self.effort}

    def augur_spec_for(self, provider_name: str, model: str, *, extra_body: dict[str, Any] | None = None):
        """Build an AUGUR `ProviderSpec` for an explicit API/local provider (never reads Claude OAuth)."""
        from .augur import AugurError, ProviderSpec

        spec = PROVIDERS.get((provider_name or "").strip())
        if spec is None:
            raise AugurError(f"unknown provider: {provider_name}")
        if spec.name == "anthropic":
            raise AugurError("AUGUR never uses Claude Code OAuth credentials; subscription sign-in is CLI-only")
        if spec.third_party and not self.allow_third_party:
            raise AugurError(f"{spec.label} requires third-party providers opt-in")
        url, _ = self._resolved_base_url(spec)
        if not url and spec.default_base_url:
            url = spec.default_base_url
        if not url:
            raise AugurError(f"{spec.label} has no base_url configured")
        tok, _ = self._resolved_token(spec)
        # Extra request-body fields (such as a local Ollama endpoint's thinking switch) are
        # strictly local-only so hosted providers never receive unexpected keys.
        body_extras = dict(extra_body) if (extra_body and spec.local) else {}
        return ProviderSpec(
            name=spec.name,
            wire="openai",
            base_url=url,
            model=(model or "").strip(),
            api_key=tok,
            local=spec.local,
            extra_body=body_extras,
        )

    async def test_connection(self, provider_name: str | None = None) -> dict:
        """Safe, lightweight readiness / reachability probe for a provider (never leaks secrets)."""
        name = (provider_name or self.provider).strip()
        spec = PROVIDERS.get(name)
        if spec is None:
            return {"ok": False, "provider": name, "detail": f"Unknown provider: {name}"}
        if spec.name == "anthropic":
            if self._claude_oauth_signed_in():
                ver = f" ({self.version})" if self.version else ""
                return {"ok": True, "provider": name, "detail": f"Claude Code OAuth credentials present{ver}."}
            return {
                "ok": False,
                "provider": name,
                "detail": "Claude Code is not signed in yet. Run `docker compose exec assistant claude` once to sign in.",
            }
        if spec.name == "codex":
            if shutil.which(self.codex) is None and not Path(self.codex).is_file():
                return {
                    "ok": False,
                    "provider": name,
                    "detail": "OpenAI Codex CLI is not installed in the assistant container (rebuild image).",
                }
            if self._codex_oauth_signed_in():
                ver = f" ({self.codex_version})" if self.codex_version else ""
                return {"ok": True, "provider": name, "detail": f"OpenAI Codex subscription credentials present{ver}."}
            return {
                "ok": False,
                "provider": name,
                "detail": "OpenAI Codex is not signed in yet. Click Sign in with ChatGPT (Device Code) above.",
            }
        if spec.name == "antigravity":
            ready, reason = self._agy_ready()
            if not ready:
                return {"ok": False, "provider": name, "detail": f"Google Antigravity: {reason}."}
            ver = f" ({self.agy_version})" if self.agy_version else ""
            return {"ok": True, "provider": name, "detail": f"Antigravity CLI sign-in present{ver}."}
        ready, reason = self._ready(spec)
        if not ready:
            return {"ok": False, "provider": name, "detail": reason}
        if spec.use_bedrock:
            _, region, src = self._resolved_bedrock_aws()
            return {
                "ok": True,
                "provider": name,
                "detail": f"AWS Bedrock credentials configured ({src}{f', region {region}' if region else ''}).",
            }
        base = self._resolved_base_url(spec)[0] or spec.default_base_url
        token, _ = self._resolved_token(spec)
        listing = spec.listing if spec.listing not in ("none", "curated", "agy_cli") else "v1_models"
        guard = NetGuardConfig(
            denied_cidrs=self._augur_denied_cidrs(),
            allow_local=spec.local or spec.runtime != "augur_openai",
        )
        try:
            items = await model_list.fetch(
                listing,
                base,
                token,
                guard,
                transport=self._models_transport,
                resolver=self._models_resolver,
            )
            extra = f" ({len(items)} model{'s' if len(items) == 1 else ''} listed)"
            return {"ok": True, "provider": name, "detail": f"Connected to {base}{extra}."}
        except model_list.ModelListError as exc:
            msg = str(exc)
            if "HTTP 401" in msg or "HTTP 403" in msg:
                return {
                    "ok": False,
                    "provider": name,
                    "detail": f"Endpoint {base} reachable, but credentials were rejected ({msg}).",
                }
            if "HTTP 404" in msg or "HTTP 405" in msg:
                return {
                    "ok": True,
                    "provider": name,
                    "detail": f"Endpoint {base} reachable ({msg} — normal for some gateways).",
                }
            return {"ok": False, "provider": name, "detail": f"Could not reach {base}: {msg}"}

    def emit(self, event: dict) -> None:
        self.seq += 1
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        event = {"seq": self.seq, "at": now, **event}
        self.events.append(event)
        del self.events[:-KEEP_EVENTS]
        with contextlib.suppress(OSError), self._log.open("a", encoding="utf-8") as out:
            out.write(json.dumps(event, ensure_ascii=False) + "\n")
        cur = self.threads.get(self.active_thread_id)
        if cur is not None:
            cur["updated_at"] = now
            if event.get("kind") == "user":
                cur["message_count"] = int(cur.get("message_count") or 0) + 1
                if event.get("origin") == "operator" and cur.get("title") in ("New conversation", "Main conversation"):
                    first_line = str(event.get("text") or "").strip().splitlines()[0] if event.get("text") else ""
                    if first_line:
                        cur["title"] = (first_line[:60] + "…") if len(first_line) > 60 else first_line
            with contextlib.suppress(OSError):
                self._save_threads()

    def _claude_oauth_signed_in(self) -> bool:
        home = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
        return bool(os.environ.get("CLAUDE_CODE_OAUTH_TOKEN")) or (home / ".credentials.json").is_file()

    def _codex_oauth_signed_in(self) -> bool:
        return codex_signed_in()

    def _agy_ready(self) -> tuple[bool, str]:
        """Whether the Antigravity CLI can run a fenced turn here, and why not."""
        if shutil.which(self.agy) is None and not Path(self.agy).is_file():
            return False, "the Antigravity CLI is not installed in the assistant container (rebuild the image)"
        if not agy_signed_in():
            return False, "sign in with Google in Assistant settings or run `docker compose exec assistant agy login --no-browser`"
        problem = agy_ambient_problem()
        if problem:
            return False, problem
        if self.agy_version is not None and agy_version_problem(self.agy_version):
            return False, agy_version_problem(self.agy_version)   # checked again before every run
        return True, ""

    def signed_in(self) -> bool:
        spec = PROVIDERS.get(self.provider, PROVIDERS["anthropic"])
        if spec.name == "anthropic":
            return self._claude_oauth_signed_in()
        if spec.name == "codex":
            return self._codex_oauth_signed_in()
        if spec.name == "antigravity":
            return agy_signed_in()
        return self._ready(spec)[0]

    def _load_usage(self) -> dict[str, int | float | str | None]:
        base: dict[str, int | float | str | None] = {
            "turns": 0,
            "input_tokens": 0,
            "output_tokens": 0,
            "cache_read_tokens": 0,
            "cache_creation_tokens": 0,
            "cost_usd": 0.0,
            "last_turn_at": None,
        }
        if not self._usage_file.is_file():
            return base
        try:
            saved = json.loads(self._usage_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return base
        if isinstance(saved, dict):
            for key in ("turns", "input_tokens", "output_tokens", "cache_read_tokens", "cache_creation_tokens"):
                if isinstance(saved.get(key), (int, float)):
                    base[key] = int(saved[key])
            if isinstance(saved.get("cost_usd"), (int, float)):
                base["cost_usd"] = round(float(saved["cost_usd"]), 6)
            if isinstance(saved.get("last_turn_at"), str):
                base["last_turn_at"] = saved["last_turn_at"]
            sc = saved.get("_session_costs")
            if isinstance(sc, dict):
                self._session_costs = {
                    str(k): round(float(v), 6)
                    for k, v in sc.items()
                    if isinstance(v, (int, float)) and v >= 0
                }
            snapshots = saved.get("_session_tokens", {})
            self._legacy_token_totals = "_session_tokens" not in saved
            if isinstance(snapshots, dict):
                self._session_tokens = {
                    sid: {k: v for k, v in row.items() if k in TOKEN_FIELDS and type(v) is int and v >= 0}
                    for sid, row in snapshots.items() if isinstance(row, dict)
                }
        return base

    def _save_usage(self) -> None:
        tmp = self._usage_file.with_suffix(".tmp")
        payload = dict(self.usage)
        if self._session_costs:
            payload["_session_costs"] = self._session_costs
        payload["_session_tokens"] = self._session_tokens
        tmp.write_text(json.dumps(payload, indent=1), encoding="utf-8")
        os.replace(tmp, self._usage_file)

    def _record_usage(
        self,
        event: dict,
        *,
        session_id: str | None = None,
        cumulative_cost: bool = False,
        cumulative_tokens: bool = False,
    ) -> None:
        self.usage["turns"] = int(self.usage.get("turns") or 0) + 1
        if cumulative_tokens and session_id and any(event.get(key, 0) for key in TOKEN_FIELDS):
            baseline_only = self._session_tokens.get(session_id) == {}
            marks = self._session_tokens.setdefault(session_id, {})
            for key in TOKEN_FIELDS:
                total = event.get(key)
                if type(total) is int and total >= 0:
                    previous = marks.get(key, total if baseline_only else 0)
                    event[key] = max(0, total - previous)
                    marks[key] = max(total, previous)
        for key in TOKEN_FIELDS:
            val = event.get(key)
            if isinstance(val, (int, float)) and val > 0:
                self.usage[key] = int(self.usage.get(key) or 0) + int(val)
        cost = event.get("cost_usd")
        if isinstance(cost, (int, float)) and cost > 0:
            raw = float(cost)
            if cumulative_cost and session_id:
                prev = self._session_costs.get(session_id, 0.0)
                delta = max(0.0, round(raw - prev, 6))
                self._session_costs[session_id] = max(round(raw, 6), prev)
                event["cost_usd"] = delta
                event["session_cost_usd"] = round(raw, 6)
                add_cost = delta
            else:
                add_cost = raw
            if add_cost > 0:
                self.usage["cost_usd"] = round(float(self.usage.get("cost_usd") or 0.0) + add_cost, 6)
        self.usage["last_turn_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with contextlib.suppress(OSError):
            self._save_usage()

    def reset_usage(self) -> dict[str, int | float | str | None]:
        self.usage = {
            "turns": 0,
            "input_tokens": 0,
            "output_tokens": 0,
            "cache_read_tokens": 0,
            "cache_creation_tokens": 0,
            "cost_usd": 0.0,
            "last_turn_at": None,
        }
        with contextlib.suppress(OSError):
            self._save_usage()
        return dict(self.usage)

    def state(self, after: int = 0) -> dict:
        spec = PROVIDERS.get(self.provider, PROVIDERS["anthropic"])
        has_native_history = bool(self.active_thread_id and self._thread_messages_path(self.active_thread_id).is_file())
        return {
            "busy": self.busy,
            "queued": bool(self.queued),
            "signed_in": self.signed_in(),
            "claude": self.version,
            "problem": self.problem,
            "conversation": bool(self.session) or has_native_history,
            "provider": self.provider,
            "model": self.model,
            "runtime": spec.runtime,
            "cost_known": True if (spec.runtime == "claude_cli" or spec.local) else False,
            "last_seq": self.seq,
            "events": [event for event in self.events if event["seq"] > after],
            # the finished message arrives as an event and replaces this
            "partial": self.partial,
            "usage": dict(self.usage),
            "active_thread": self.active_thread_id,
            "threads": self.list_threads()["threads"],
        }

    def _partial(self, line: dict) -> None:
        """One partial-message line of Claude Code's stream: keep the text written so far."""
        if line.get("parent_tool_use_id"):
            return
        event = line.get("event")
        if not isinstance(event, dict):
            return
        if event.get("type") == "message_start":
            self.partial = ""
        elif event.get("type") == "content_block_delta":
            delta = event.get("delta")
            text = delta.get("text") if isinstance(delta, dict) and delta.get("type") == "text_delta" else None
            if isinstance(text, str) and len(self.partial) < PARTIAL_LIMIT:
                self.partial += text

    # -- running a turn ----------------------------------------------------

    async def probe(self) -> None:
        """Is the binary there? Run once at start."""
        if shutil.which(self.claude) is None and not Path(self.claude).is_file():
            self.problem = "Claude Code is not installed in the assistant container"
            return
        try:
            proc = await asyncio.create_subprocess_exec(
                self.claude, "--version", stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL, env=self._env()
            )
            out, _ = await asyncio.wait_for(proc.communicate(), 30)
            self.version = out.decode("utf-8", "replace").strip().splitlines()[0] if out.strip() else None
        except (OSError, asyncio.TimeoutError, IndexError) as exc:
            self.problem = f"Claude Code does not start: {exc}"
        # Soft probe for OpenAI Codex CLI (optional secondary subscription runtime).
        if shutil.which(self.codex) is not None or Path(self.codex).is_file():
            with contextlib.suppress(OSError, asyncio.TimeoutError, IndexError):
                cproc = await asyncio.create_subprocess_exec(
                    self.codex, "--version", stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL
                )
                cout, _ = await asyncio.wait_for(cproc.communicate(), 15)
                if cout.strip():
                    self.codex_version = cout.decode("utf-8", "replace").strip().splitlines()[0]
        # The same for the Antigravity CLI (optional subscription runtime).
        if shutil.which(self.agy) is not None or Path(self.agy).is_file():
            self.agy_version = await read_agy_version(self.agy, self.agy_env())

    def _brain_bearer(self) -> str:
        return (self._brain_mcp_token or "").strip() or os.environ.get("TH_MCP_TOKEN", "").strip()

    def _env(self, provider_name: str | None = None) -> dict[str, str]:
        # Strip ambient provider keys and the Brain's MCP token so each child turn sees only
        # the chosen provider's credential (never cross-provider secrets or TH_MCP_TOKEN).
        drop = {
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "ANTHROPIC_BASE_URL",
            "ANTHROPIC_MODEL",
            "CLAUDE_CODE_USE_BEDROCK",
            "AWS_BEARER_TOKEN_BEDROCK",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "OPENAI_API_KEY",
            "OPENAI_BASE_URL",
            "GEMINI_API_KEY",
            "GOOGLE_API_KEY",
            "GOOGLE_GEMINI_BASE_URL",
            "AGY_ADC_AUTH",
            "TH_MCP_TOKEN",
            CODEX_BEARER_ENV,
        }
        env = {
            k: v
            for k, v in os.environ.items()
            if k not in drop and not k.startswith("TH_ASSISTANT_")
        }
        env.setdefault("DISABLE_AUTOUPDATER", "1")
        provider = PROVIDERS.get(provider_name or self.provider, PROVIDERS["anthropic"])
        if provider.name == "anthropic":
            return env
        if provider.third_party and not self.allow_third_party:
            return env
        if provider.use_api_key:
            token, _ = self._resolved_token(provider)
            if token:
                env["ANTHROPIC_API_KEY"] = token
            return env
        if provider.use_bedrock:
            env["CLAUDE_CODE_USE_BEDROCK"] = "1"
            saved = self._creds.get("bedrock") or {}
            if saved.get("aws_region"):
                env["AWS_REGION"] = saved["aws_region"]
            if saved.get("token"):
                env["AWS_BEARER_TOKEN_BEDROCK"] = saved["token"]
            elif os.environ.get("AWS_BEARER_TOKEN_BEDROCK"):
                env["AWS_BEARER_TOKEN_BEDROCK"] = os.environ["AWS_BEARER_TOKEN_BEDROCK"]
            if saved.get("aws_access_key_id") and saved.get("aws_secret_access_key"):
                env["AWS_ACCESS_KEY_ID"] = saved["aws_access_key_id"]
                env["AWS_SECRET_ACCESS_KEY"] = saved["aws_secret_access_key"]
            return env
        base, _ = self._resolved_base_url(provider)
        if base:
            env["ANTHROPIC_BASE_URL"] = base
        token, _ = self._resolved_token(provider)
        if token:
            env["ANTHROPIC_AUTH_TOKEN"] = token
        return env

    def env_for(self, provider_name: str) -> dict[str, str]:
        """The environment a run on that provider needs. The brain's own road for its token, for
        the crows (workers.py): each crow runs on the provider chosen for its role, which may be
        another than the brain's."""
        return self._env(provider_name)

    def ready_for(self, provider_name: str) -> tuple[bool, str]:
        """Whether a provider can run a turn here, and why not."""
        spec = PROVIDERS.get(provider_name)
        if spec is None:
            return False, f"unknown provider: {provider_name}"
        return self._ready(spec)

    def mcp_config_for(self, name: str = "mcp.runtime.json", *, bearer: str = "") -> Path:
        """The MCP config a run uses: the workspace's, with the bearer token in a header. The
        brain's uses the assistant's shared token; a crow's may carry a token of its own (core
        mints one per crow, bound to its slice), so that core can tell its calls from the brain's.
        Each config is a file of its own: two runs never share one."""
        base_cfg = self.workspace / ".mcp.json"
        token = (bearer or "").strip() or self._brain_bearer()
        if not token:
            return base_cfg
        try:
            cfg = json.loads(base_cfg.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return base_cfg
        server = (cfg.get("mcpServers") or {}).get(MCP_SERVER)
        if isinstance(server, dict):
            headers = dict(server.get("headers") or {})
            headers["Authorization"] = f"Bearer {token}"
            server["headers"] = headers
        runtime_cfg = self.state_dir / name
        self.state_dir.mkdir(parents=True, exist_ok=True)
        tmp = runtime_cfg.with_name(f"{runtime_cfg.name}.{uuid.uuid4().hex[:8]}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(cfg, indent=1))
                fh.flush()
            os.replace(tmp, runtime_cfg)
        except BaseException:
            with contextlib.suppress(OSError):
                tmp.unlink(missing_ok=True)
            raise
        with contextlib.suppress(OSError):
            os.chmod(runtime_cfg, 0o600)
        return runtime_cfg

    def _mcp_config_path(self) -> Path:
        return self.mcp_config_for()

    def command(self) -> list[str]:
        argv = [
            self.claude, "-p", "--output-format", "stream-json", "--verbose",
            "--include-partial-messages",  # the answer as it is written, for the console
            "--tools", "",  # none of Claude Code's own tools
            "--allowedTools", f"mcp__{MCP_SERVER}",  # every tool of the harness, and only those
            "--permission-mode", "dontAsk",  # anything else that would ask is refused
            "--mcp-config", str(self._mcp_config_path()), "--strict-mcp-config",
            *self.extra_args,
        ]
        if self.model:
            argv += ["--model", self.model]
        if self.effort:
            argv += ["--effort", self.effort]
        if self.session:
            argv += ["--resume", self.session]
        return argv

    def start(self, text: str, origin: str = "operator") -> str:
        """Begin a turn, or — when one is already running and the message is the operator's —
        queue it to be sent as the next turn the moment this one ends. Returns "started" or
        "queued". A non-operator (harness auto) message is never queued: it still raises."""
        if self.busy:
            if origin != "operator":
                raise RuntimeError("the assistant is still working on the previous message")
            self.queued = (self.queued + "\n\n" + text) if self.queued else text
            self.emit({"kind": "queued", "text": text})
            return "queued"
        self.busy, self._stopped = True, False
        self.emit({"kind": "user", "text": text, "origin": origin})
        self.task = asyncio.get_running_loop().create_task(self._turn(text))
        return "started"

    def _core_base_url(self) -> str:
        addr = os.environ.get("TH_CORE_ADDR", "127.0.0.1:8787").strip()
        if addr.startswith(("http://", "https://")):
            return addr.rstrip("/")
        return f"http://{addr}"

    def _augur_denied_cidrs(self) -> tuple[str, ...]:
        import ipaddress as _ipaddress

        denied: list[str] = []
        for env_key in ("TH_CONTROL_NET",):
            val = os.environ.get(env_key, "").strip()
            if val:
                denied.append(val)
        extra = os.environ.get("TH_DENIED_CIDRS", "").strip()
        if extra:
            denied.extend(c.strip() for c in extra.split(",") if c.strip())
        for env_key in ("TH_ASSISTANT_BIND", "TH_CORE_ADDR"):
            raw = os.environ.get(env_key, "").strip()
            if not raw:
                continue
            host = raw.removeprefix("http://").removeprefix("https://").split("/", 1)[0].split(":", 1)[0]
            with contextlib.suppress(ValueError):
                ip = _ipaddress.ip_address(host)
                denied.append(f"{ip}/{32 if ip.version == 4 else 128}")
        return tuple(dict.fromkeys(denied))

    def _augur_system_prompt(self) -> str:
        claude_md = self.workspace / "CLAUDE.md"
        with contextlib.suppress(OSError):
            if claude_md.is_file():
                return claude_md.read_text(encoding="utf-8").strip()
        return (
            "You are CORVUS, a governed security assessment assistant. "
            "Use only the MCP tools provided by the harness. Never invent host or scan facts."
        )

    @staticmethod
    def _normalize_augur_line(line: dict) -> dict:
        """Prefix AUGUR MCP tool names with `TOOL_PREFIX` so `reduce()` marks them as harness tools."""
        if line.get("type") != "assistant":
            return line
        msg = line.get("message")
        if not isinstance(msg, dict) or not isinstance(msg.get("content"), list):
            return line
        blocks = []
        for b in msg["content"]:
            if isinstance(b, dict) and b.get("type") == "tool_use":
                name = str(b.get("name") or "")
                if name and not name.startswith(TOOL_PREFIX):
                    b = {**b, "name": f"{TOOL_PREFIX}{name}"}
            blocks.append(b)
        return {**line, "message": {**msg, "content": blocks}}

    async def _run_augur_events(
        self,
        text: str,
        *,
        history: list[dict] | None,
        calls: int,
        seconds: float,
        on_text_delta,
    ):
        from .augur import NetGuardConfig, OpenAIWire, StreamableMcpClient, TurnLimits, run_turn

        extra_body = {"reasoning_effort": "high" if self.effort == "max" else self.effort} if self.effort else None
        spec = self.augur_spec_for(self.provider, self.model, extra_body=extra_body)
        if self._augur_runner is not None:
            async for ev in self._augur_runner(
                spec=spec,
                text=text,
                history=history,
                system_prompt=self._augur_system_prompt(),
                limits=TurnLimits(calls=calls, tokens=400_000, seconds=seconds),
                on_text_delta=on_text_delta,
            ):
                yield ev
            return

        core_base = self._core_base_url()
        bearer = self._brain_bearer()
        wire = OpenAIWire(
            netguard_config=NetGuardConfig(
                denied_cidrs=self._augur_denied_cidrs(),
                allow_local=spec.local,
            )
        )
        async with StreamableMcpClient(f"{core_base}/mcp", bearer_token=bearer) as mcp:
            async for ev in run_turn(
                provider=spec,
                mcp=mcp,
                system_prompt=self._augur_system_prompt(),
                user_prompt=text,
                history=history,
                limits=TurnLimits(calls=calls, tokens=400_000, seconds=seconds),
                wire=wire,
                on_text_delta=on_text_delta,
            ):
                yield ev

    async def _turn_augur(self, text: str) -> None:
        finished = False
        thread_id = self.active_thread_id
        history = self._load_thread_messages(thread_id, target_provider=self.provider)
        updated_history: list[dict] | None = None

        def _on_delta(piece: str) -> None:
            if len(self.partial) < PARTIAL_LIMIT:
                self.partial += piece

        try:
            async for line in self._run_augur_events(
                text,
                history=history,
                calls=30,
                seconds=600.0,
                on_text_delta=_on_delta,
            ):
                if not isinstance(line, dict):
                    continue
                kind = line.get("type")
                if kind == "compacted":
                    mode = line.get("mode")
                    if mode == "micro":
                        self.emit(
                            {
                                "kind": "notice",
                                "text": f"Context micro-compacted ({line.get('pruned_tools', 0)} stale tool outputs pruned).",
                            }
                        )
                    else:
                        self.emit(
                            {
                                "kind": "notice",
                                "text": (
                                    f"Context compacted ({line.get('dropped_turns', 0)} older turns dropped; "
                                    "deterministic resume brief refreshed from core)."
                                ),
                            }
                        )
                    continue
                if kind == "local_reject":
                    self.emit(
                        {
                            "kind": "notice",
                            "text": f"AUGUR rejected invalid tool call {line.get('tool')!r} ({line.get('reason')}).",
                        }
                    )
                    continue
                if kind == "assistant":
                    self.partial = ""
                if kind == "result" and isinstance(line.get("history"), list):
                    updated_history = line["history"]
                for event in reduce(self._normalize_augur_line(line)):
                    if event["kind"] == "done":
                        finished = True
                        self._record_usage(event)
                    self.emit(event)
            if updated_history is not None and thread_id:
                with contextlib.suppress(OSError):
                    self._save_thread_messages(thread_id, updated_history, provider=self.provider)
            if not finished:
                self.emit(
                    {
                        "kind": "done",
                        "ok": False,
                        "error": "stopped by the operator" if self._stopped else "AUGUR turn ended without a result",
                    }
                )
        except asyncio.CancelledError:
            self.emit({"kind": "done", "ok": False, "error": "stopped by the operator"})
        except Exception as exc:
            self.emit({"kind": "done", "ok": False, "error": f"AUGUR error: {exc}"})
        finally:
            self.proc, self.busy, self.partial = None, False, ""
            if self.queued and not self._stopped:
                nxt, self.queued = self.queued, ""
                self.start(nxt, "operator")

    def codex_env(self, *, bearer_token: str | None = None) -> dict[str, str]:
        """Clean subprocess environment for OpenAI Codex CLI (drops conflicting API keys and TH_MCP_TOKEN)."""
        drop = {
            "OPENAI_API_KEY",
            "OPENAI_BASE_URL",
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "ANTHROPIC_BASE_URL",
            "GEMINI_API_KEY",
            "GOOGLE_API_KEY",
            "GOOGLE_GEMINI_BASE_URL",
            "AGY_ADC_AUTH",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "AWS_BEARER_TOKEN_BEDROCK",
            "TH_MCP_TOKEN",
        }
        env = {
            k: v
            for k, v in os.environ.items()
            if k not in drop and not k.startswith("TH_ASSISTANT_")
        }
        env["NO_COLOR"] = "1"
        env["TERM"] = "dumb"
        tok = bearer_token if bearer_token is not None else self._brain_bearer()
        if tok:
            env[CODEX_BEARER_ENV] = tok
        else:
            env.pop(CODEX_BEARER_ENV, None)
        return env

    def codex_command(
        self,
        *,
        model: str | None = None,
        session_id: str | None = None,
        ephemeral: bool = False,
        bearer_token: str | None = None,
        effort: str | None = None,
    ) -> list[str]:
        tok = bearer_token if bearer_token is not None else self._brain_bearer()
        eff = self.effort if effort is None else effort
        return build_codex_argv(
            binary=self.codex,
            model=model if model is not None else self.model,
            mcp_url=f"{self._core_base_url()}/mcp",
            bearer_env_var=CODEX_BEARER_ENV if tok else None,
            session_id=session_id,
            ephemeral=ephemeral,
            effort=eff,
        )

    def agy_env(self) -> dict[str, str]:
        """Clean subprocess environment for the Antigravity CLI: no key that would point it at
        another backend or another way of signing in, no update of its own binary, and no token
        of the harness (its MCP token goes in the run's own configuration file)."""
        drop = ("OPENAI_API_KEY", "OPENAI_BASE_URL", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL",
                "GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GEMINI_BASE_URL", "AGY_ADC_AUTH", "TH_MCP_TOKEN",
                CODEX_BEARER_ENV)
        env = {k: v for k, v in os.environ.items() if k not in drop}
        env.update({"NO_COLOR": "1", "TERM": "dumb", "AGY_CLI_DISABLE_AUTO_UPDATE": "true"})
        return env

    def agy_dir(self, name: str) -> Path:
        """The directory one Antigravity run is started in and keeps its fence in (agy_cli)."""
        return self.state_dir / "agy" / (re.sub(r"[^A-Za-z0-9_.-]", "_", name)[:80] or "run")

    async def agy_tools(self, bearer: str) -> list[str]:
        """The names of the CORVUS tools that token may call, as core lists them. The Antigravity
        agent is offered a tool only when it is written down by name."""
        from .augur import StreamableMcpClient

        async with StreamableMcpClient(f"{self._core_base_url()}/mcp", bearer_token=bearer) as mcp:
            return [spec.name for spec in await mcp.list_tools()]

    async def agy_command(
        self, *, session_id: str | None, name: str = "brain", bearer: str | None = None,
        system_prompt: str | None = None, model: str | None = None, effort: str | None = None,
    ) -> tuple[list[str], Path]:
        """Write the fence of one run (`agy_dir(name)`) and return its argument vector and working
        directory. With nothing else given it is the brain's: its token, its model, and the
        workspace's own guide as the system prompt, as Claude Code reads it there. A crow gives
        its own. Nothing is written, and so nothing can be started, unless the installed CLI is
        the version the fence was proven at and core lists at least one tool for the token."""
        if self.agy_version is None:
            self.agy_version = await read_agy_version(self.agy, self.agy_env())
        problem = agy_version_problem(self.agy_version) or agy_ambient_problem()
        if problem:
            raise ModelError(problem)
        if bearer is None:
            bearer = self._brain_bearer()
        if system_prompt is None:
            with contextlib.suppress(OSError):
                system_prompt = (self.workspace / "CLAUDE.md").read_text(encoding="utf-8")
        root = self.agy_dir(name)
        settings = write_agy_workspace(
            root, mcp_url=f"{self._core_base_url()}/mcp", bearer=bearer,
            tools=await self.agy_tools(bearer),
            system_prompt=system_prompt or "You are the CORVUS assistant. You have the CORVUS MCP tools and nothing else.",
        )
        argv = build_agy_argv(
            binary=self.agy, settings=settings, model=self.model if model is None else model,
            effort=self.effort if effort is None else effort, conversation_id=session_id)
        return argv, root

    async def _cli_result(
        self, text: str, argv: list[str], *, codex: bool, foreground: bool, on_event: Callable[[dict], None],
        agy: AgyEvents | None = None, cwd: Path | None = None,
    ) -> dict:
        label = "Antigravity CLI" if agy else "Codex CLI" if codex else "Claude Code"
        session = (self.agy_session if agy else self.codex_session if codex else self.session) if foreground else ""
        env = self.agy_env() if agy else self.codex_env() if codex else self._env()
        if agy:
            text = agy_stdin(text)
        done = None
        # the runtime's own reading of its stream, which also says when the run left the CORVUS tools
        fence = agy or (CodexEvents() if codex else None)
        async with cli_process(argv, cwd=cwd or self.workspace, env=env, limit=LINE_LIMIT) as proc:
            if foreground:
                self.proc = proc

            async def send_prompt() -> None:
                try:
                    proc.stdin.write(text.encode("utf-8"))
                    await proc.stdin.drain()
                except (BrokenPipeError, ConnectionResetError):
                    pass  # An early exit can still carry a diagnostic on stderr.
                finally:
                    proc.stdin.close()

            writer = asyncio.create_task(send_prompt())
            errors = asyncio.create_task(stream_tail(proc.stderr, 1500))
            try:
                async for record in cli_records(proc.stdout):
                    if fence:
                        sid, partial, lines = fence.feed(record)
                        if foreground and partial is not None:
                            self.partial = partial[:PARTIAL_LIMIT]
                    else:
                        sid = record.get("session_id") if record.get("type") in ("system", "result") else None
                        lines = [record]
                    if sid:
                        session = str(sid)
                        if foreground:
                            (self._remember_agy if agy else self._remember_codex if codex else self._remember)(session)
                    for line in lines:
                        if foreground and line.get("type") == "stream_event":
                            self._partial(line)
                        if foreground and line.get("type") == "assistant":
                            self.partial = ""
                        for event in reduce(line):
                            if event["kind"] == "done":
                                done = event
                            else:
                                on_event(event)
                    if fence and fence.denied and done is not None:
                        # it reached for something that is not a CORVUS tool, or refused an action
                        # it could not ask about: the turn failed, and leaving here ends the process
                        return done
                try:
                    async with asyncio.timeout(5):
                        code = await proc.wait()
                        stderr = (await errors).decode("utf-8", "replace").strip()
                        await writer
                except TimeoutError as exc:
                    raise RuntimeError(f"{label} did not close after stdout EOF") from exc
            finally:
                for task in (writer, errors):
                    task.cancel()
                await asyncio.gather(writer, errors, return_exceptions=True)

        if done is not None:
            # Claude reports per-invocation tokens and session cost. Codex reports
            # thread-total tokens on turn.completed and gives no monetary amount.
            self._record_usage(
                done, session_id=session if foreground else None,
                cumulative_cost=not (codex or agy),
                # a Codex turn that ended carries the thread's totals whatever it is recorded as
                cumulative_tokens=bool(codex or agy) and (done["ok"] or bool(codex and fence.completed)),
            )
            if not code or not done["ok"]:
                return done
        detail = f"{label} ended (exit {code})"
        if done is None:
            detail += " without a terminal result"
        return {**(done or {}), "kind": "done", "ok": False, "error": f"{detail}. {stderr}".strip()}

    async def _turn(self, text: str) -> None:
        spec = PROVIDERS.get(self.provider, PROVIDERS["anthropic"])
        if spec.runtime not in ("codex_cli", "claude_cli", "agy_cli"):
            await self._turn_augur(text)
            return
        codex = spec.runtime == "codex_cli"
        agy = spec.runtime == "agy_cli"
        try:
            if agy:
                try:
                    argv, root = await self.agy_command(session_id=self.agy_session or None)
                    done = await self._cli_result(
                        text, argv, codex=False, foreground=True, on_event=self.emit, agy=AgyEvents(), cwd=root)
                finally:
                    remove_agy_workspace(self.agy_dir("brain"))  # the fence, and the token in it
            else:
                argv = self.codex_command(session_id=self.codex_session or None) if codex else self.command()
                done = await self._cli_result(text, argv, codex=codex, foreground=True, on_event=self.emit)
        except asyncio.CancelledError:
            done = {"kind": "done", "ok": False, "error": "stopped by the operator"}
        except Exception as exc:
            label = "Antigravity CLI" if agy else "Codex CLI" if codex else "Claude Code"
            done = {"kind": "done", "ok": False, "error": f"could not run {label}: {exc}"}
        finally:
            self.proc, self.busy, self.partial = None, False, ""
        self.emit(done)
        if self.queued and not self._stopped:
            nxt, self.queued = self.queued, ""
            self.start(nxt, "operator")

    async def stop(self) -> bool:
        self.queued = ""
        task = self.task
        if not self.busy or task is None or task.done():
            return False
        if not self._stopped:
            self._stopped = True
            task.cancel()
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            # Cancelling before the coroutine starts bypasses its finally block.
            if not task.cancelled():
                raise
            if self.busy and self.task is task:
                self.busy = False
                self.emit({"kind": "done", "ok": False, "error": "stopped by the operator"})
                self.task = None
        return True

    async def reset(self) -> None:
        """Start a new conversation thread while keeping previous threads accessible and archived."""
        await self.stop()
        if self.task:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(asyncio.shield(self.task), 10)
        prev_log = self._log
        if prev_log.is_file():
            stamp = time.strftime("%Y%m%d-%H%M%S")
            with contextlib.suppress(OSError):
                shutil.copy2(prev_log, self.state_dir / f"transcript-{stamp}.jsonl")
        self.create_thread("New conversation")
        self.emit({"kind": "notice", "text": "New conversation. The harness keeps its state; ask for a resume brief to pick the work up."})

    async def side_question(self, text: str, timeout: float = 90.0) -> dict:
        """Run a stateless one-shot Q&A turn without touching the active thread or session."""
        spec = PROVIDERS.get(self.provider, PROVIDERS["anthropic"])
        if spec.runtime not in ("claude_cli", "codex_cli", "agy_cli"):
            started = time.monotonic()
            texts: list[str] = []
            tools: list[str] = []
            done_event: dict | None = None
            try:
                async for line in self._run_augur_events(
                    text,
                    history=None,
                    calls=6,
                    seconds=timeout,
                    on_text_delta=None,
                ):
                    if not isinstance(line, dict):
                        continue
                    for ev in reduce(self._normalize_augur_line(line)):
                        if ev["kind"] == "text":
                            texts.append(ev["text"])
                        elif ev["kind"] == "tool":
                            tools.append(str(ev.get("name") or ""))
                        elif ev["kind"] == "done":
                            done_event = ev
            except Exception as exc:
                return {"ok": False, "text": "", "tools": tools, "error": f"AUGUR error: {exc}"}
            ok = bool(done_event and done_event.get("ok"))
            return {
                "ok": ok,
                "text": "\n\n".join(t for t in texts if t.strip()).strip(),
                "tools": tools,
                "error": "" if ok else str((done_event or {}).get("error") or "side question failed"),
                "cost_usd": (done_event or {}).get("cost_usd"),
                "duration_ms": int((time.monotonic() - started) * 1000),
            }

        codex = spec.runtime == "codex_cli"
        agy = spec.runtime == "agy_cli"
        root: Path | None = None
        if agy:
            try:
                argv, root = await self.agy_command(session_id=None, name=f"side-{uuid.uuid4().hex[:10]}")
            except Exception as exc:
                return {"ok": False, "text": "", "tools": [], "error": f"could not prepare the Antigravity CLI: {exc}"}
        elif codex:
            argv = self.codex_command(session_id=None, ephemeral=True)
        else:
            argv = list(self.command())
            if "--resume" in argv:
                index = argv.index("--resume")
                del argv[index:index + 2]
            if "--include-partial-messages" in argv:
                argv.remove("--include-partial-messages")

        started = time.monotonic()
        texts = []
        tools = []

        def collect(event: dict) -> None:
            if event["kind"] == "text":
                texts.append(event["text"])
            elif event["kind"] == "tool":
                tools.append(event["name"])

        try:
            async with asyncio.timeout(timeout):
                done = await self._cli_result(
                    text, argv, codex=codex, foreground=False, on_event=collect,
                    agy=AgyEvents() if agy else None, cwd=root)
        except TimeoutError:
            return {"ok": False, "text": "", "tools": tools, "error": f"side question timed out after {timeout:g}s"}
        except Exception as exc:
            return {"ok": False, "text": "", "tools": tools, "error": str(exc)}
        finally:
            if root is not None:
                remove_agy_workspace(root)
        return {
            "ok": done["ok"],
            "text": "\n\n".join(texts),
            "tools": tools,
            "error": done["error"],
            "cost_usd": done.get("cost_usd"),
            "duration_ms": int((time.monotonic() - started) * 1000) if codex or agy else done.get("duration_ms"),
        }


async def relay(listen_port: int, target_host: str, target_port: int) -> asyncio.base_events.Server:
    """127.0.0.1:listen_port -> the core. The MCP endpoint only answers to its loopback name."""

    async def pump(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            with contextlib.suppress(OSError):
                writer.close()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(target_host, target_port), 10)
        except (OSError, asyncio.TimeoutError):
            writer.close()
            return
        await asyncio.gather(pump(reader, up_writer), pump(up_reader, writer))

    return await asyncio.start_server(handle, "127.0.0.1", listen_port)


class TurnBody(BaseModel):
    text: str = Field(min_length=1, max_length=20000)
    origin: Literal["operator", "harness"] = "operator"  # harness: the program spoke, not the operator


class ModelBody(BaseModel):
    provider: str = Field(default="anthropic", max_length=40)
    model: str = Field(default="", max_length=200)
    effort: str | None = Field(default=None, max_length=16)
    override: bool = False  # save a model no list can confirm, as unverified


class ConfigBody(BaseModel):
    allow_third_party: bool | None = None
    provider: str | None = Field(default=None, max_length=40)
    base_url: str | None = Field(default=None, max_length=500)
    token: str | None = Field(default=None, max_length=4000)
    clear_token: bool = False
    aws_region: str | None = Field(default=None, max_length=40)
    aws_access_key_id: str | None = Field(default=None, max_length=200)
    aws_secret_access_key: str | None = Field(default=None, max_length=400)
    activate: bool = False
    model: str | None = Field(default=None, max_length=200)
    override: bool = False


class TestBody(BaseModel):
    provider: str | None = Field(default=None, max_length=40)


class OAuthCodeBody(BaseModel):
    code: str = Field(min_length=1, max_length=500)


class ThreadCreateBody(BaseModel):
    title: str = Field(default="", max_length=80)


class ThreadUpdateBody(BaseModel):
    title: str | None = Field(default=None, max_length=80)
    pinned: bool | None = None


class SideQuestionBody(BaseModel):
    text: str = Field(min_length=1, max_length=8000)


def create_assistant_app(brain: Brain | None = None, core: str | None = None) -> FastAPI:
    env = os.environ
    brain = brain or Brain(
        workspace=Path(env.get("TH_ASSISTANT_WORKSPACE", "/workspace")),
        state_dir=Path(env.get("TH_ASSISTANT_STATE") or Path.home() / ".th-assistant"),
        claude=env.get("TH_CLAUDE_BIN", "claude"),
        extra_args=tuple(env.get("TH_CLAUDE_ARGS", "").split()),
    )
    core = core if core is not None else env.get("TH_CORE_ADDR", "")

    oauth = ClaudeOAuthFlow(brain)
    codex_oauth = CodexLoginFlow(lambda: brain.codex, brain.workspace)
    agy_oauth = AgyLoginFlow(lambda: brain.agy, brain.workspace)

    # The murder (the crows) and local model manager: imported here to avoid circular top-level imports.
    from . import local_llm, workers

    murder = workers.Murder(brain)
    local_manager = local_llm.LocalModelManager(brain, murder, state_file=brain.state_dir / "local-llm.json")

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI):
        server = None
        if core:
            host, _, port = core.rpartition(":")
            server = await relay(8787, host, int(port))
        await brain.probe()
        # No run exists yet. A run's directory holds its bearer token and is removed when the run
        # ends; one left by a service that was killed mid-run is removed here.
        remove_agy_workspace(brain.state_dir / "agy")
        # the lists the saved models are checked against: read beside the service, never before it
        warm = asyncio.get_running_loop().create_task(brain.warm_models(brain.provider, murder.provider))
        local_manager.start()   # gives loaded models the operator's keep-alive, when one is set
        try:
            yield
        finally:
            warm.cancel()
            await oauth.cancel()
            await codex_oauth.cancel()
            await agy_oauth.cancel()
            await local_manager.stop()
            await brain.stop()
            await murder.stop()      # no crow outlives the service
            if server:
                server.close()

    app = FastAPI(title="TurboHarness assistant", lifespan=lifespan, docs_url=None, redoc_url=None)
    app.state.brain = brain
    app.state.oauth = oauth
    app.state.codex_oauth = codex_oauth
    app.state.agy_oauth = agy_oauth
    app.state.murder = murder

    @app.get("/state")
    async def state(after: int = 0) -> dict:
        return {**brain.state(after), "crows": {"active": murder._running(),
                                                "queued": sum(1 for c in murder.crows.values()
                                                              if c.status == workers.QUEUED)}}

    @app.post("/turn")
    async def turn(body: TurnBody, x_th_mcp_token: str = Header(default="", alias="X-TH-MCP-Token")) -> dict:
        if x_th_mcp_token.strip():
            brain._brain_mcp_token = x_th_mcp_token.strip()
        spec = PROVIDERS.get(brain.provider, PROVIDERS["anthropic"])
        if brain.problem and spec.runtime == "claude_cli":
            raise HTTPException(503, brain.problem)
        if not brain.signed_in():
            raise HTTPException(
                409,
                "Assistant provider is not signed in or configured yet. Open the Assistant tab to sign in or configure a provider.",
            )
        try:
            status = brain.start(body.text.strip(), body.origin)
        except RuntimeError as exc:
            raise HTTPException(409, str(exc)) from exc
        return {"started": status == "started", "queued": status == "queued", "last_seq": brain.seq}

    @app.get("/model")
    async def model() -> dict:
        return brain.available()

    @app.get("/models")
    async def models(provider: str = "", refresh: bool = False) -> dict:
        try:
            return await brain.list_models(provider[:40] or None, refresh=refresh)
        except ModelError as exc:
            raise HTTPException(404, str(exc)) from exc

    @app.post("/model")
    async def set_model(body: ModelBody) -> dict:
        await brain.prepare_model(body.provider, body.model)
        try:
            brain.set_model(body.provider, body.model, effort=body.effort, override=body.override)
        except ModelUnverified as exc:
            raise HTTPException(409, str(exc)) from exc
        except ModelError as exc:
            raise HTTPException(400, str(exc)) from exc
        return brain.available()

    @app.post("/config")
    async def update_config(body: ConfigBody) -> dict:
        try:
            # The settings are saved first: the list a model is checked against is read from the
            # address and with the key they hold.
            result = brain.update_config(
                allow_third_party=body.allow_third_party,
                provider=body.provider,
                base_url=body.base_url,
                token=body.token,
                clear_token=body.clear_token,
                aws_region=body.aws_region,
                aws_access_key_id=body.aws_access_key_id,
                aws_secret_access_key=body.aws_secret_access_key,
            )
            if body.activate and body.provider is not None:
                name = body.provider.strip()
                model = body.model if body.model is not None else brain.model
                await brain.prepare_model(name, model)
                brain.set_model(name, model, override=body.override)
                result = brain.available()
            return result
        except ModelUnverified as exc:
            raise HTTPException(409, str(exc)) from exc
        except ModelError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/test")
    async def test_connection(body: TestBody) -> dict:
        return await brain.test_connection(body.provider)

    @app.get("/oauth/status")
    async def oauth_status() -> dict:
        return oauth.status()

    @app.post("/oauth/start")
    async def oauth_start() -> dict:
        return await oauth.start()

    @app.post("/oauth/code")
    async def oauth_code(body: OAuthCodeBody) -> dict:
        try:
            return await oauth.submit_code(body.code)
        except ModelError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/oauth/cancel")
    async def oauth_cancel() -> dict:
        return await oauth.cancel()

    @app.post("/oauth/logout")
    async def oauth_logout() -> dict:
        return await oauth.logout()

    @app.get("/codex/oauth/status")
    async def codex_oauth_status() -> dict:
        return codex_oauth.status()

    @app.post("/codex/oauth/start")
    async def codex_oauth_start() -> dict:
        return await codex_oauth.start()

    @app.post("/codex/oauth/cancel")
    async def codex_oauth_cancel() -> dict:
        return await codex_oauth.cancel()

    @app.post("/codex/oauth/logout")
    async def codex_oauth_logout() -> dict:
        return await codex_oauth.logout()

    @app.get("/agy/oauth/status")
    async def agy_oauth_status() -> dict:
        return agy_oauth.status()

    @app.post("/agy/oauth/start")
    async def agy_oauth_start() -> dict:
        return await agy_oauth.start()

    @app.post("/agy/oauth/code")
    async def agy_oauth_code(body: dict) -> dict:
        # the authorization code goes to the CLI's stdin and is not kept anywhere
        brain._model_lists.pop("antigravity", None)  # another account may be offered other models
        return await agy_oauth.submit(str(body.get("code") or ""))

    @app.post("/agy/oauth/cancel")
    async def agy_oauth_cancel() -> dict:
        return await agy_oauth.cancel()

    @app.post("/agy/oauth/logout")
    async def agy_oauth_logout() -> dict:
        brain._model_lists.pop("antigravity", None)
        return await agy_oauth.logout()

    @app.post("/stop")
    async def stop() -> dict:
        return {"stopped": await brain.stop()}

    @app.post("/reset")
    async def reset() -> dict:
        await brain.reset()
        return {"reset": True}

    @app.post("/usage/reset")
    async def reset_usage() -> dict:
        return {"usage": brain.reset_usage()}

    @app.get("/threads")
    async def list_threads() -> dict:
        return brain.list_threads()

    @app.post("/threads")
    async def create_thread(body: ThreadCreateBody) -> dict:
        try:
            return brain.create_thread(body.title)
        except RuntimeError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.get("/threads/{thread_id}/events")
    async def read_thread_events(thread_id: str) -> dict:
        try:
            return brain.read_thread(thread_id)
        except KeyError as exc:
            raise HTTPException(404, str(exc)) from exc

    @app.post("/threads/{thread_id}/select")
    async def select_thread(thread_id: str) -> dict:
        try:
            return brain.select_thread(thread_id)
        except KeyError as exc:
            raise HTTPException(404, str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.post("/threads/{thread_id}")
    async def update_thread(thread_id: str, body: ThreadUpdateBody) -> dict:
        try:
            return brain.update_thread(thread_id, title=body.title, pinned=body.pinned)
        except KeyError as exc:
            raise HTTPException(404, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/threads/{thread_id}/delete")
    async def delete_thread(thread_id: str) -> dict:
        try:
            return brain.delete_thread(thread_id)
        except KeyError as exc:
            raise HTTPException(404, str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.post("/side")
    async def side_question(body: SideQuestionBody, x_th_mcp_token: str = Header(default="", alias="X-TH-MCP-Token")) -> dict:
        if x_th_mcp_token.strip():
            brain._brain_mcp_token = x_th_mcp_token.strip()
        spec = PROVIDERS.get(brain.provider, PROVIDERS["anthropic"])
        if brain.problem and spec.runtime == "claude_cli":
            raise HTTPException(503, brain.problem)
        if not brain.signed_in():
            raise HTTPException(409, "Assistant provider is not signed in or configured yet.")
        return await brain.side_question(body.text.strip())

    # The murder (the crows) and local model manager: mounted here alongside the brain endpoints.
    workers.mount(app, murder)
    local_llm.mount(app, local_manager)
    return app
