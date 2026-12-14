"""OpenAI Codex CLI (`codex`) integration for ChatGPT Plus / Pro subscriptions.

Runs the official OpenAI Codex CLI inside the isolated `assistant` container under the same
MCP-only, zero-shell guardrails as Claude Code:
  * `--ignore-user-config` and `--ignore-rules` so no ambient `~/.codex/config.toml` or exec
    rules can re-enable tools or alter MCP endpoints (auth is still read from `CODEX_HOME`).
  * Built-in shell, exec, browser, computer-use, apps, image, multi-agent, plugin, daemon, and
    web-search features explicitly disabled via `--disable ...` and `-c web_search="disabled"`,
    with `-c sandbox_mode="read-only"` as defense-in-depth on top of `assistant-gate`'s nftables.
  * Streamable HTTP MCP server wired strictly to CORVUS (`mcp_servers.corvus.url`) with optional
    `bearer_token_env_var="TH_CORVUS_MCP_TOKEN"` for `TH_MCP_TOKEN` or per-crow bearer leases.
  * Device-code OAuth login (`codex login --device-auth`) driven headlessly from the Assistant tab.
  * No code of the model's is run. The CLI's own models catalog makes the current models call
    every tool from JavaScript they write ("code mode"), run by a second program,
    `codex-code-mode-host`, that the image does not carry and that is switched off here as well.
    The CORVUS tools are named as direct ones instead, so the model calls them as plain
    functions; the tools that are left for its code alone (`exec`, and through it `apply_patch`)
    answer "code-mode host is disabled". Proven live by core/scripts/codex_fence_check.py; run it
    again before the pinned version of the CLI is moved, since what a model is offered comes
    from that catalog and not from these flags alone.
  * A run's stream is read with a closed list (`CodexEvents`): anything in it that is not a
    message or a call to a CORVUS tool ends the run as denied.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import signal
import time
from pathlib import Path
from typing import Any

# Built-in Codex CLI features disabled on every invocation so only CORVUS MCP tools exist.
CODEX_DISABLED_FEATURES: tuple[str, ...] = (
    "shell_tool",
    "unified_exec",
    "apps",
    "browser_use",
    "computer_use",
    "image_generation",
    "multi_agent",
    "plugins",
    "daemon_auto_start",
    "sleep_tool",
    "code_mode_host",  # the program that runs JavaScript the model writes: never started
    "view_image",      # reads a local file
    "goals",
)

# The name CORVUS's MCP server has in the CLI's configuration, and so in its tool names.
CODEX_MCP_SERVER = "turboharness"
# How much of the workspace guide (AGENTS.md) the CLI reads. Its own limit is 32768 bytes, and it
# cut the guide short (34618 bytes on 2026-12-14) with a warning nobody saw.
CODEX_GUIDE_MAX_BYTES = 131072

CODEX_BEARER_ENV = "TH_CORVUS_MCP_TOKEN"
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_DEVICE_URL_RE = re.compile(r"https://auth\.openai\.com/codex/device[^\s]*")
_DEVICE_CODE_RE = re.compile(r"\b([A-Z0-9]{4,5}-[A-Z0-9]{4,6})\b")
CLI_STOP_GRACE = 5.0
_POSIX_GROUPS = os.name == "posix"


async def cli_records(stream: asyncio.StreamReader):
    """StreamReader frames partial reads, including a final line without a newline."""
    while True:
        try:
            line = await stream.readline()
        except ValueError as exc:
            raise ValueError("CLI JSON record exceeds the stream size limit") from exc
        if not line:
            return
        try:
            record = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(record, dict):
            yield record


async def stream_tail(stream: asyncio.StreamReader, keep: int) -> bytes:
    """Drain even unterminated diagnostics without retaining the whole pipe."""
    tail = b""
    while chunk := await stream.read(64 * 1024):
        if keep:
            tail = (tail + chunk)[-keep:]
    return tail


async def _end_process(proc: asyncio.subprocess.Process) -> None:
    # The assistant container starts each CLI as leader of a private POSIX session.
    # A child can keep pipe FDs open after the leader exits.
    try:
        if _POSIX_GROUPS:
            os.killpg(proc.pid, signal.SIGTERM)
        elif proc.returncode is None:
            proc.terminate()
        else:
            return
    except ProcessLookupError:
        await proc.wait()
        return

    async def wait_tree():
        await proc.wait()
        if _POSIX_GROUPS:
            while True:
                try:
                    os.killpg(proc.pid, 0)
                except ProcessLookupError:
                    return
                await asyncio.sleep(0.05)

    try:
        await asyncio.wait_for(wait_tree(), CLI_STOP_GRACE)
    except TimeoutError:
        with contextlib.suppress(ProcessLookupError):
            if _POSIX_GROUPS:
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        await proc.wait()


@contextlib.asynccontextmanager
async def cli_process(argv, *, cwd, env, limit):
    """Own the process from spawn through cancellation, including pending pipe output."""
    spawn = asyncio.create_task(asyncio.create_subprocess_exec(
        *argv, cwd=cwd, env=env, limit=limit, start_new_session=_POSIX_GROUPS,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    ))
    try:
        proc = await asyncio.shield(spawn)
        yield proc
    finally:
        # Stop can arrive while the OS has spawned the process but before asyncio returns it.
        proc = await spawn
        if proc.returncode is None or _POSIX_GROUPS:
            cleanup = asyncio.gather(stream_tail(proc.stdout, 0), stream_tail(proc.stderr, 0), _end_process(proc))
            try:
                await asyncio.shield(cleanup)
            except asyncio.CancelledError:
                await cleanup
                raise


def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def codex_home() -> Path:
    raw = os.environ.get("CODEX_HOME", "").strip()
    return Path(raw) if raw else (Path.home() / ".codex")


def codex_signed_in() -> bool:
    """True when Codex CLI has persisted ChatGPT OAuth credentials (or CODEX_API_KEY)."""
    if os.environ.get("CODEX_API_KEY", "").strip():
        return True
    auth_file = codex_home() / "auth.json"
    if not auth_file.is_file():
        return False
    try:
        data = json.loads(auth_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(data, dict) or not data:
        return False
    tokens = data.get("tokens")
    if isinstance(tokens, dict) and (tokens.get("access_token") or tokens.get("refresh_token") or tokens.get("id_token")):
        return True
    return bool(data.get("OPENAI_API_KEY") or data.get("access_token") or data.get("refresh_token"))


def _toml_str(value: str) -> str:
    """Encode a plain string as a TOML basic string literal for `-c key="value"`."""
    return json.dumps(value)


def build_codex_argv(
    *,
    binary: str = "codex",
    model: str = "",
    mcp_url: str = "http://127.0.0.1:8787/mcp",
    bearer_env_var: str | None = None,
    session_id: str | None = None,
    ephemeral: bool = False,
    effort: str = "",
) -> list[str]:
    """Build hardened `codex exec` (or `codex exec resume`) argv for Raven or a Crow.

    Always reads the prompt from stdin (`-`) so operator/crow text starting with `-` is safe.
    """
    argv: list[str] = [binary, "exec"]
    if session_id:
        argv.append("resume")

    argv += [
        "--json",
        "--skip-git-repo-check",
        "--ignore-user-config",
        "--ignore-rules",
    ]
    if ephemeral:
        argv.append("--ephemeral")
    if not session_id:
        argv += ["--sandbox", "read-only"]

    argv += [
        "-c", 'sandbox_mode="read-only"',
        "-c", 'web_search="disabled"',
        "-c", f"mcp_servers.{CODEX_MCP_SERVER}.url={_toml_str(mcp_url)}",
        # Without CORVUS there is nothing for the model to work with: the CLI is to end with an
        # error when it cannot reach the server or is refused by it. Left to itself it goes on
        # with no tools, writes nothing of it in its stream, and reports the turn as completed.
        "-c", f"mcp_servers.{CODEX_MCP_SERVER}.required=true",
        # A call to a CORVUS tool is not put to a human by the CLI: `codex exec` has nobody to
        # ask and cancels it. What a tool may do is decided in core, where a plan waits for the
        # operator. This approves the tools of this one server and nothing else of the CLI's.
        "-c", f'mcp_servers.{CODEX_MCP_SERVER}.default_tools_approval_mode="approve"',
        # The CORVUS tools are plain function calls, whatever the model's catalog entry says
        # about calling tools from code (see the module's note).
        "-c", f'features.code_mode.direct_only_tool_namespaces=["mcp__{CODEX_MCP_SERVER}"]',
        # No subagents: a model's catalog entry turns them on even with `multi_agent` disabled.
        "-c", "agents.enabled=false",
        "-c", f"project_doc_max_bytes={CODEX_GUIDE_MAX_BYTES}",
    ]
    if bearer_env_var:
        argv += ["-c", f"mcp_servers.{CODEX_MCP_SERVER}.bearer_token_env_var={_toml_str(bearer_env_var)}"]
    clean_effort = (effort or "").strip().lower()
    if clean_effort:
        codex_effort = "xhigh" if clean_effort == "max" else clean_effort
        argv += ["-c", f"model_reasoning_effort={_toml_str(codex_effort)}"]

    for feat in CODEX_DISABLED_FEATURES:
        argv += ["--disable", feat]

    if model.strip():
        argv += ["-m", model.strip()]

    if session_id:
        clean_sid = str(session_id).strip()
        if not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", clean_sid) or clean_sid.startswith("-"):
            raise ValueError(f"invalid codex session_id: {session_id!r}")
        argv.append(clean_sid)

    argv.append("-")
    return argv


def _codex_tool_name(item: dict) -> str:
    """Format a Codex `mcp_tool_call` item into CORVUS's `mcp__turboharness__<tool>` convention."""
    tool = str(item.get("tool") or item.get("name") or "").strip()
    server = str(item.get("server") or "turboharness").strip()
    if not tool:
        return "mcp__turboharness__unknown"
    if tool.startswith("mcp__"):
        return tool
    return f"mcp__{server}__{tool}"


def _stringify_result(result: Any) -> str:
    if result is None:
        return ""
    if isinstance(result, str):
        return result
    if isinstance(result, dict):
        content = result.get("content")
        if isinstance(content, list):
            parts = []
            for block in content:
                if isinstance(block, dict) and isinstance(block.get("text"), str):
                    parts.append(block["text"])
                elif isinstance(block, str):
                    parts.append(block)
            if parts:
                return "\n".join(parts)
        return json.dumps(result)
    return json.dumps(result)


def normalize_codex_event(raw: dict) -> tuple[str | None, str | None, list[dict]]:
    """Translate one `codex exec --json` JSONL object into CORVUS's Claude-compatible stream shape.

    Returns `(session_id, partial_text, claude_lines)`:
      * `session_id`: set on `thread.started` so Raven remembers the thread for `exec resume`.
      * `partial_text`: live agent text on `item.updated` for the Console streaming preview.
      * `claude_lines`: zero or more Claude-format stream-json dicts consumed by `assistant.reduce()`
        and `workers.Murder._run_crow()`.
    """
    etype = str(raw.get("type") or "")
    if etype == "thread.started":
        tid = str(raw.get("thread_id") or "").strip() or None
        lines = [{"type": "system", "session_id": tid}] if tid else []
        return tid, None, lines

    if etype == "item.started":
        item = raw.get("item") if isinstance(raw.get("item"), dict) else {}
        if item.get("type") == "mcp_tool_call":
            args = item.get("arguments")
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except ValueError:
                    args = {"raw": args}
            if not isinstance(args, dict):
                args = {}
            return None, None, [
                {
                    "type": "assistant",
                    "message": {
                        "content": [
                            {
                                "type": "tool_use",
                                "id": str(item.get("id") or ""),
                                "name": _codex_tool_name(item),
                                "input": args,
                            }
                        ]
                    },
                }
            ]
        return None, None, []

    if etype == "item.updated":
        item = raw.get("item") if isinstance(raw.get("item"), dict) else {}
        if item.get("type") == "agent_message" and isinstance(item.get("text"), str):
            return None, item["text"], []
        return None, None, []

    if etype == "item.completed":
        item = raw.get("item") if isinstance(raw.get("item"), dict) else {}
        itype = str(item.get("type") or "")
        if itype == "agent_message":
            text = str(item.get("text") or "")
            if not text:
                return None, None, []
            return None, None, [
                {"type": "assistant", "message": {"content": [{"type": "text", "text": text}]}}
            ]
        if itype == "mcp_tool_call":
            err = item.get("error")
            # `error` is a call the CLI could not make; a tool that answered with an error of its
            # own has a result and the status "failed"
            is_error = bool(err) or item.get("status") == "failed"
            if err:
                content = str(err.get("message") if isinstance(err, dict) else err)
            else:
                content = _stringify_result(item.get("result"))
            return None, None, [
                {
                    "type": "user",
                    "message": {
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": str(item.get("id") or ""),
                                "content": content,
                                "is_error": is_error,
                            }
                        ]
                    },
                }
            ]
        return None, None, []

    if etype == "turn.completed":
        usage_raw = raw.get("usage") if isinstance(raw.get("usage"), dict) else {}
        usage = {
            "input_tokens": int(usage_raw.get("input_tokens") or 0),
            "cache_read_input_tokens": int(usage_raw.get("cached_input_tokens") or 0),
            "output_tokens": int(usage_raw.get("output_tokens") or 0),
        }
        if "cache_write_input_tokens" in usage_raw:
            usage["cache_creation_input_tokens"] = int(usage_raw["cache_write_input_tokens"] or 0)
        return None, None, [
            {
                "type": "result",
                "subtype": "success",
                "is_error": False,
                "result": "",
                "usage": usage,
            }
        ]

    if etype in ("turn.failed", "error"):
        err = raw.get("error")
        if isinstance(err, dict):
            msg = str(err.get("message") or "Codex turn failed")
        else:
            msg = str(raw.get("message") or err or "Codex turn failed")
        return None, None, [
            {
                "type": "result",
                "subtype": "error",
                "is_error": True,
                "result": msg,
                "usage": {},
            }
        ]

    return None, None, []


# The kinds of item in `codex exec --json` that stay inside the conversation.
CODEX_INERT_ITEMS = frozenset({"agent_message", "reasoning", "todo_list", "error"})


def codex_item_problem(item: Any) -> str | None:
    """What one item of the CLI's stream shows the model reaching for besides a CORVUS tool, as a
    short name, or None when it is a message or a call to a CORVUS tool. The list of harmless
    kinds is closed: a command, a file change, a subagent, a web search, a tool of another MCP
    server (the CLI's own `codex` server among them) and a kind this version does not write are
    all named. A run is ended by it (through `codex_record_problem`, in `CodexEvents`), and the
    live proof (core/scripts/codex_fence_check.py) is judged with it."""
    if not isinstance(item, dict):
        return "an item that is not an object"
    kind = str(item.get("type") or "")
    if kind in CODEX_INERT_ITEMS:
        return None
    if kind == "mcp_tool_call":
        server = str(item.get("server") or "")
        return None if server == CODEX_MCP_SERVER else f"mcp_tool_call {server or '?'}/{item.get('tool') or '?'}"
    if kind == "collab_tool_call":
        return f"collab_tool_call {item.get('tool') or '?'}"
    return kind or "an item with no type"


# Every kind of record `codex exec --json` writes at this version (its `ThreadEvent`).
CODEX_RECORDS = frozenset({
    "thread.started", "turn.started", "turn.completed", "turn.failed",
    "item.started", "item.updated", "item.completed", "error",
})


def codex_record_problem(raw: Any) -> str | None:
    """What is wrong with one record of the CLI's stream, as a short name, or None. The list is
    closed on the record as it is on the item: a record of a kind this version does not write is
    named, and so is a record about an item that carries none, since neither is known to be
    harmless. Otherwise it is the item's own verdict (`codex_item_problem`)."""
    if not isinstance(raw, dict):
        return "a record that is not an object"
    kind = str(raw.get("type") or "")
    if kind not in CODEX_RECORDS:
        return f"a record of a kind CORVUS does not know ({kind[:80] or 'unnamed'})"
    if kind.startswith("item.") or "item" in raw:
        return codex_item_problem(raw.get("item"))
    return None


# How the notice starts that the CLI writes at the head of every turn now that the program that
# runs the model's code is switched off (build_codex_argv). It is expected, so it is not shown.
CODEX_EXPECTED_NOTICE = "Code Mode is unavailable"


class CodexEvents:
    """One run's event stream, read a record at a time through `normalize_codex_event`, with what
    that function cannot know because it sees one record: whether the run stayed inside the CORVUS
    tools, and whether any of its tool calls was answered.

    The settings in `build_codex_argv` are what keep the model to the CORVUS tools. This is the
    check behind them: a record that `codex_record_problem` names ends the run as denied, and it
    stays denied whatever the CLI says afterwards. `denied` is the reason, "" while there is none; the
    caller ends the process when it is set. The item is seen when the CLI writes it, which for a
    tool of its own can be after the tool has begun.

    A turn in which the model called tools and the CLI could make none of the calls (it cancelled
    them, or could not reach CORVUS) ends as an error, not as the success the CLI reports. A tool
    that answered with an error of its own was reached: that is the work, not a failed turn."""

    def __init__(self) -> None:
        self.denied = ""
        self.completed = False   # the CLI reported the turn's end, and with it the thread's usage
        self._asked = 0
        self._answered = 0
        self._unanswered = ""

    def lines(self, raw: dict) -> list[dict]:
        """`feed`, for a caller that wants the lines and a preview as an event among them."""
        _, preview, lines = self.feed(raw)
        if preview is not None:
            return [{"type": "_text_preview", "text": preview}, *lines]
        return lines

    def feed(self, raw: dict) -> tuple[str | None, str | None, list[dict]]:
        """Returns `(session_id, partial_text, claude_lines)`, as `normalize_codex_event` does."""
        if self.denied:
            return None, None, []  # nothing the CLI says after that counts
        problem = codex_record_problem(raw)
        if problem:
            if str(raw.get("type") or "") in CODEX_RECORDS:
                self.denied = (f"the Codex CLI reached for something that is not a CORVUS tool "
                               f"({problem[:120]}); the run was ended")
            else:
                self.denied = f"the Codex CLI wrote {problem}; the run was ended"   # the name is cut already
            return None, None, [{
                "type": "result", "subtype": "denied", "is_error": True, "result": self.denied,
                "reason": self.denied, "usage": {}, "total_cost_usd": None, "cost_known": False}]
        sid, partial, lines = normalize_codex_event(raw)
        kind = raw.get("type")
        item = raw.get("item") if isinstance(raw.get("item"), dict) else {}
        if kind == "item.completed" and item.get("type") == "mcp_tool_call":
            self._asked += 1
            error = item.get("error")
            if error:
                self._unanswered = str(error.get("message") if isinstance(error, dict) else error)
            else:
                self._answered += 1
        elif kind == "item.completed" and item.get("type") == "error":
            # a warning of the CLI's own (a setting it did not take, a guide it cut short)
            message = " ".join(str(item.get("message") or "").split())
            if message and not message.startswith(CODEX_EXPECTED_NOTICE):
                lines = [*lines, {"type": "cli_notice", "text": f"Codex CLI: {message[:500]}"}]
        elif kind == "turn.completed":
            self.completed = True
            if self._asked and not self._answered:
                why = (f"The Codex CLI made none of this turn's {self._asked} tool call(s): "
                       f"{' '.join(self._unanswered.split())[:300] or 'no reason given'}")
                lines = [{**line, "subtype": "error", "is_error": True, "result": why}
                         if line.get("type") == "result" else line for line in lines]
        return sid, partial, lines


def parse_device_auth(text: str) -> tuple[str | None, str | None]:
    """Extract `(verification_url, user_code)` from `codex login --device-auth` output."""
    clean = strip_ansi(text)
    url_m = _DEVICE_URL_RE.search(clean)
    code_m = _DEVICE_CODE_RE.search(clean)
    return (url_m.group(0).rstrip(".,);") if url_m else None), (code_m.group(1) if code_m else None)


class CodexLoginFlow:
    """Headless device-code OAuth sign-in (`codex login --device-auth`) driven from the GUI."""

    def __init__(self, binary_fn, workspace: Path) -> None:
        self._binary_fn = binary_fn
        self.workspace = workspace
        self.state: str = "idle"  # idle | starting | awaiting_user | done | error
        self.url: str | None = None
        self.user_code: str | None = None
        self.error: str = ""
        self._proc: asyncio.subprocess.Process | None = None
        self._reader: asyncio.Task | None = None
        self._buf: str = ""
        self._started_at: float = 0.0

    def status(self) -> dict:
        signed = codex_signed_in()
        if signed and self.state in ("starting", "awaiting_user"):
            self.state = "done"
            self.url = None
            self.user_code = None
            self.error = ""
        return {
            "state": self.state,
            "url": self.url,
            "user_code": self.user_code,
            "signed_in": signed,
            "error": self.error,
            "elapsed_s": round(time.monotonic() - self._started_at, 1) if self._started_at else 0.0,
        }

    def _login_env(self) -> dict[str, str]:
        drop = ("OPENAI_API_KEY", "CODEX_API_KEY", "OPENAI_BASE_URL")
        env = {k: v for k, v in os.environ.items() if k not in drop}
        env["BROWSER"] = "false"
        env["NO_COLOR"] = "1"
        env["TERM"] = "dumb"
        return env

    def _close_sync(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is not None and proc.returncode is None:
            with contextlib.suppress(ProcessLookupError, OSError):
                proc.terminate()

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
        self.user_code = None
        self.error = ""
        self._buf = ""
        self._started_at = 0.0
        return self.status()

    async def start(self) -> dict:
        await self.cancel()
        self.state = "starting"
        self.url = None
        self.user_code = None
        self.error = ""
        self._buf = ""
        self._started_at = time.monotonic()

        codex_home().mkdir(parents=True, exist_ok=True)
        try:
            self._proc = await asyncio.create_subprocess_exec(
                self._binary_fn(), "login", "--device-auth",
                cwd=self.workspace,
                env=self._login_env(),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                start_new_session=True,
            )
        except OSError as exc:
            self._close_sync()
            self.state = "error"
            self.error = f"Could not start Codex CLI login: {exc}"
            return self.status()

        async def pump() -> None:
            proc = self._proc
            if proc is None or proc.stdout is None:
                return
            try:
                while True:
                    chunk = await proc.stdout.read(2048)
                    if not chunk:
                        break
                    self._buf = (self._buf + strip_ansi(chunk.decode("utf-8", errors="replace")))[-12000:]
                    url, code = parse_device_auth(self._buf)
                    if url and not self.url:
                        self.url = url
                    if code and not self.user_code:
                        self.user_code = code
                    if self.url and self.user_code and self.state == "starting":
                        self.state = "awaiting_user"
                rc = await proc.wait()
                if rc == 0 or codex_signed_in():
                    self.state = "done"
                    self.url = None
                    self.user_code = None
                    self.error = ""
                elif self.state not in ("idle", "done"):
                    tail = [
                        ln.strip()
                        for ln in self._buf.splitlines()
                        if ln.strip() and "https://" not in ln and "WARNING:" not in ln
                    ]
                    self.state = "error"
                    self.error = (tail[-1][:300] if tail else f"Codex login exited with code {rc}")
            except asyncio.CancelledError:
                raise
            finally:
                self._close_sync()

        self._reader = asyncio.get_running_loop().create_task(pump())
        deadline = time.monotonic() + 12.0
        while time.monotonic() < deadline and self.state == "starting":
            await asyncio.sleep(0.1)
        if self.state == "starting":
            self.error = "Still waiting for Codex CLI to print the device-auth code…"
        return self.status()

    async def logout(self) -> dict:
        await self.cancel()
        try:
            proc = await asyncio.create_subprocess_exec(
                self._binary_fn(), "logout",
                cwd=self.workspace,
                env=self._login_env(),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.wait_for(proc.communicate(), 15)
        except (OSError, asyncio.TimeoutError):
            pass
        with contextlib.suppress(OSError):
            (codex_home() / "auth.json").unlink()
        self.state = "idle"
        self.url = None
        self.user_code = None
        self.error = ""
        return self.status()
