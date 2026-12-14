"""Google Antigravity CLI (`agy`) integration, for the brain and for the crows.

Runs the unmodified official CLI in its headless mode inside the isolated `assistant` container,
on the operator's own sign-in. Nothing here reads, copies or forwards that sign-in: the CLI keeps
its credentials in its own file and makes its own requests.

THE FENCE. Antigravity has no switch like `claude --tools ""` or `codex --disable`: out of the box
its agent has a shell, file tools, web search, a browser and subagents. What holds it to the
CORVUS MCP tools is four things, written fresh for every run into a directory of its own
(`write_agy_workspace`), and proven against the real CLI at the pinned version (1.5.30):

  1. An agent definition with `tools: []` and `excludeDefaultComponents: true`, chosen with
     `--agent`. Under it the model is not offered the built-in tools at all: asked to call
     `run_command` with an allow rule in place that would have let it through, it had no such
     tool. This is the layer that does the work. It is observed behaviour: the documentation
     describes it for subagents only. One built-in survives it, `manage_task` (list, read, feed
     or kill the conversation's background tasks), with nothing to act on since nothing can
     start a task; the MCP resource tools (`list_resources`, `read_resource`) survive too.
  2. Deny rules for commands, file reads and writes, and URLs. A deny rule holds in every
     permission mode. Alone they are not enough: they have no rule kind for web search or
     subagents, and both went through them.
  3. A `PreToolUse` hook that denies every tool that is not a CORVUS MCP tool. When it runs it
     blocks everything, web search and subagents included. It FAILS OPEN: a hook that exits
     non-zero, prints something else, times out or is missing lets the call through. So it is
     a third layer and never the fence.
  4. This module, reading the run's own event stream (`AgyEvents`): a step that is not a
     CORVUS MCP tool ends the run as denied, and the caller ends the process. That covers
     `manage_task`, the resource tools and any MCP server that is not CORVUS. The check is
     closed: a step is let by only when it is a response, a CORVUS tool, or one of the kinds
     known to do nothing (`AGY_INERT_STEPS`). A kind this version was never seen to write is
     denied like a foreign tool.

Never passed: `--dangerously-skip-permissions`, and `--mode auto`. The settings pin the default
mode, in which an action that would need an approval is refused, not asked about.

A SOFT DENIAL IS NOT A SUCCESS. In headless mode an action the CLI may not ask about is refused,
the run goes on, the status is SUCCESS and the exit code 0. The result then carries
`denied_actions`, and `AgyEvents` turns such a result into a failed one.

MCP. Tools are not offered to this agent unless they are marked `eager` by name in the MCP
configuration, so the caller lists the tools its token may use (core answers `tools/list` for
that token) and they are written down one by one. The configuration takes the bearer token as a
literal header, not from the environment: it is in a file, mode 0600, in the run's directory,
and the directory is removed when the run ends.

THE VERSION. All of the above was observed, not promised, so it is held to the version it was
observed at: a run is not prepared unless `agy --version` is `AGY_PROVEN_VERSION`
(`agy_version_problem`), and core/scripts/agy_fence_check.py replays the proof on a signed-in
CLI before that constant and the image's pin are moved. Nor is one prepared while the CLI's own
home holds an MCP server or an agent of the fence's name (`agy_ambient_problem`).

WHAT THE STREAM LOOKS LIKE (`--output-format stream-json`, one JSON object a line; captured
from the real CLI, the samples are in tests/fixtures/agy):
  {"event": "init", "conversation_id": ..., "init": {...}}
  {"event": "step_update", "step_update": {"step_index": 2, "state": "ACTIVE" | "DONE" | "ERROR",
      "step_type": "agent_response" | "tool" | "subagent" | ..., "tool_name": ..., "text_delta": ...,
      "usage": {...}, "tool_info": {"name", "parameters", "output", "error": {"type", "message"}}}}
  {"event": "result", "result": {"status": "SUCCESS" | "ERROR" | ..., "response", "error",
      "usage": {...}, "denied_actions": [...], "finished_reason": ...}}
The `tools` list in `init` is not the model's tool list (it is the same sixty names whatever the
agent) and is not read. A refusal has no event of its own. The one that was captured is the
provider's content safety filter blocking a response: each attempt is an `agent_response` step
that ends in ERROR with no text, the CLI tries four more times, and the result is an ERROR whose
`error` says so (exit code 3). It is passed on as an error in those words.

Sign-in is `agy login --no-browser`: the CLI prints a Google sign-in URL and reads the
authorization code from its input (`AgyLoginFlow`), which works on a pipe.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import shutil
import sys
import time
from pathlib import Path
from typing import Any

from .codex_cli import strip_ansi

AGY_MCP_SERVER = "turboharness"
# The one version of the CLI the fence was proven at (the image pins the same one; a test holds
# the two together). The fence rests on behaviour the CLI does not document, so another version
# is not run until the proof has been run again on it: core/scripts/agy_fence_check.py.
AGY_PROVEN_VERSION = "1.5.30"
AGY_AGENT = "corvus-mcp-only"
# How long `agy models` may take. The list is read inside the request that saves a model or
# refreshes the list, and core waits 20 s for the assistant service to answer such a request
# (api/app.py, assistant_call): past that the operator sees "unreachable", not the reason. The
# real CLI answered in 2 to 3 s.
AGY_MODELS_SECONDS = 12.0
AGY_TOKEN_FILE = "antigravity-oauth-token-unified"
# Rules a deny holds in every mode for. There is no rule kind for web search, subagents or
# background tasks: the agent definition and the stream check are what cover those.
AGY_DENY_RULES: tuple[str, ...] = (
    "command(*)", "unsandboxed(*)", "write_file(*)", "read_file(*)",
    "read_url(*)", "execute_url(*)", "download_url(*)",
)
# Step kinds that do nothing: seen in the captured streams (`user_input`, `system_message`,
# `error_message`) or given with a sample in the CLI's own documentation (`checkpoint`, which was
# not seen in a capture). Every other kind that is not a response or a CORVUS tool is denied.
AGY_INERT_STEPS = frozenset({"user_input", "system_message", "error_message", "checkpoint"})
_MODEL_SLUG = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._:/-]{0,198}[A-Za-z0-9])?$")  # among the ids assistant.py accepts
_COLUMNS = re.compile(r"\t+| {2,}")
_TOOL_NAME = re.compile(r"^[A-Za-z0-9_]{1,80}$")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_LOGIN_URL = re.compile(r"https://accounts\.google\.com/o/oauth2/[^\s]+")
_AUTH_CODE = re.compile(r"^[\x21-\x7e]{8,4096}$")  # one line of printable ASCII: a code or the callback URL

# The hook is a file of its own, run with -I by the interpreter the harness runs on: it imports
# nothing of the harness, so a tool call does not wait for it.
AGY_HOOK_SOURCE = '''"""PreToolUse hook: allow the CORVUS MCP tools, deny every other tool call. A third layer only:
the CLI lets a call through when this fails, so nothing depends on it alone."""
import json
import sys

PREFIX = %(prefix)r
try:
    name = str((json.load(sys.stdin).get("toolCall") or {}).get("name") or "")
except Exception:
    name = ""
if name.startswith(PREFIX):
    print(json.dumps({"decision": "allow"}))
else:
    print(json.dumps({"decision": "deny", "reason": "only the CORVUS MCP tools exist in this run"}))
'''


def agy_home() -> Path:
    """Where the CLI keeps its own state (settings, conversations, the sign-in)."""
    return Path.home() / ".gemini" / "antigravity-cli"


def agy_config_dir() -> Path:
    """Where the CLI reads configuration that applies to every run (MCP servers, hooks, agents)."""
    return Path.home() / ".gemini" / "config"


def agy_signed_in() -> bool:
    """True when the CLI has saved a sign-in. The file is looked at, never opened: with no
    keyring in the container the CLI keeps its credentials in this file."""
    try:
        return (agy_home() / AGY_TOKEN_FILE).stat().st_size > 0
    except OSError:
        return False


def agy_ambient_problem() -> str:
    """Why this home must not run a fenced agent ("" when it may).

    The CLI has no flag to ignore the configuration in its home, so an MCP server added there
    (`agy mcp add`) would be offered beside CORVUS. Its tools would still be refused (no allow
    rule) and seen (the stream check), but a run that cannot work is better not started. An
    agent definition there under the fence's own name could be read in place of the run's."""
    shadow = agy_config_dir() / "agents" / f"{AGY_AGENT}.md"
    if shadow.exists():
        return f"{shadow} would stand in for the agent CORVUS defines for each run; remove it"
    path = agy_config_dir() / "mcp_config.json"
    try:
        held_text = path.read_text(encoding="utf-8")
    except OSError:
        return ""
    if not held_text.strip():
        # The CLI makes this file itself, empty, the first time it starts in a home (seen live on
        # 1.5.30: after the sign-in, `agy models` recreated it empty as soon as it was removed).
        # An empty file configures nothing.
        return ""
    try:
        held = json.loads(held_text)
    except ValueError:
        return f"{path} is not readable JSON; remove it"
    servers = held.get("mcpServers") if isinstance(held, dict) else None
    if isinstance(servers, dict) and servers:
        names = ", ".join(sorted(str(name)[:40] for name in servers)[:5])
        return f"other MCP servers are configured for the Antigravity CLI ({names}); remove them with `agy mcp remove`"
    return ""


def mask_account(text: str) -> str:
    """The CLI names the signed-in account in what it prints; an address is not shown."""
    return _EMAIL.sub("<account>", text)


def agy_version_problem(version: str | None) -> str:
    """Why the installed CLI must not be run, or "" when it is the version the fence was proven at."""
    if version == AGY_PROVEN_VERSION:
        return ""
    found = f"is version {version[:40]}" if version else "did not say its version"
    return (f"the Antigravity CLI {found}; CORVUS runs it only at {AGY_PROVEN_VERSION}, the version its "
            "restriction to the CORVUS tools was proven at (rebuild the assistant image)")


async def _agy_says(binary: str, args: tuple[str, ...], env: dict[str, str], seconds: float) -> tuple[int | None, str, str]:
    """One short command of the CLI that runs no agent (`--version`, `models`): its exit code,
    what it printed and what it wrote on stderr. A command that does not end in time is ended,
    and its code is None. Raises OSError when the CLI cannot be started."""
    proc = await asyncio.create_subprocess_exec(
        binary, *args, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE, env=env)
    try:
        out, err = await asyncio.wait_for(proc.communicate(), seconds)
    except asyncio.TimeoutError:
        with contextlib.suppress(ProcessLookupError, OSError):
            proc.kill()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(proc.communicate(), 5)
        return None, "", ""
    return proc.returncode, strip_ansi(out.decode("utf-8", "replace")), strip_ansi(err.decode("utf-8", "replace"))


async def read_agy_version(binary: str, env: dict[str, str]) -> str | None:
    """What `agy --version` prints, or None when it could not be asked."""
    try:
        _, out, _ = await _agy_says(binary, ("--version",), env, 15)
    except OSError:
        return None
    said = out.strip().splitlines()
    return said[0].strip()[:40] if said else None


class AgyModelsError(Exception):
    """The CLI could not be asked for its models, or what it printed held none."""


def parse_agy_models(text: str) -> list[dict[str, str]]:
    """What `agy models` prints: one model a line in two columns, its slug and its name, with a
    tab between them (the CLI at 1.5.30) or a run of spaces (its documentation). A line that is
    not two columns with a slug in the first is skipped: a notice, a blank line, the "..." the
    documentation's sample ends in."""
    models: list[dict[str, str]] = []
    seen: set[str] = set()
    for line in text.splitlines():
        columns = _COLUMNS.split(line.strip(), maxsplit=1)
        if len(columns) != 2:
            continue
        slug, label = columns[0], " ".join(columns[1].split())[:120]
        if not label or not _MODEL_SLUG.match(slug) or slug in seen:
            continue
        seen.add(slug)
        models.append({"id": slug, "label": label})
    return models


async def read_agy_models(binary: str, env: dict[str, str], seconds: float = AGY_MODELS_SECONDS) -> list[dict[str, str]]:
    """The models the signed-in account may use, as the CLI itself lists them (`agy models`: it
    asks Google with its own sign-in, and runs no agent). Raises AgyModelsError with the reason."""
    try:
        code, out, err = await _agy_says(binary, ("models",), env, seconds)
    except OSError as exc:
        raise AgyModelsError(f"the Antigravity CLI could not be started: {type(exc).__name__}") from exc
    if code is None:
        raise AgyModelsError(f"the Antigravity CLI did not list its models in {seconds:.0f}s")
    if code != 0:
        why = [ln.strip() for ln in err.splitlines() if ln.strip()]
        raise AgyModelsError(mask_account(why[-1])[:300] if why else f"`agy models` ended with code {code}")
    models = parse_agy_models(out)
    if not models:
        raise AgyModelsError("`agy models` printed no model")
    return models


def agy_tool_name(name: str, server: str = AGY_MCP_SERVER) -> str | None:
    """The CLI's name for a CORVUS tool (`mcp_<server>_<tool>`) in the form the harness reads
    (`mcp__<server>__<tool>`); None for every other tool."""
    prefix = f"mcp_{server}_"
    if not name.startswith(prefix) or len(name) == len(prefix):
        return None
    return f"mcp__{server}__{name[len(prefix):]}"


def build_agy_argv(
    *,
    binary: str = "agy",
    settings: str | Path,
    model: str = "",
    effort: str = "",
    conversation_id: str | None = None,
) -> list[str]:
    """The argument vector for one fenced headless run, for the brain or for a crow.

    The prompt is not in it: it goes in on stdin as one stream-json line (`agy_stdin`), so it is
    never in a process listing. `settings` is this run's settings file; it holds for this run
    only and is never saved by the CLI."""
    argv: list[str] = [
        binary,
        "--output-format", "stream-json",
        "--input-format", "stream-json",
        "--agent", AGY_AGENT,
        "--settings", str(settings),
        "--disable-slash-commands",
    ]
    if model.strip():
        argv += ["--model", model.strip()]
    clean_effort = (effort or "").strip().lower()
    if clean_effort:
        argv += ["--effort", clean_effort]
    if conversation_id:
        argv += ["--conversation", conversation_id]
    return argv


def agy_stdin(prompt: str) -> str:
    """The prompt as the one line the CLI reads from stdin in stream-json input mode."""
    return json.dumps({"event": "user", "message": {"content": prompt}}) + "\n"


def agy_settings(server: str = AGY_MCP_SERVER) -> dict[str, Any]:
    """This run's settings: the default mode (never `auto`), no sandbox escape, nothing outside
    the workspace, the CORVUS tools allowed and the built-in kinds denied."""
    return {
        "agentMode": "",
        "toolPermission": "request-review",
        "enableTerminalSandbox": False,
        "allowNonWorkspaceAccess": False,
        "permissions": {"allow": [f"mcp({server}/*)"], "deny": list(AGY_DENY_RULES)},
    }


def agy_agent_text(system_prompt: str) -> str:
    """The agent definition: no tools of the CLI's own, none of its default prompt, and the
    harness's own text as the system prompt."""
    return (
        "---\n"
        f"name: {AGY_AGENT}\n"
        "description: CORVUS agent. It has the CORVUS MCP tools and nothing else.\n"
        "tools: []\n"
        "excludeDefaultComponents: true\n"
        "mainAgent: true\n"
        "subagent: false\n"
        "---\n"
        f"{system_prompt.strip()}\n"
    )


def agy_mcp_config(mcp_url: str, bearer: str, tools: list[str], server: str = AGY_MCP_SERVER) -> dict[str, Any]:
    """The one MCP server of the run, with each of its tools marked eager: a tool that is not
    marked is not offered to an agent that has no file tool to look it up with."""
    names = sorted({name for name in tools if isinstance(name, str) and _TOOL_NAME.match(name)})
    entry: dict[str, Any] = {"url": mcp_url, "tools": {name: {"eager": True} for name in names}}
    if bearer:
        entry["headers"] = {"Authorization": f"Bearer {bearer}"}
    return {"mcpServers": {server: entry}}


def write_agy_workspace(
    root: Path,
    *,
    mcp_url: str,
    bearer: str,
    tools: list[str],
    system_prompt: str,
    python: str | None = None,
    server: str = AGY_MCP_SERVER,
) -> Path:
    """Write one run's fence into `root` (made new, owner-only) and return its settings file.

    The CLI is started with `root` as its working directory: it reads `.agents/` there for the
    agent, the MCP server and the hook. A run with no tool to offer is not written: it could
    only fail, and an agent with nothing to call is not what was asked for."""
    if not [name for name in tools if isinstance(name, str) and _TOOL_NAME.match(name)]:
        raise ValueError("no CORVUS tool to offer the Antigravity agent")
    remove_agy_workspace(root)
    agents = root / ".agents"
    (agents / "agents").mkdir(parents=True, mode=0o700)
    with contextlib.suppress(OSError):
        os.chmod(root, 0o700)

    def put(path: Path, text: str) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    hook = root / "hook.py"
    put(hook, AGY_HOOK_SOURCE % {"prefix": f"mcp_{server}_"})
    put(agents / "agents" / f"{AGY_AGENT}.md", agy_agent_text(system_prompt))
    put(agents / "mcp_config.json", json.dumps(agy_mcp_config(mcp_url, bearer, tools, server)))
    put(agents / "hooks.json", json.dumps({"corvus-fence": {"PreToolUse": [{"matcher": "", "hooks": [
        {"type": "command", "command": f'"{python or sys.executable}" -I "{hook}"', "timeout": 10}]}]}}))
    settings = root / "settings.json"
    put(settings, json.dumps(agy_settings(server)))
    return settings


def remove_agy_workspace(root: Path) -> None:
    """Remove a run's directory, and with it the file that holds its bearer token."""
    shutil.rmtree(root, ignore_errors=True)


def _usage(raw: Any) -> dict[str, int]:
    """The CLI's token counts in the harness's names. What the model thought is output."""
    held = raw if isinstance(raw, dict) else {}

    def count(key: str) -> int:
        try:
            return max(0, int(held.get(key) or 0))
        except (TypeError, ValueError):
            return 0

    return {
        "input_tokens": count("input_tokens"),
        "cache_read_input_tokens": count("cache_read_tokens"),
        "output_tokens": count("output_tokens") + count("thinking_tokens"),
    }


class AgyEvents:
    """One run's event stream, turned a record at a time into the lines Claude Code would have
    written, which is what `assistant.reduce()` and `workers.Murder._run()` read.

    It keeps state: the text of a response arrives in pieces, and a run that reached for a tool
    outside CORVUS stays denied whatever it says afterwards. `denied` is the reason, "" while
    there is none; the caller ends the process when it is set."""

    def __init__(self, server: str = AGY_MCP_SERVER) -> None:
        self.server = server
        self.conversation = ""
        self.denied = ""
        self._text: dict[int, str] = {}
        self._announced: set[int] = set()

    def lines(self, raw: dict) -> list[dict]:
        """`feed`, for a caller that wants the lines and a preview as an event among them."""
        _, preview, lines = self.feed(raw)
        if preview is not None:
            return [{"type": "_text_preview", "text": preview}, *lines]
        return lines

    def feed(self, raw: dict) -> tuple[str | None, str | None, list[dict]]:
        """Returns `(conversation_id, partial_text, claude_lines)`, as `normalize_codex_event`
        does: the id when the run names its conversation, the text so far of a response that is
        still being written, and zero or more lines in Claude Code's stream-json shape."""
        kind = raw.get("event")
        if kind == "init":
            cid = str(raw.get("conversation_id") or "").strip()
            if not cid:
                return None, None, []
            self.conversation = cid
            return cid, None, [{"type": "system", "session_id": cid}]
        if kind == "step_update" and isinstance(raw.get("step_update"), dict):
            return None, *self._step(raw["step_update"])
        if kind == "result" and isinstance(raw.get("result"), dict):
            return None, None, self._result(raw["result"])
        return None, None, []

    def _deny(self, why: str) -> list[dict]:
        if self.denied:
            return []
        self.denied = why[:300]
        return [{"type": "result", "subtype": "denied", "is_error": True, "result": self.denied,
                 "reason": self.denied, "usage": {}, "total_cost_usd": None, "cost_known": False}]

    def _step(self, step: dict) -> tuple[str | None, list[dict]]:
        try:
            index = int(step.get("step_index"))
        except (TypeError, ValueError):
            index = -1
        state = str(step.get("state") or "")
        kind = str(step.get("step_type") or "")
        info = step.get("tool_info") if isinstance(step.get("tool_info"), dict) else {}
        name = str(step.get("tool_name") or info.get("name") or "")

        if name or kind in ("tool", "subagent"):
            return None, self._tool_step(index, state, name or kind, info)
        if kind in AGY_INERT_STEPS:
            usage = _usage(step.get("usage"))   # a checkpoint spends tokens: they count
            if self.denied or state == "ACTIVE" or not any(usage.values()):
                return None, []
            return None, [{"type": "assistant", "message": {"content": [], "usage": usage}}]
        if kind != "agent_response":
            # a kind this version was never seen to write: not known to be harmless, so not let by
            return None, self._deny(
                f"Antigravity took a step of a kind CORVUS does not know ({kind[:80] or 'unnamed'}); the run was ended")
        if self.denied:
            return None, []
        delta = step.get("text_delta")
        text = self._text.get(index, "") + (delta if isinstance(delta, str) else "")
        if state == "ACTIVE":
            self._text[index] = text
            return text, []
        self._text.pop(index, None)
        usage = _usage(step.get("usage"))
        content = [{"type": "text", "text": text.strip()}] if text.strip() else []
        if not content and not any(usage.values()):
            return None, []
        return None, [{"type": "assistant", "message": {"content": content, "usage": usage}}]

    def _tool_step(self, index: int, state: str, name: str, info: dict) -> list[dict]:
        harness_name = agy_tool_name(name, self.server)
        if harness_name is None:
            # anything the CLI did that is not a CORVUS tool: its own tools, a subagent, another
            # MCP server. It is not waited for; the caller ends the process on `denied`.
            return self._deny(f"Antigravity reached for a tool outside CORVUS ({name[:80]}); the run was ended")
        if self.denied:
            return []
        lines: list[dict] = []
        call_id = f"agy-{index}"
        if index not in self._announced:
            self._announced.add(index)
            params = info.get("parameters")
            lines.append({"type": "assistant", "message": {"content": [{
                "type": "tool_use", "id": call_id, "name": harness_name,
                "input": params if isinstance(params, dict) else {},
            }]}})
        if state != "ACTIVE":
            self._announced.discard(index)
            error = info.get("error")
            failed = state == "ERROR" or bool(error)
            if error:
                content = str(error.get("message") if isinstance(error, dict) else error)
            else:
                output = info.get("output")
                content = output if isinstance(output, str) else ("" if output is None else json.dumps(output))
            lines.append({"type": "user", "message": {"content": [{
                "type": "tool_result", "tool_use_id": call_id, "content": content, "is_error": failed,
            }]}})
        return lines

    def _result(self, result: dict) -> list[dict]:
        cid = str(result.get("conversation_id") or "").strip()
        if cid:
            self.conversation = cid
        if self.denied:
            return []  # the run was already ended as denied; nothing it says after that counts
        refused = result.get("denied_actions")
        if isinstance(refused, list) and refused:
            names = sorted({
                f"{str(item.get('action') or '?')[:40]}: {str(item.get('display_name') or '?')[:60]}"
                for item in refused if isinstance(item, dict)
            }) or ["an action"]
            return self._deny(
                "Antigravity refused an action it could not ask about (" + "; ".join(names[:5])
                + "); the run did not do what was asked")
        status = str(result.get("status") or "")
        base: dict[str, Any] = {
            "type": "result",
            "usage": _usage(result.get("usage")),
            "num_turns": result.get("num_turns"),
            # a subscription has no price per run: the cost is unknown, which is not zero
            "total_cost_usd": None,
            "cost_known": False,
        }
        if cid:
            base["session_id"] = cid
        try:
            base["duration_ms"] = int(float(result.get("duration_seconds") or 0) * 1000)
        except (TypeError, ValueError):
            pass
        if status == "SUCCESS":
            return [{**base, "subtype": "success", "is_error": False, "result": str(result.get("response") or "").rstrip()}]
        why = str(result.get("error") or "").strip() or f"Antigravity ended with status {status or 'unknown'}"
        return [{**base, "subtype": "error", "is_error": True, "result": mask_account(why)[:2000]}]


def normalize_agy_event(raw: dict, state: AgyEvents) -> tuple[str | None, str | None, list[dict]]:
    """Translate one `agy --output-format stream-json` object. The counterpart of
    `normalize_codex_event`; it needs the run's `AgyEvents`, since this stream is read in pieces."""
    return state.feed(raw)


class AgyLoginFlow:
    """Sign-in from the GUI: `agy login --no-browser` prints a Google sign-in URL and reads the
    authorization code the operator gets back, from its input.

    The code goes from the operator to the CLI's stdin and nowhere else: it is not kept, logged
    or put in a status answer. The URL holds no secret (it is the public half of the exchange)."""

    def __init__(self, binary_fn, workspace: Path) -> None:
        self._binary_fn = binary_fn
        self.workspace = workspace
        self.state: str = "idle"  # idle | starting | awaiting_code | verifying | done | error
        self.url: str | None = None
        self.error: str = ""
        self._proc: asyncio.subprocess.Process | None = None
        self._reader: asyncio.Task | None = None
        self._buf: str = ""
        self._started_at: float = 0.0

    def status(self) -> dict:
        signed = agy_signed_in()
        if signed and self.state in ("starting", "awaiting_code", "verifying") and self._proc is None:
            self.state, self.url, self.error = "done", None, ""
        return {
            "state": self.state,
            "url": self.url,
            "signed_in": signed,
            "error": self.error,
            "elapsed_s": round(time.monotonic() - self._started_at, 1) if self._started_at else 0.0,
        }

    def _login_env(self) -> dict[str, str]:
        drop = ("GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GEMINI_BASE_URL", "AGY_ADC_AUTH", "TH_MCP_TOKEN")
        env = {k: v for k, v in os.environ.items() if k not in drop}
        env.update({"BROWSER": "false", "NO_COLOR": "1", "TERM": "dumb", "AGY_CLI_DISABLE_AUTO_UPDATE": "true"})
        return env

    def _close_sync(self) -> None:
        proc, self._proc = self._proc, None
        if proc is not None and proc.returncode is None:
            with contextlib.suppress(ProcessLookupError, OSError):
                proc.terminate()

    async def cancel(self) -> dict:
        task, self._reader = self._reader, None
        self._close_sync()
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        self.state, self.url, self.error, self._buf, self._started_at = "idle", None, "", "", 0.0
        return self.status()

    async def start(self) -> dict:
        await self.cancel()
        self.state = "starting"
        self._started_at = time.monotonic()
        try:
            self._proc = await asyncio.create_subprocess_exec(
                self._binary_fn(), "login", "--no-browser",
                cwd=self.workspace,
                env=self._login_env(),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                start_new_session=os.name == "posix",
            )
        except OSError as exc:
            self._close_sync()
            self.state, self.error = "error", f"Could not start the Antigravity CLI sign-in: {exc}"
            return self.status()
        proc = self._proc

        async def pump() -> None:
            try:
                while True:
                    chunk = await proc.stdout.read(2048)
                    if not chunk:
                        break
                    self._buf = (self._buf + strip_ansi(chunk.decode("utf-8", errors="replace")))[-12000:]
                    found = _LOGIN_URL.search(self._buf)
                    if found and not self.url:
                        self.url = found.group(0).rstrip(".,);")
                    if self.url and self.state == "starting":
                        self.state = "awaiting_code"
                rc = await proc.wait()
                if rc == 0 or agy_signed_in():
                    self.state, self.url, self.error = "done", None, ""
                elif self.state not in ("idle", "done"):
                    tail = [ln.strip() for ln in self._buf.splitlines()
                            if ln.strip().startswith("Error:") and "https://" not in ln]
                    self.state = "error"
                    self.error = mask_account(tail[-1])[:300] if tail else f"Antigravity sign-in ended with code {rc}"
            finally:
                if self._proc is proc:
                    self._close_sync()

        self._reader = asyncio.get_running_loop().create_task(pump())
        deadline = time.monotonic() + 12.0
        while time.monotonic() < deadline and self.state == "starting":
            await asyncio.sleep(0.1)
        if self.state == "starting":
            self.error = "Still waiting for the Antigravity CLI to print the sign-in URL…"
        return self.status()

    async def submit(self, code: str) -> dict:
        """Hand the authorization code (or the callback URL) the operator pasted to the CLI."""
        proc = self._proc
        code = (code or "").strip()
        if proc is None or proc.returncode is not None or proc.stdin is None or self.state != "awaiting_code":
            self.error = "No sign-in is waiting for a code. Start the sign-in again."
            return self.status()
        if not _AUTH_CODE.match(code):
            self.error = "That is not an authorization code: paste the code, or the whole address the browser ended on."
            return self.status()
        self.state, self.error = "verifying", ""
        try:
            proc.stdin.write(code.encode("ascii") + b"\n")
            await proc.stdin.drain()
            proc.stdin.close()
        except (BrokenPipeError, ConnectionResetError, OSError):
            self.state, self.error = "error", "The Antigravity CLI sign-in had already ended. Start it again."
            return self.status()
        reader = self._reader
        if reader is not None:
            try:
                await asyncio.wait_for(asyncio.shield(reader), 30)
            except asyncio.CancelledError:
                raise
            except (asyncio.TimeoutError, Exception):
                pass
        return self.status()

    async def logout(self) -> dict:
        await self.cancel()
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                self._binary_fn(), "logout",
                cwd=self.workspace,
                env=self._login_env(),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.wait_for(proc.communicate(), 20)
        except asyncio.TimeoutError:
            if proc is not None and proc.returncode is None:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                with contextlib.suppress(OSError, asyncio.TimeoutError):
                    await asyncio.wait_for(proc.wait(), 5)
        except OSError:
            pass
        # the CLI's own sign-out is the one that counts; this only makes sure the file is gone
        for name in (AGY_TOKEN_FILE, AGY_TOKEN_FILE + "-session"):
            with contextlib.suppress(OSError):
                (agy_home() / name).unlink()
        self.state, self.url, self.error = "idle", None, ""
        return self.status()
