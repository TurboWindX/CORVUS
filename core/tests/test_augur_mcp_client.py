"""AUGUR's MCP client against a server that fails in the ways a real one does
(`augur/mcp_client.py`).

The client under test is the real one, on the real `mcp` SDK transport; only the HTTP layer is
replaced, by an in-memory server that speaks just enough Streamable HTTP. Nothing reaches a
network, and nothing waits: the one case that is about a timeout hands the client a session that
reports one.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx2
import pytest
from mcp.shared.exceptions import MCPError
from mcp_types import INVALID_PARAMS, REQUEST_TIMEOUT

from turboharness.augur import AugurError, StreamableMcpClient
from turboharness.augur import mcp_client as mcp_client_module

URL = "http://core:8787/mcp"
TOKEN = "crow-token"

INIT = {
    "protocolVersion": "2025-06-18",
    "capabilities": {"tools": {}},
    "serverInfo": {"name": "fake-core", "version": "1"},
}
TOOLS = {
    "tools": [
        {
            "name": "scope_check",
            "description": "check a target",
            "inputSchema": {"type": "object", "properties": {"target": {"type": "string"}}},
        }
    ]
}
NOT_FOUND = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Session not found"}}


def _result(request_id: Any, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _ran(text: str = "ran", **extra: Any) -> dict:
    return {"content": [{"type": "text", "text": text}], **extra}


def _sse(*chunks: str) -> httpx2.Response:
    return httpx2.Response(
        200, headers={"content-type": "text/event-stream"}, content="".join(chunks).encode("utf-8")
    )


def _event(payload: dict) -> str:
    return f"event: message\ndata: {json.dumps(payload)}\n\n"


class Core:
    """An in-memory MCP server. `on_call` and `on_list` may answer a request in its place
    (returning None leaves it to the server); `seen` is every request, with its session."""

    def __init__(self, on_call=None, on_list=None) -> None:
        self.on_call, self.on_list = on_call, on_list
        self.opened = 0
        self.known: set[str] = set()
        self.seen: list[tuple[str, str | None]] = []
        self.ran: list[dict] = []  # the arguments of every call that reached a tool
        self.tokens: set[str | None] = set()
        self.down = False

    def forget_sessions(self) -> None:
        """What a restart does."""
        self.known.clear()

    def of(self, method: str) -> list[str | None]:
        return [session for seen, session in self.seen if seen == method]

    async def __call__(self, request: httpx2.Request) -> httpx2.Response:
        if self.down:
            raise httpx2.ConnectError("connection refused")
        session = request.headers.get("mcp-session-id")
        self.tokens.add(request.headers.get("authorization"))
        if request.method == "GET":
            if request.headers.get("last-event-id"):
                self.seen.append(("resume", session))
                return httpx2.Response(404 if session not in self.known else 405, json=NOT_FOUND)
            self.seen.append(("listen", session))
            return httpx2.Response(405)
        if request.method == "DELETE":
            self.seen.append(("delete", session))
            return httpx2.Response(200)
        body = json.loads(request.content)
        method = body.get("method")
        self.seen.append((method, session))
        if method == "initialize":
            self.opened += 1
            session = f"s{self.opened}"
            self.known.add(session)
            return httpx2.Response(200, json=_result(body["id"], INIT), headers={"mcp-session-id": session})
        if session not in self.known:
            return httpx2.Response(404, json=NOT_FOUND)
        if "id" not in body:
            return httpx2.Response(202)
        if method == "tools/list":
            answer = self.on_list(self, body) if self.on_list else None
            return answer or httpx2.Response(200, json=_result(body["id"], TOOLS))
        if method == "tools/call":
            answer = self.on_call(self, body) if self.on_call else None
            if answer is not None:
                return answer
            self.ran.append(body["params"]["arguments"])
            return httpx2.Response(200, json=_result(body["id"], _ran()))
        return httpx2.Response(400)


def _client(core: Core, **kwargs: Any) -> StreamableMcpClient:
    def http_client(headers: dict[str, str], timeout: httpx2.Timeout) -> httpx2.AsyncClient:
        return httpx2.AsyncClient(headers=headers, timeout=timeout, transport=httpx2.MockTransport(core))

    return StreamableMcpClient(URL, TOKEN, http_client_factory=http_client, **kwargs)


def _with(core: Core, body, **kwargs: Any):
    async def go():
        async with _client(core, **kwargs) as client:
            return await body(client), client

    return asyncio.run(go())


# ------------------------------------------------------------------- a working session


def test_a_session_lists_and_calls() -> None:
    core = Core()

    async def body(client: StreamableMcpClient):
        tools = await client.list_tools()
        return tools, await client.call_tool("scope_check", {"target": "10.42.10.12"})

    (tools, answer), client = _with(core, body)
    assert [(t.name, t.description) for t in tools] == [("scope_check", "check a target")]
    assert tools[0].input_schema["properties"] == {"target": {"type": "string"}}
    assert answer == ("ran", False)
    assert core.ran == [{"target": "10.42.10.12"}]
    assert client.reopened == 0
    assert core.tokens == {f"Bearer {TOKEN}"}
    assert core.seen[-1] == ("delete", "s1")  # the session is given back


def test_a_tool_that_reports_an_error_is_an_error() -> None:
    """The SDK names the field `is_error`; read under its wire name it was never set, and a
    refusal by `core` reached the model as a success."""
    core = Core(on_call=lambda core, body: httpx2.Response(
        200, json=_result(body["id"], _ran("10.9.9.9 is out of scope", isError=True))
    ))
    answer, _ = _with(core, lambda client: client.call_tool("scope_check", {"target": "10.9.9.9"}))
    assert answer == ("10.9.9.9 is out of scope", True)

    core = Core(on_call=lambda core, body: httpx2.Response(
        200, json=_result(body["id"], _ran("in scope", isError=False))
    ))
    answer, _ = _with(core, lambda client: client.call_tool("scope_check", {}))
    assert answer == ("in scope", False)


# -------------------------------------------------------- a session the server forgot


def test_a_call_on_a_forgotten_session_opens_a_new_one_and_is_sent_once_more() -> None:
    core = Core()

    async def body(client: StreamableMcpClient):
        core.forget_sessions()
        first = await client.call_tool("scope_check", {"target": "10.42.10.12"})
        return first, await client.call_tool("scope_check", {"target": "10.42.10.13"})

    (first, second), client = _with(core, body)
    assert first == ("ran", False) and second == ("ran", False)
    assert client.reopened == 1
    # refused on the old session, sent once on the new one, and the next call needs nothing
    assert core.of("tools/call") == ["s1", "s2", "s2"]
    assert core.of("initialize") == [None, None]
    # the tool ran once for each call: the refused request never reached it
    assert core.ran == [{"target": "10.42.10.12"}, {"target": "10.42.10.13"}]
    assert core.tokens == {f"Bearer {TOKEN}"}  # the new session is authenticated like the old
    assert core.seen[-1] == ("delete", "s2")


def test_a_listing_on_a_forgotten_session_opens_a_new_one() -> None:
    core = Core()

    async def body(client: StreamableMcpClient):
        core.forget_sessions()
        return await client.list_tools()

    tools, client = _with(core, body)
    assert [t.name for t in tools] == ["scope_check"]
    assert client.reopened == 1 and core.of("tools/list") == ["s1", "s2"]


def test_a_server_that_forgets_every_session_is_asked_twice_and_no_more() -> None:
    class Forgetful(Core):
        async def __call__(self, request: httpx2.Request) -> httpx2.Response:
            answer = await super().__call__(request)
            if request.method == "POST" and json.loads(request.content).get("method") == "notifications/initialized":
                self.forget_sessions()
            return answer

    core = Forgetful()
    with pytest.raises(AugurError, match=r"MCP tools/call 'scope_check' failed: Session not found \(HTTP 404\)"):
        _with(core, lambda client: client.call_tool("scope_check", {}))
    assert core.of("tools/call") == ["s1", "s2"]
    assert core.ran == []


def test_a_session_that_cannot_be_opened_again_says_so() -> None:
    core = Core()
    after: list[BaseException] = []

    async def go() -> None:
        async with _client(core) as client:
            core.forget_sessions()
            original = Core.__call__

            async def refuse_new_sessions(self, request: httpx2.Request) -> httpx2.Response:
                if request.method == "POST" and json.loads(request.content).get("method") == "initialize":
                    return httpx2.Response(503, text="starting")
                return await original(self, request)

            core.__class__ = type("Starting", (Core,), {"__call__": refuse_new_sessions})
            with pytest.raises(AugurError, match=r"MCP session ended during tools/call 'scope_check' and could not be opened again.*HTTP 503"):
                await client.call_tool("scope_check", {})
            try:
                await client.call_tool("scope_check", {})
            except AugurError as exc:
                after.append(exc)

    asyncio.run(go())  # and the block is left without a second failure
    assert [str(exc) for exc in after] == ["MCP session is not open"]
    assert core.ran == []


def test_a_404_before_any_session_is_not_a_forgotten_session() -> None:
    """Without a session ID a 404 says the endpoint is not there. Opening sessions in answer to
    it would never end."""

    class Missing(Core):
        async def __call__(self, request: httpx2.Request) -> httpx2.Response:
            self.seen.append((request.method, None))
            return httpx2.Response(404, text="not here")

    core = Missing()
    with pytest.raises(AugurError, match=r"MCP connection failed.*HTTP 404"):
        _with(core, lambda client: client.list_tools())
    assert len(core.seen) == 1


def test_a_404_from_a_server_that_keeps_no_sessions_is_not_a_forgotten_session() -> None:
    """A server that hands out no session ID has no session to forget: its 404 says the method
    is not there, and a new handshake would change nothing."""

    class Sessionless(Core):
        async def __call__(self, request: httpx2.Request) -> httpx2.Response:
            if request.method != "POST":
                return httpx2.Response(405)
            body = json.loads(request.content)
            self.seen.append((body.get("method"), request.headers.get("mcp-session-id")))
            if body.get("method") == "initialize":
                return httpx2.Response(200, json=_result(body["id"], INIT))
            if "id" not in body:
                return httpx2.Response(202)
            return httpx2.Response(404, text="no such method")

    core = Sessionless()
    reopened: list[int] = []

    async def body(client: StreamableMcpClient):
        try:
            return await client.call_tool("scope_check", {})
        finally:
            reopened.append(client.reopened)

    with pytest.raises(AugurError, match=r"MCP tools/call 'scope_check' failed.*\(HTTP 404\)"):
        _with(core, body)
    assert reopened == [0]
    assert core.of("tools/call") == [None] and core.of("initialize") == [None]


# ------------------------------------------------------ an answer lost on the way


def test_lines_that_are_no_part_of_an_event_are_passed_over() -> None:
    def noisy(core: Core, body: dict) -> httpx2.Response:
        core.ran.append(body["params"]["arguments"])
        return _sse(
            ": keep-alive\n",
            "a line with no field name\n",
            "unknown-field: 1\n",
            "\n",
            ": another\n\n",
            _event(_result(body["id"], _ran("after the noise"))),
        )

    core = Core(on_call=noisy)
    answer, client = _with(core, lambda client: client.call_tool("scope_check", {"target": "a"}))
    assert answer == ("after the noise", False)
    assert core.of("tools/call") == ["s1"] and client.reopened == 0


@pytest.mark.parametrize(
    "lost",
    [
        lambda body: _sse("event: message\ndata: {not json\n\n", _event(_result(body["id"], _ran("too late")))),
        lambda body: _sse("event: message\ndata: [1, 2, 3]\n\n"),
        lambda body: _sse(": the stream ends with no answer\n\n"),
        lambda body: httpx2.Response(200, headers={"content-type": "application/json"}, content=b'{"jsonrpc": "2.0", "id"'),
    ],
    ids=["broken-json-event", "event-that-is-no-message", "stream-ends", "truncated-json-body"],
)
def test_a_call_whose_answer_is_lost_is_not_sent_again(lost) -> None:
    """The tool may have run. The model is told so, and the session stays in use."""

    def once(core: Core, body: dict) -> httpx2.Response | None:
        if body["params"]["arguments"].get("lose"):
            core.ran.append(body["params"]["arguments"])
            return lost(body)
        return None

    core = Core(on_call=once)

    async def body(client: StreamableMcpClient):
        first = await client.call_tool("exploit_run", {"lose": True})
        return first, await client.call_tool("scope_check", {"target": "b"})

    (first, second), client = _with(core, body)
    text, is_error = first
    assert is_error is True
    assert "'exploit_run'" in text and "not sent again" in text and "may have run" in text
    assert second == ("ran", False)  # the session was not lost with the answer
    assert core.ran == [{"lose": True}, {"target": "b"}]
    assert core.of("tools/call") == ["s1", "s1"] and client.reopened == 0


def test_a_listing_whose_answer_is_lost_is_asked_for_once_more() -> None:
    def first_is_broken(core: Core, body: dict) -> httpx2.Response | None:
        return _sse("event: message\ndata: {not json\n\n") if len(core.of("tools/list")) == 1 else None

    core = Core(on_list=first_is_broken)
    tools, _ = _with(core, lambda client: client.list_tools())
    assert [t.name for t in tools] == ["scope_check"]
    assert core.of("tools/list") == ["s1", "s1"]

    core = Core(on_list=lambda core, body: _sse("event: message\ndata: {not json\n\n"))
    with pytest.raises(AugurError, match="MCP tools/list: the answer could not be read, twice"):
        _with(core, lambda client: client.list_tools())
    assert core.of("tools/list") == ["s1", "s1"]


def test_a_server_restarted_during_a_call_does_not_get_the_call_twice() -> None:
    """The request was accepted, then the server went away: the stream ends, and the SDK's
    attempt to resume it is refused for its session. That refusal answers the resuming GET, not
    the call, and must not be read as leave to send the call again."""

    def accepted_then_gone(core: Core, body: dict) -> httpx2.Response:
        core.ran.append(body["params"]["arguments"])
        core.forget_sessions()
        return _sse("id: 1\nretry: 0\ndata:\n\n")

    core = Core(on_call=accepted_then_gone)
    (text, is_error), client = _with(core, lambda client: client.call_tool("exploit_run", {"n": 1}))
    assert is_error is True and "may have run" in text
    assert core.of("resume") != [] and set(core.of("resume")) == {"s1"}
    assert core.of("tools/call") == ["s1"]
    assert core.ran == [{"n": 1}] and client.reopened == 0


# -------------------------------------------------------------------- every wait ends


class _Session:
    """A session that answers from a script and records what it was asked."""

    def __init__(self, *answers: Any) -> None:
        self.answers = list(answers)
        self.asked: list[tuple[str, dict]] = []

    async def _next(self):
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer

    async def call_tool(self, name: str, **kwargs: Any):
        self.asked.append((name, kwargs))
        return await self._next()

    async def list_tools(self):
        self.asked.append(("tools/list", {}))
        return await self._next()


def test_a_call_that_is_not_answered_in_time_ends_and_is_not_sent_again() -> None:
    client = StreamableMcpClient(URL, TOKEN, call_timeout_s=42.0)
    session = _Session(MCPError(REQUEST_TIMEOUT, "Request 'tools/call' timed out"))
    client._session = session  # type: ignore[assignment]

    with pytest.raises(AugurError, match="MCP tools/call 'nmap_scan' was not answered in time and was not sent again"):
        asyncio.run(client.call_tool("nmap_scan", {"target": "10.42.10.0/24"}))
    assert session.asked == [("nmap_scan", {"arguments": {"target": "10.42.10.0/24"}, "read_timeout_seconds": 42.0})]


def test_the_handshake_and_the_http_layer_have_their_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    core = Core()
    given: dict[str, Any] = {}
    real_session = mcp_client_module.ClientSession

    def session(read_stream, write_stream, **kwargs: Any):
        given["session"] = kwargs
        return real_session(read_stream, write_stream, **kwargs)

    def http_client(headers: dict[str, str], timeout: httpx2.Timeout) -> httpx2.AsyncClient:
        given["timeout"] = timeout
        return httpx2.AsyncClient(headers=headers, timeout=timeout, transport=httpx2.MockTransport(core))

    monkeypatch.setattr(mcp_client_module, "ClientSession", session)

    async def go() -> None:
        async with StreamableMcpClient(
            URL, TOKEN, request_timeout_s=7.0, call_timeout_s=90.0, connect_timeout_s=3.0, http_client_factory=http_client
        ) as client:
            await client.list_tools()

    asyncio.run(go())
    assert given["session"] == {"read_timeout_seconds": 7.0}
    timeout = given["timeout"]
    assert (timeout.connect, timeout.write, timeout.pool, timeout.read) == (3.0, 3.0, 3.0, 90.0)


def test_the_defaults_leave_no_wait_without_an_end() -> None:
    client = StreamableMcpClient(URL)
    assert 0 < client.connect_timeout_s <= 60
    assert 0 < client.request_timeout_s <= 120
    assert 0 < client.call_timeout_s <= 600


# -------------------------------------------------------------------- failures by name


def test_a_server_that_is_not_there_is_a_failure_and_not_a_cancellation() -> None:
    """The SDK's transport fails in a task of its own and interrupts the turn by cancelling it.
    Left alone that reads as the operator having stopped the turn."""
    core = Core()
    core.down = True
    with pytest.raises(AugurError, match="MCP connection failed: ConnectError: connection refused"):
        _with(core, lambda client: client.list_tools())


def test_a_server_that_goes_away_during_a_turn_is_a_failure_and_not_a_cancellation() -> None:
    # the request of the call cannot be sent: the transport's task fails, and the turn with it
    def refused(core: Core, body: dict) -> httpx2.Response:
        raise httpx2.ConnectError("connection refused")

    core = Core(on_call=refused)
    with pytest.raises(AugurError, match="MCP transport failed: ConnectError: connection refused"):
        _with(core, lambda client: client.call_tool("scope_check", {}))
    assert core.of("tools/call") == ["s1"] and core.ran == []

    # nothing can be sent any more: the session reports itself closed
    core = Core()

    async def body(client: StreamableMcpClient):
        core.down = True
        return await client.call_tool("scope_check", {})

    with pytest.raises(AugurError, match="MCP tools/call 'scope_check' failed: Connection closed"):
        _with(core, body)
    assert core.ran == []


def test_a_refused_token_is_said_with_its_status() -> None:
    class Unauthorized(Core):
        async def __call__(self, request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(401, text="no")

    with pytest.raises(AugurError, match=r"MCP connection failed.*\(HTTP 401\)"):
        _with(Unauthorized(), lambda client: client.list_tools())

    core = Core(on_call=lambda core, body: httpx2.Response(403, text="not your tool"))
    with pytest.raises(AugurError, match=r"MCP tools/call 'scope_check' failed.*\(HTTP 403\)"):
        _with(core, lambda client: client.call_tool("scope_check", {}))
    assert core.of("tools/call") == ["s1"]


def test_an_error_the_server_answers_with_names_the_request() -> None:
    client = StreamableMcpClient(URL, TOKEN)
    client._session = _Session(MCPError(INVALID_PARAMS, "target: field required"))  # type: ignore[assignment]
    with pytest.raises(AugurError, match="MCP tools/call 'scope_check' failed: target: field required"):
        asyncio.run(client.call_tool("scope_check", {}))


def test_a_client_that_was_never_opened_says_so() -> None:
    client = StreamableMcpClient(URL, TOKEN)
    with pytest.raises(AugurError, match="MCP session is not open"):
        asyncio.run(client.call_tool("scope_check", {}))
    with pytest.raises(AugurError, match="MCP session is not open"):
        asyncio.run(client.list_tools())


# ------------------------------------------------- what is not the client's to change


def test_an_operators_stop_is_still_a_cancellation() -> None:
    core_hung = asyncio.Event

    class Hanging(Core):
        async def __call__(self, request: httpx2.Request) -> httpx2.Response:
            if request.method == "POST" and json.loads(request.content).get("method") == "tools/call":
                self.seen.append(("tools/call", "never answered"))
                self.hung.set()
                await asyncio.Event().wait()
            return await super().__call__(request)

    async def go() -> Core:
        core = Hanging()
        core.hung = core_hung()

        async def turn() -> None:
            async with _client(core) as client:
                await client.call_tool("scope_check", {})

        task = asyncio.ensure_future(turn())
        await core.hung.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        return core

    core = asyncio.run(go())
    assert core.of("tools/call") == ["never answered"]
    assert core.seen[-1] == ("delete", "s1")  # and the session was still given back


def test_a_failure_of_the_turn_itself_leaves_the_block_as_it_is() -> None:
    core = Core()

    async def go() -> None:
        async with _client(core):
            raise ValueError("the turn's own")

    with pytest.raises(ValueError, match="the turn's own"):
        asyncio.run(go())
    assert core.seen[-1] == ("delete", "s1")
