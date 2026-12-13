"""MCP Streamable HTTP client wrapper for AUGUR.

Uses the pinned `mcp` SDK so AUGUR's client cannot drift from `core`'s MCP server.
All `mcp` SDK imports stay isolated in this file so AUGUR remains cleanly extractable.

What this wrapper adds to the SDK's session:

- Every wait has an end. Connecting, the handshake and `tools/list` end after
  `request_timeout_s`, a `tools/call` after `call_timeout_s`; the SDK's own session waits for an
  answer for as long as the server keeps the stream open.
- A session the server no longer knows is opened again. `core` answers 404 to a session ID it
  does not hold (it was restarted, or the session ran out); the wrapper then opens a new session
  and sends the request once more. That is the ONE case in which a `tools/call` is sent twice,
  and it is safe: a 404 is the refusal of the request, so the tool did not run. A call whose
  answer was lost any other way (a timeout, a broken stream) is never sent again, because the
  tool may have run and its effect on the engagement must not be doubled.
- An answer that arrives unreadable costs one call and not the turn. Lines of a stream that are
  not part of an event are skipped by the SDK's reader, and the answer after them is read. When
  the answer itself is unreadable, `tools/list` (which changes nothing) is asked once more, and
  a `tools/call` comes back as an error result that says the call may have run.
- Failures are `AugurError`s that name the request, in place of the SDK's own exceptions. That
  includes a server that cannot be reached: the SDK's transport runs in tasks of its own, and
  when one of them fails the turn is interrupted by a cancellation that is the transport's and
  not the operator's. The session is therefore closed with the exception in hand, which is
  where that cancellation turns back into the failure that caused it.
"""

from __future__ import annotations

import contextlib
import json
import logging
from collections.abc import Awaitable, Callable
from typing import Any, Protocol, TypeVar

import httpx2
from mcp import ClientSession
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client
from mcp.shared.exceptions import MCPError
from mcp_types import CONNECTION_CLOSED, INVALID_REQUEST, PARSE_ERROR, REQUEST_TIMEOUT

from .types import AugurError, ToolSpec

logger = logging.getLogger(__name__)

T = TypeVar("T")

SESSION_HEADER = "mcp-session-id"

HttpClientFactory = Callable[[dict[str, str], httpx2.Timeout], httpx2.AsyncClient]


class McpClient(Protocol):
    """Minimal MCP client seam used by `augur.loop` (allows fake clients in unit tests)."""

    async def list_tools(self) -> list[ToolSpec]: ...

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]: ...


def _default_http_client(headers: dict[str, str], timeout: httpx2.Timeout) -> httpx2.AsyncClient:
    return create_mcp_http_client(headers=headers, timeout=timeout)


def _causes(exc: BaseException) -> str:
    """An exception in words; for a group, the failures inside it."""
    if isinstance(exc, BaseExceptionGroup):
        return "; ".join(_causes(inner) for inner in exc.exceptions)
    text = str(exc).strip()
    return f"{type(exc).__name__}: {text}" if text else type(exc).__name__


def _unreadable(exc: MCPError) -> bool:
    """Whether an error says that an answer was lost on the way, with the session still there."""
    if exc.code == PARSE_ERROR:
        return True
    return exc.code == CONNECTION_CLOSED and exc.message.startswith("SSE stream")


class StreamableMcpClient:
    """Async context manager holding one authenticated Streamable HTTP MCP session."""

    def __init__(
        self,
        url: str,
        bearer_token: str = "",
        *,
        request_timeout_s: float = 60.0,
        call_timeout_s: float = 300.0,
        connect_timeout_s: float = 30.0,
        http_client_factory: HttpClientFactory | None = None,
    ) -> None:
        self.url = url
        self.bearer_token = bearer_token
        self.request_timeout_s = request_timeout_s
        self.call_timeout_s = call_timeout_s
        self.connect_timeout_s = connect_timeout_s
        self.reopened = 0
        self._http_client_factory = http_client_factory or _default_http_client
        self._stack: contextlib.AsyncExitStack | None = None
        self._session: ClientSession | None = None
        # What the HTTP layer saw of the request in hand: the method of a request the server
        # refused for its session ID, and the last error status.
        self._refused = ""
        self._status = 0

    async def __aenter__(self) -> StreamableMcpClient:
        try:
            await self._open()
        except Exception as exc:
            raise AugurError(f"MCP connection failed: {_causes(exc)}{self._status_note()}") from exc
        return self

    async def __aexit__(self, exc_type, exc, tb) -> bool | None:
        self._session = None
        if self._stack is None:
            return None
        stack, self._stack = self._stack, None
        if exc is not None and isinstance(exc, Exception):
            # The turn failed for a reason of its own: that reason is what the caller is told.
            try:
                await stack.aclose()
            except Exception as closing:
                logger.debug("closing the MCP session failed: %s", _causes(closing))
            return None
        try:
            # A cancellation, or none: closed with it in hand (see the module's text).
            return await stack.__aexit__(exc_type, exc, tb)
        except ExceptionGroup as group:
            raise AugurError(f"MCP transport failed: {_causes(group)}") from group

    async def _note_response(self, response: httpx2.Response) -> None:
        """Response hook of the HTTP client. The SDK reports a refused session as a JSON-RPC
        error like any other, so the status is read here, where it is still a status."""
        request = response.request
        if response.status_code < 400 or request.method != "POST":
            return  # the listening GET and the closing DELETE are not the request in hand
        self._status = response.status_code
        if response.status_code != 404:
            return
        if not request.headers.get(SESSION_HEADER):
            return  # no session yet: a 404 then means the endpoint does not know the method
        try:
            body = json.loads(request.content)
        except (ValueError, httpx2.RequestNotRead):
            return
        if isinstance(body, dict) and isinstance(body.get("method"), str):
            self._refused = body["method"]

    def _status_note(self) -> str:
        return f" (HTTP {self._status})" if self._status else ""

    async def _open(self) -> None:
        """Open a session: HTTP client, transport, handshake. Nothing is left open on failure."""
        headers: dict[str, str] = {}
        if self.bearer_token:
            headers["Authorization"] = f"Bearer {self.bearer_token}"
        # The read timeout is the longest silence on one stream; the totals are the session's.
        timeout = httpx2.Timeout(
            self.connect_timeout_s,
            read=max(self.request_timeout_s, self.call_timeout_s),
        )
        self._refused, self._status = "", 0
        # Entered as a block, so that a failure on the way (a cancelled turn too) unwinds what
        # was opened with the exception in hand; kept open past the block when all went well.
        async with contextlib.AsyncExitStack() as stack:
            http_client = self._http_client_factory(headers, timeout)
            http_client.event_hooks.setdefault("response", []).append(self._note_response)
            await stack.enter_async_context(http_client)
            read_stream, write_stream = await stack.enter_async_context(
                streamable_http_client(self.url, http_client=http_client)
            )
            session = await stack.enter_async_context(
                ClientSession(read_stream, write_stream, read_timeout_seconds=self.request_timeout_s)
            )
            await session.initialize()
            self._stack = stack.pop_all()
            self._session = session

    async def _shut(self) -> None:
        self._session = None
        if self._stack is not None:
            stack, self._stack = self._stack, None
            await stack.aclose()

    async def _reopen(self, what: str) -> None:
        """Replace a session the server no longer knows."""
        try:
            await self._shut()
        except Exception as exc:  # the old session is gone either way
            logger.debug("closing the expired MCP session failed: %s", exc)
        try:
            await self._open()
        except Exception as exc:
            raise AugurError(
                f"MCP session ended during {what} and could not be opened again: "
                f"{_causes(exc)}{self._status_note()}"
            ) from exc
        self.reopened += 1
        logger.warning("MCP session was no longer known to the server; opened a new one for %s", what)

    def _session_refused(self, method: str, exc: MCPError) -> bool:
        """Whether the server turned this request down for its session ID, without running it."""
        if self._refused == method:
            return True
        # What the SDK itself says of a 404 that carried no JSON-RPC error.
        return exc.code == INVALID_REQUEST and exc.message == "Session terminated"

    async def _request(
        self,
        method: str,
        send: Callable[[ClientSession], Awaitable[T]],
        *,
        what: str,
        ask_again: bool,
    ) -> T:
        """Send one request. It is sent a second time only after a refusal of the session, or,
        with `ask_again` (a request that changes nothing), after an unreadable answer."""
        for last in (False, True):
            session = self._session
            if session is None:
                raise AugurError("MCP session is not open")
            self._refused, self._status = "", 0
            try:
                return await send(session)
            except MCPError as exc:
                if not last and self._session_refused(method, exc):
                    await self._reopen(what)
                    continue
                if exc.code == REQUEST_TIMEOUT:
                    raise AugurError(
                        f"MCP {what} was not answered in time and was not sent again"
                    ) from exc
                if _unreadable(exc):
                    if not last and ask_again:
                        logger.warning("MCP %s: unreadable answer (%s); asking once more", what, exc.code)
                        continue
                    raise _Unreadable(what) from exc
                raise AugurError(f"MCP {what} failed: {exc}{self._status_note()}") from exc
            except TimeoutError as exc:  # the transport's own bounded send
                raise AugurError(f"MCP {what} could not be sent in time") from exc
        raise AugurError(f"MCP {what} failed")  # not reached: the second pass returns or raises

    async def list_tools(self) -> list[ToolSpec]:
        try:
            reply = await self._request(
                "tools/list", lambda session: session.list_tools(), what="tools/list", ask_again=True
            )
        except _Unreadable as exc:
            raise AugurError(f"MCP {exc}: the answer could not be read, twice") from exc
        specs: list[ToolSpec] = []
        for item in reply.tools:
            raw_schema = getattr(item, "input_schema", None)
            if raw_schema is None:
                raw_schema = getattr(item, "inputSchema", None)
            schema = raw_schema if isinstance(raw_schema, dict) else {"type": "object", "properties": {}}
            specs.append(
                ToolSpec(
                    name=item.name,
                    description=item.description or "",
                    input_schema=schema,
                )
            )
        return specs

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        try:
            reply = await self._request(
                "tools/call",
                lambda session: session.call_tool(
                    name, arguments=arguments, read_timeout_seconds=self.call_timeout_s
                ),
                what=f"tools/call {name!r}",
                ask_again=False,
            )
        except _Unreadable:
            logger.warning("MCP tools/call %r: the answer was lost on the way", name)
            return (
                f"AUGUR: the answer to {name!r} was lost on the way (it could not be read, or the "
                "stream ended before it). The call was not sent again, because it may have run: "
                "check what it did before repeating it.",
                True,
            )
        parts: list[str] = []
        for block in reply.content or []:
            text = getattr(block, "text", None)
            if text is not None:
                parts.append(str(text))
            else:
                with contextlib.suppress(Exception):
                    parts.append(json.dumps(block.model_dump()))
        joined = "\n".join(parts)
        # `is_error` is the SDK's name for the field (`isError` on the wire, and in older SDKs).
        is_error = bool(getattr(reply, "is_error", False) or getattr(reply, "isError", False))
        return joined, is_error


class _Unreadable(Exception):
    """An answer that was lost on the way while the session stayed usable."""
