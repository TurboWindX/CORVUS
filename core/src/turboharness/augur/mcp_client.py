"""MCP Streamable HTTP client wrapper for AUGUR.

Uses the pinned `mcp` SDK so AUGUR's client cannot drift from `core`'s MCP server.
All `mcp` SDK imports stay isolated in this file so AUGUR remains cleanly extractable.
"""

from __future__ import annotations

import contextlib
import json
from typing import Any, Protocol

from mcp import ClientSession
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

from .types import AugurError, ToolSpec


class McpClient(Protocol):
    """Minimal MCP client seam used by `augur.loop` (allows fake clients in unit tests)."""

    async def list_tools(self) -> list[ToolSpec]: ...

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]: ...


class StreamableMcpClient:
    """Async context manager holding one authenticated Streamable HTTP MCP session."""

    def __init__(self, url: str, bearer_token: str = "") -> None:
        self.url = url
        self.bearer_token = bearer_token
        self._stack: contextlib.AsyncExitStack | None = None
        self._session: ClientSession | None = None

    async def __aenter__(self) -> StreamableMcpClient:
        stack = contextlib.AsyncExitStack()
        try:
            headers: dict[str, str] = {}
            if self.bearer_token:
                headers["Authorization"] = f"Bearer {self.bearer_token}"
            http_client = create_mcp_http_client(headers=headers)
            await stack.enter_async_context(http_client)
            read_stream, write_stream = await stack.enter_async_context(
                streamable_http_client(self.url, http_client=http_client)
            )
            session = await stack.enter_async_context(ClientSession(read_stream, write_stream))
            await session.initialize()
            self._stack = stack
            self._session = session
            return self
        except Exception as exc:
            await stack.aclose()
            raise AugurError(f"MCP connection failed: {exc}") from exc

    async def __aexit__(self, exc_type, exc, tb) -> None:
        self._session = None
        if self._stack is not None:
            stack, self._stack = self._stack, None
            await stack.aclose()

    async def list_tools(self) -> list[ToolSpec]:
        if self._session is None:
            raise AugurError("MCP session is not open")
        reply = await self._session.list_tools()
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
        if self._session is None:
            raise AugurError("MCP session is not open")
        reply = await self._session.call_tool(name, arguments=arguments)
        parts: list[str] = []
        for block in reply.content or []:
            text = getattr(block, "text", None)
            if text is not None:
                parts.append(str(text))
            else:
                with contextlib.suppress(Exception):
                    parts.append(json.dumps(block.model_dump()))
        joined = "\n".join(parts)
        is_error = bool(getattr(reply, "isError", False))
        return joined, is_error
