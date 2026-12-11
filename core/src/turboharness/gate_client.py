"""Core -> Gate private Unix-domain-socket client for governed pivot operations.

The socket lives in a dedicated Docker volume mounted ONLY on `core` and `gate` (never `runner`),
so no subprocess inside `runner` can reach or sniff mutating pivot control calls.
"""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

import httpx


class GateClientError(RuntimeError):
    """Raised when the gate control socket refuses or cannot complete a pivot request."""


class GateClient(Protocol):
    async def info(self) -> dict: ...
    async def list_pivots(self) -> list[dict]: ...
    async def start_pivot(
        self,
        *,
        pivot_id: str,
        agent_addr: str,
        cidrs: list[str],
        listen_port: int = 11601,
        lease_ttl_s: float = 60.0,
        carrier: str | None = None,
    ) -> dict: ...
    async def renew_pivot(self, pivot_id: str, *, lease_ttl_s: float = 60.0) -> dict: ...
    async def stop_pivot(self, pivot_id: str) -> dict: ...
    async def stop_all(self) -> dict: ...


class UnixGateClient:
    """Async HTTP-over-AF_UNIX client targeting `gate`'s private control socket."""

    def __init__(self, socket_path: str | Path | None, timeout: float = 10.0) -> None:
        self.socket_path = str(socket_path) if socket_path else ""
        self.timeout = timeout

    def _client(self) -> httpx.AsyncClient:
        if not self.socket_path:
            raise GateClientError("gate control socket is not configured (TH_GATE_CTL_SOCK)")
        return httpx.AsyncClient(
            transport=httpx.AsyncHTTPTransport(uds=self.socket_path),
            base_url="http://gate-ctl",
            timeout=self.timeout,
        )

    async def _req(self, method: str, path: str, json_body: dict | None = None) -> dict:
        try:
            async with self._client() as client:
                reply = await client.request(method, path, json=json_body)
        except httpx.HTTPError as exc:
            raise GateClientError(f"gate control socket unreachable ({self.socket_path}): {exc}") from exc
        except OSError as exc:
            raise GateClientError(f"gate control socket error ({self.socket_path}): {exc}") from exc
        if reply.status_code >= 400:
            detail = ""
            try:
                data = reply.json()
                detail = str(data.get("detail") or data)
            except ValueError:
                detail = reply.text[:300]
            raise GateClientError(detail or f"gate refused request ({reply.status_code})")
        return reply.json()

    async def info(self) -> dict:
        return await self._req("GET", "/info")

    async def list_pivots(self) -> list[dict]:
        data = await self._req("GET", "/pivots")
        return list(data.get("pivots") or [])

    async def start_pivot(
        self,
        *,
        pivot_id: str,
        agent_addr: str,
        cidrs: list[str],
        listen_port: int = 11601,
        lease_ttl_s: float = 60.0,
        carrier: str | None = None,
    ) -> dict:
        body: dict = {
            "pivot_id": pivot_id,
            "agent_addr": agent_addr,
            "cidrs": cidrs,
            "listen_port": int(listen_port),
            "lease_ttl_s": float(lease_ttl_s),
        }
        if carrier:
            body["carrier"] = carrier
        return await self._req("POST", "/pivots", body)

    async def renew_pivot(self, pivot_id: str, *, lease_ttl_s: float = 60.0) -> dict:
        return await self._req("POST", f"/pivots/{pivot_id}/renew", {"lease_ttl_s": float(lease_ttl_s)})

    async def stop_pivot(self, pivot_id: str) -> dict:
        return await self._req("DELETE", f"/pivots/{pivot_id}")

    async def stop_all(self) -> dict:
        return await self._req("POST", "/pivots/stop-all")
