"""Core -> Gate private Unix-domain-socket client for governed pivot operations.

The socket lives in a dedicated Docker volume mounted ONLY on `core` and `gate` (never `runner`),
so no subprocess inside `runner` can reach or sniff mutating pivot control calls.
"""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

import httpx


class GateClientError(RuntimeError):
    """Raised when a gate refuses or cannot complete a control request."""

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class GateClient(Protocol):
    async def info(self) -> dict: ...
    async def list_pivots(self) -> list[dict]: ...
    async def start_pivot(
        self,
        *,
        pivot_id: str,
        agent_addr: str,
        cidrs: list[str],
        listen_port: int = 443,
        lease_ttl_s: float = 60.0,
        carrier: str | None = None,
        transport: str = "ligolo",
        via_pivot: str = "",
        agent_fingerprint: str = "",
    ) -> dict: ...
    async def report_state(self, pivot_id: str, state: str) -> dict: ...
    async def renew_pivot(self, pivot_id: str, *, lease_ttl_s: float = 60.0) -> dict: ...
    async def stop_pivot(self, pivot_id: str) -> dict: ...
    async def add_listener(self, pivot_id: str, *, listen_addr: str, listen_port: int, to: str,
                           proto: str = "tcp") -> dict: ...
    async def remove_listener(self, pivot_id: str, listener_id: int) -> dict: ...
    async def stop_all(self) -> dict: ...


class UnixGateClient:
    """Async HTTP-over-AF_UNIX client targeting `gate`'s private control socket."""

    _what = "gate"
    _env = "TH_GATE_CTL_SOCK"

    def __init__(self, socket_path: str | Path | None, timeout: float = 10.0) -> None:
        self.socket_path = str(socket_path) if socket_path else ""
        self.timeout = timeout

    def _client(self) -> httpx.AsyncClient:
        if not self.socket_path:
            raise GateClientError(f"{self._what} control socket is not configured ({self._env})")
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
            raise GateClientError(f"{self._what} control socket unreachable ({self.socket_path}): {exc}") from exc
        except OSError as exc:
            raise GateClientError(f"{self._what} control socket error ({self.socket_path}): {exc}") from exc
        if reply.status_code >= 400:
            detail = ""
            try:
                data = reply.json()
                detail = str(data.get("detail") or data)
            except ValueError:
                detail = reply.text[:300]
            raise GateClientError(detail or f"{self._what} refused request ({reply.status_code})",
                                  status=reply.status_code)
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
        listen_port: int = 443,
        lease_ttl_s: float = 60.0,
        carrier: str | None = None,
        transport: str = "ligolo",
        via_pivot: str = "",
        agent_fingerprint: str = "",
    ) -> dict:
        body: dict = {
            "pivot_id": pivot_id,
            "agent_addr": agent_addr,
            "cidrs": cidrs,
            "listen_port": int(listen_port),
            "lease_ttl_s": float(lease_ttl_s),
            "transport": transport,
            "via_pivot": via_pivot,
            "agent_fingerprint": agent_fingerprint,
        }
        if carrier:
            body["carrier"] = carrier
        return await self._req("POST", "/pivots", body)

    async def report_state(self, pivot_id: str, state: str) -> dict:
        """For a pivot the gate starts nothing for (ssh): its tunnel is up, or it is gone."""
        return await self._req("POST", f"/pivots/{pivot_id}/state", {"state": state})

    async def renew_pivot(self, pivot_id: str, *, lease_ttl_s: float = 60.0) -> dict:
        return await self._req("POST", f"/pivots/{pivot_id}/renew", {"lease_ttl_s": float(lease_ttl_s)})

    async def stop_pivot(self, pivot_id: str) -> dict:
        return await self._req("DELETE", f"/pivots/{pivot_id}")

    async def add_listener(self, pivot_id: str, *, listen_addr: str, listen_port: int, to: str,
                           proto: str = "tcp") -> dict:
        return await self._req("POST", f"/pivots/{pivot_id}/listeners", {
            "listen_addr": listen_addr, "listen_port": int(listen_port), "to": to, "proto": proto,
        })

    async def remove_listener(self, pivot_id: str, listener_id: int) -> dict:
        return await self._req("DELETE", f"/pivots/{pivot_id}/listeners/{int(listener_id)}")

    async def stop_all(self) -> dict:
        return await self._req("POST", "/pivots/stop-all")


# -- the pivot-ssh service -----------------------------------------------------------------------------


class PivotSshClient(Protocol):
    async def info(self) -> dict: ...
    async def list_tunnels(self) -> list[dict]: ...
    async def start(
        self, *, pivot_id: str, interface: str, socks_port: int, host: str, port: int, user: str,
        password: str | None, key: str | None, host_key: dict,
    ) -> dict: ...
    async def stop(self, pivot_id: str) -> dict: ...
    async def stop_all(self) -> dict: ...


class UnixPivotSshClient(PivotSshClient):
    """The pivot-ssh container's control socket: a volume mounted on `core` and `pivot-ssh` only.

    The tunnel's login (a password or a private key) is in the body of `start` and nowhere else:
    not on this process's command line, not in a file. Every failure is a GateClientError, as the
    gate's are, so one `except` covers the two services."""

    def __init__(self, socket_path: str | Path | None, timeout: float = 20.0) -> None:
        self.socket_path = str(socket_path) if socket_path else ""
        self.timeout = timeout

    async def _req(self, method: str, path: str, json_body: dict | None = None) -> dict:
        if not self.socket_path:
            raise GateClientError("the pivot-ssh service is not configured (TH_PIVOT_CTL_SOCK): only ligolo pivots")
        try:
            async with httpx.AsyncClient(
                transport=httpx.AsyncHTTPTransport(uds=self.socket_path), base_url="http://pivot-ssh",
                timeout=self.timeout,
            ) as client:
                reply = await client.request(method, path, json=json_body)
        except httpx.HTTPError as exc:
            raise GateClientError(f"pivot-ssh unreachable ({self.socket_path}): {exc}") from exc
        except OSError as exc:
            raise GateClientError(f"pivot-ssh socket error ({self.socket_path}): {exc}") from exc
        if reply.status_code >= 400:
            try:
                detail = str(reply.json().get("detail") or reply.json())
            except ValueError:
                detail = reply.text[:300]
            raise GateClientError(detail or f"pivot-ssh refused request ({reply.status_code})")
        return reply.json()

    async def info(self) -> dict:
        return await self._req("GET", "/info")

    async def list_tunnels(self) -> list[dict]:
        return list((await self._req("GET", "/ssh")).get("tunnels") or [])

    async def start(
        self, *, pivot_id: str, interface: str, socks_port: int, host: str, port: int, user: str,
        password: str | None, key: str | None, host_key: dict,
    ) -> dict:
        return await self._req("POST", "/ssh", {
            "pivot_id": pivot_id, "interface": interface, "socks_port": int(socks_port), "host": host,
            "port": int(port), "user": user, "password": password, "key": key, "host_key": host_key,
        })

    async def stop(self, pivot_id: str) -> dict:
        return await self._req("DELETE", f"/ssh/{pivot_id}")

    async def stop_all(self) -> dict:
        return await self._req("POST", "/stop-all")


class AssistantGateClient(Protocol):
    async def host_llm(self) -> dict: ...
    async def set_host_llm(self, allow: bool, ports: list[int]) -> dict: ...
    async def reset_host_llm(self, review: dict) -> dict: ...


class UnixAssistantGateClient(UnixGateClient):
    """The same, to `assistant-gate`: its socket is on a volume the `assistant` container does not
    mount, so what the assistant runs cannot ask its own firewall for anything."""

    _what = "assistant-gate"
    _env = "TH_ASSISTANT_GATE_CTL_SOCK"

    async def host_llm(self) -> dict:
        return await self._req("GET", "/host-llm")

    async def set_host_llm(self, allow: bool, ports: list[int]) -> dict:
        return await self._req("POST", "/host-llm", {"allow": bool(allow), "ports": list(ports)})

    async def reset_host_llm(self, review: dict) -> dict:
        return await self._req("POST", "/host-llm/reset", review)
