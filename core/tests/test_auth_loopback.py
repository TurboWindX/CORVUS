"""T05. Real HTTP and MCP session headers, ephemeral loopback server, inert runner."""

import asyncio
from contextlib import asynccontextmanager
import json
import multiprocessing
import socket

import httpx
import uvicorn

from conftest import FakeRunner
from test_api import INIT, PASSPHRASE
from turboharness.api.app import create_app
from turboharness.auth import SESSION_SECONDS


def _rpc_result(response, request_id):
    response.raise_for_status()
    data = [line[5:] for line in response.text.splitlines() if line.startswith("data:") and line[5:].strip()]
    reply = json.loads(data[-1]) if data else response.json()
    assert reply["id"] == request_id and "error" not in reply
    return reply["result"]


@asynccontextmanager
async def _serve(app):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{sock.getsockname()[1]}"
        server = uvicorn.Server(uvicorn.Config(app, log_config=None, access_log=False, ws="none"))
        task = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            async with asyncio.timeout(10):
                while not server.started:
                    if task.done():
                        await task
                        raise RuntimeError("core stopped before startup")
                    await asyncio.sleep(0.01)
            async with httpx.AsyncClient(base_url=url, trust_env=False, timeout=10) as client:
                yield client
        finally:
            server.should_exit = True
            await asyncio.wait_for(task, timeout=10)


def _check_after_restart(settings, operator_token, current, replaced, revoked):
    # A fresh interpreter loads only persistent state. No global session cache
    # or in-memory token object from the first server can affect this check.
    async def check():
        async with _serve(create_app(settings, runner=FakeRunner())) as fresh:
            assert (await fresh.get("/api/plans", headers={"X-Operator-Token": operator_token})).status_code == 401
            for old in (replaced, revoked):
                assert (await fresh.post("/mcp", headers=old, json=INIT)).status_code == 401
            auth = {key: current[key] for key in ("Accept", "Authorization")}
            response = await fresh.post("/mcp", headers=auth, json=INIT)
            assert _rpc_result(response, INIT["id"])["serverInfo"]["name"] == "TurboHarness"
            assert response.headers["mcp-session-id"] != current["Mcp-Session-Id"]

    asyncio.run(check())


def test_operator_and_mcp_sessions_are_independent_over_http(settings, runner):
    async def exercise():
        app = create_app(settings, runner=runner)
        harness = app.state.harness
        login = {"passphrase": PASSPHRASE}
        accept = {"Accept": "application/json, text/event-stream"}
        ping = {"jsonrpc": "2.0", "id": 2, "method": "ping"}
        async with _serve(app) as c:
            assert (await c.get("/api/plans")).status_code == 401
            setup = {**login, "setup_token": harness.auth.setup_token}
            (await c.post("/api/setup", json=setup)).raise_for_status()
            operator = (await c.post("/api/login", json=login)).raise_for_status().json()["token"]
            gui = {"X-Operator-Token": operator}
            assert (await c.get("/api/plans", headers=gui)).status_code == 200
            assert (await c.post("/mcp", headers={**accept, **gui}, json=INIT)).status_code == 401

            async def issue():
                token = (await c.post("/api/mcp-token", headers=gui)).raise_for_status().json()["token"]
                auth = {**accept, "Authorization": f"Bearer {token}"}
                init = await c.post("/mcp", headers=auth, json=INIT)
                assert _rpc_result(init, INIT["id"])["serverInfo"]["name"] == "TurboHarness"
                headers = {**auth, "Mcp-Session-Id": init.headers["mcp-session-id"]}
                ready = {"jsonrpc": "2.0", "method": "notifications/initialized"}
                (await c.post("/mcp", headers=headers, json=ready)).raise_for_status()
                return headers

            first = await issue()
            second = await issue()
            assert (await c.post("/mcp", headers=first, json=ping)).status_code == 401
            assert _rpc_result(await c.post("/mcp", headers=second, json=ping), ping["id"]) == {}
            (await c.post("/api/mcp-token/revoke", headers=gui)).raise_for_status()
            assert (await c.post("/mcp", headers=second, json=ping)).status_code == 401
            current = await issue()
            (await c.post("/api/logout", headers=gui)).raise_for_status()
            assert (await c.get("/api/plans", headers=gui)).status_code == 401
            assert _rpc_result(await c.post("/mcp", headers=current, json=ping), ping["id"]) == {}
            session = (await c.post("/api/login", json=login)).raise_for_status().json()["token"]
            future = harness.auth._clock() + SESSION_SECONDS + 1
            harness.auth._clock = lambda: future
            assert (await c.get("/api/plans", headers={"X-Operator-Token": session})).status_code == 401
            active = (await c.post("/api/login", json=login)).raise_for_status().json()["token"]
            assert (await c.get("/api/plans", headers={"X-Operator-Token": active})).status_code == 200

        restarted = multiprocessing.get_context("spawn").Process(
            target=_check_after_restart, args=(settings, active, current, first, second)
        )
        restarted.start()
        try:
            restarted.join(timeout=30)
            assert restarted.exitcode == 0, "authentication checks in the restarted core failed"
        finally:
            if restarted.is_alive():
                restarted.kill()
                restarted.join(timeout=5)
            restarted.close()
        log = harness.evidence.path.read_text(encoding="utf-8")
        for credential in (operator, session, active, setup["setup_token"], PASSPHRASE,
                           *(headers["Authorization"].split()[1] for headers in (first, second, current))):
            assert credential not in log

    asyncio.run(exercise())
