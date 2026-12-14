"""The token of an MCP client of the operator's own: made and revoked in the GUI (auth.ClientToken),
kept as a digest, and what lets that client call /mcp while a crow lease is live or a token is
required."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from test_api import INIT, client, sign_in
from turboharness.api.app import create_app
from turboharness.auth import CLIENT_TOKEN_PREFIX, ClientToken

TASK = [{"name": "w-1", "brief": "scan", "addresses": ["10.213.77.5"], "tools": ["scope_check"]}]


def call(c: TestClient, token: str | None = None, header: str = "Authorization"):
    headers = {"Accept": "application/json, text/event-stream"}
    if token is not None:
        headers[header] = f"Bearer {token}" if header == "Authorization" else token
    return c.post("/mcp", json=INIT, headers=headers)


def operator(c: TestClient) -> dict:
    return {"X-Operator-Token": c.token}


def test_the_token_is_shown_once_and_only_its_digest_is_kept(tmp_path):
    held = ClientToken(tmp_path / "data" / "mcp-client.token")
    assert held.status() == {"set": False, "created_at": None, "ends_with": None}
    assert not held.matches("") and not held.matches("anything")

    token = held.issue()
    assert token.startswith(CLIENT_TOKEN_PREFIX) and len(token) > 50
    on_disk = (tmp_path / "data" / "mcp-client.token").read_text(encoding="utf-8")
    assert token not in on_disk and set(json.loads(on_disk)) == {"sha256", "created_at", "ends_with"}
    status = held.status()
    assert status["set"] and status["ends_with"] == token[-4:] and status["created_at"]
    assert held.matches(token) and not held.matches(token[:-1]) and not held.matches(token + "x")
    assert not held.matches("café")                      # a value that is not ASCII is only wrong

    # it is there after a restart, and another one replaces it at once
    again = ClientToken(tmp_path / "data" / "mcp-client.token")
    assert again.matches(token) and again.status() == status
    second = again.issue()
    assert second != token and again.matches(second) and not again.matches(token)

    assert again.revoke() is True and again.revoke() is False
    assert not again.matches(second) and not (tmp_path / "data" / "mcp-client.token").exists()
    assert ClientToken(tmp_path / "data" / "mcp-client.token").status()["set"] is False


def test_a_file_that_is_not_a_record_of_a_token_is_no_token(tmp_path):
    path = tmp_path / "mcp-client.token"
    for text in ("", "not json", "[]", '{"sha256": "short"}', '{"sha256": "' + "Z" * 64 + '"}'):
        path.write_text(text, encoding="utf-8")
        held = ClientToken(path)
        assert held.status()["set"] is False and not held.matches("") and not held.matches("Z" * 64)


def test_only_the_operator_makes_reads_or_revokes_the_token(settings, runner):
    with client(settings, runner) as c:
        for method, path in (("get", "/api/mcp-token"), ("post", "/api/mcp-token"), ("post", "/api/mcp-token/revoke")):
            assert getattr(c, method)(path).status_code == 401
        assert c.harness.mcp_client.status()["set"] is False
        sign_in(c)
        assert c.get("/api/mcp-token", headers=operator(c)).json() == {
            "set": False, "created_at": None, "ends_with": None, "required": False}

        made = c.post("/api/mcp-token", headers=operator(c)).json()
        token = made.pop("token")
        assert made["set"] and made["ends_with"] == token[-4:] and made["required"] is False
        # it is in no later answer, and not in the evidence log
        assert c.get("/api/mcp-token", headers=operator(c)).json() == made
        log = json.dumps(c.harness.evidence.read())
        assert token not in log and '"mcp_client_token_issued"' in log
        assert c.harness.evidence.read()[-1]["payload"] == {"replaced": False}

        replaced = c.post("/api/mcp-token", headers=operator(c)).json()
        assert replaced["token"] != token and c.harness.evidence.read()[-1]["payload"] == {"replaced": True}
        assert c.harness.mcp_client.matches(replaced["token"]) and not c.harness.mcp_client.matches(token)

        assert c.post("/api/mcp-token/revoke", headers=operator(c)).json()["set"] is False
        assert c.harness.evidence.read()[-1]["kind"] == "mcp_client_token_revoked"
        records = len(c.harness.evidence.read())
        assert c.post("/api/mcp-token/revoke", headers=operator(c)).json()["set"] is False
        assert len(c.harness.evidence.read()) == records        # nothing was revoked: nothing is written


def test_the_operators_client_is_served_while_a_crow_lease_is_live(settings, runner):
    settings = settings.model_copy(update={"mcp_token": ""})
    with client(settings, runner) as c:
        sign_in(c)
        token = c.post("/api/mcp-token", headers=operator(c)).json()["token"]
        assert call(c).status_code == 200                       # no lease, no token asked for
        _, ids, crow_tokens, _ = c.harness.crows.mint_murder(TASK, {"scope_check"})
        assert c.get("/api/mcp-token", headers=operator(c)).json()["required"] is True

        assert call(c).status_code == 401
        assert call(c, "corvus_mcp_not-the-one").status_code == 401
        assert call(c, token).status_code == 200
        assert call(c, token, header="X-MCP-Token").status_code == 200
        assert call(c, crow_tokens["w-1"]).status_code == 200   # a crow is still a crow

        # revoked, it is a wrong token like any other; the crow's lease is not touched
        c.post("/api/mcp-token/revoke", headers=operator(c))
        assert call(c, token).status_code == 401
        assert call(c, crow_tokens["w-1"]).status_code == 200
        c.harness.crows.revoke_crow(ids["w-1"])
        assert call(c).status_code == 200


def test_the_operators_client_is_served_where_the_deployment_sets_a_token_of_its_own(settings, runner):
    settings = settings.model_copy(update={"mcp_token": "set-by-the-deployment"})
    with client(settings, runner) as c:
        sign_in(c)
        state = c.post("/api/mcp-token", headers=operator(c)).json()
        assert state["required"] is True
        assert call(c).status_code == 401 and call(c, "wrong").status_code == 401
        assert call(c, "set-by-the-deployment").status_code == 200
        assert call(c, state["token"]).status_code == 200


def test_the_token_outlives_a_restart_of_core(settings, runner):
    settings = settings.model_copy(update={"mcp_token": "set-by-the-deployment"})
    with client(settings, runner) as c:
        sign_in(c)
        token = c.post("/api/mcp-token", headers=operator(c)).json()["token"]
    with TestClient(create_app(settings, runner=runner), base_url="http://localhost:8787") as again:
        assert call(again, token).status_code == 200 and call(again, token + "x").status_code == 401
