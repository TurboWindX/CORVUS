"""Tests for the `harness_issue` MCP tool, evidence tracking, mission count, and operator ack."""

from __future__ import annotations

import asyncio
import json

from fastapi.testclient import TestClient

from turboharness.api.app import create_app
from turboharness.evidence.log import EvidenceLog
from turboharness.mcp_server import build_mcp
from turboharness.murder import bind_crow, unbind_crow
from turboharness.service import Harness
from turboharness.workers import CROW_NEVER


def _call(mcp, name: str, **arguments) -> dict:
    async def go() -> dict:
        result = await mcp.call_tool(name, arguments)
        structured = getattr(result, "structured_content", None) or getattr(result, "structuredContent", None)
        if isinstance(structured, dict):
            return structured
        parts = result if isinstance(result, (list, tuple)) else [result]
        for part in parts:
            if isinstance(part, dict):
                return part
            blocks = part if isinstance(part, list) else getattr(part, "content", None) or []
            for block in blocks:
                if getattr(block, "text", None):
                    return json.loads(block.text)
        raise AssertionError(f"no answer from {name}: {result!r}")

    return asyncio.run(go())


def _operator_headers(client: TestClient) -> dict[str, str]:
    token = client.app.state.harness.auth.setup_token
    setup = client.post(
        "/api/setup",
        json={"setup_token": token, "passphrase": "operator-passphrase-123"},
    )
    assert setup.status_code == 200
    login = client.post("/api/login", json={"passphrase": "operator-passphrase-123"})
    assert login.status_code == 200
    return {"X-Operator-Token": login.json()["token"]}


def test_harness_issue_records_for_raven_and_crow_and_validates(settings, runner):
    h = Harness(settings, runner=runner)
    mcp = build_mcp(h)

    # Validation checks
    bad_kind = _call(mcp, "harness_issue", kind="made_up", detail="something")
    assert "error" in bad_kind and "unknown kind" in bad_kind["error"]
    empty_detail = _call(mcp, "harness_issue", kind="argument_defect", detail="   ")
    assert "error" in empty_detail and "detail" in empty_detail["error"]

    # Raven records an issue
    res = _call(
        mcp,
        "harness_issue",
        kind="argument_defect",
        detail="nxc rejected --bad-flag on smb enum",
        tool_name="ldap_enum",
        plan_id="plan-123",
    )
    assert res["recorded"] is True
    assert res["kind"] == "argument_defect"
    assert res["open_issues"] == 1

    # Crow can also be leased harness_issue and its identity is recorded on the evidence entry
    assert "harness_issue" not in CROW_NEVER
    mid, _, _, leases = h.crows.mint_murder(
        [{"name": "triage-1", "brief": "check", "addresses": ["10.213.77.10"], "tools": ["harness_issue"]}],
        {"harness_issue"},
        never=CROW_NEVER,
    )
    tok = bind_crow(leases[0])
    try:
        crow_res = _call(
            mcp,
            "harness_issue",
            kind="blocked_unattended",
            detail="share requires Kerberos ticket not present in depot",
            tool_name="snaffle",
        )
    finally:
        unbind_crow(tok)

    assert crow_res["recorded"] is True
    assert crow_res["open_issues"] == 2

    open_issues = h.evidence.open_harness_issues()
    assert len(open_issues) == 2
    assert open_issues[0]["operator"] == "crow:triage-1"
    assert open_issues[0]["payload"]["crow"] == leases[0].crow_id
    assert open_issues[0]["payload"]["murder"] == mid
    assert open_issues[1]["operator"] == "brain"
    assert open_issues[1]["payload"]["tool"] == "ldap_enum"
    assert open_issues[1]["payload"]["plan"] == "plan-123"

    # Reloading EvidenceLog from disk preserves open_harness_issues cleanly
    reloaded = EvidenceLog(h.evidence.path, h.evidence.engagement)
    assert len(reloaded.open_harness_issues()) == 2
    assert reloaded.verify() == (True, None)


def test_harness_issue_api_mission_badge_and_operator_ack(settings, runner):
    app = create_app(settings, runner=runner)
    with TestClient(app, base_url="http://localhost:8787") as client:
        headers = _operator_headers(client)
        h: Harness = app.state.harness
        mcp = build_mcp(h)

        assert client.get("/api/mission", headers=headers).json()["harness_issues"] == 0
        assert client.get("/api/evidence", headers=headers).json()["open_harness_issues"] == []

        _call(mcp, "harness_issue", kind="tool_error", detail="certipy crashed parsing CA banner", tool_name="adcs_find")
        assert client.get("/api/mission", headers=headers).json()["harness_issues"] == 1
        ev = client.get("/api/evidence", headers=headers).json()
        assert len(ev["open_harness_issues"]) == 1
        assert ev["open_harness_issues"][0]["payload"]["kind"] == "tool_error"

        # Ack requires operator auth
        assert client.post("/api/evidence/issues/ack").status_code == 401
        ack = client.post("/api/evidence/issues/ack", headers=headers)
        assert ack.status_code == 200
        assert ack.json() == {"acknowledged": 1}

        assert client.get("/api/mission", headers=headers).json()["harness_issues"] == 0
        assert client.get("/api/evidence", headers=headers).json()["open_harness_issues"] == []

        # Reloading after ack keeps open issues empty and hash chain intact
        reloaded = EvidenceLog(h.evidence.path, h.evidence.engagement)
        assert reloaded.open_harness_issues() == []
        assert reloaded.verify() == (True, None)


def test_harness_issue_enforces_open_flood_cap(settings, runner):
    h = Harness(settings, runner=runner)
    mcp = build_mcp(h)
    for i in range(50):
        res = _call(mcp, "harness_issue", kind="other", detail=f"issue {i}")
        assert res["recorded"] is True
    blocked = _call(mcp, "harness_issue", kind="other", detail="issue 50")
    assert "error" in blocked and "too many" in blocked["error"]
