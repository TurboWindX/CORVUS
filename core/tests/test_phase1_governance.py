from __future__ import annotations

import asyncio
import json
from pathlib import Path

from fastapi.testclient import TestClient

from turboharness.api.app import create_app
from turboharness.assistant import Brain, reduce
from turboharness.mcp_server import build_mcp
from turboharness.procedures import PROCEDURES
from turboharness.proposer import Proposer
from turboharness.service import Harness
from turboharness.settings import Settings


def _harness(tmp_path: Path) -> Harness:
    settings = Settings(
        data_dir=tmp_path / "data",
        engagements_dir=tmp_path / "eng",
        engagement_dir=Path(__file__).resolve().parents[2] / "engagements" / "demo",
    )
    return Harness(settings)


def test_every_procedure_tool_exists_in_mcp_and_traces_item(tmp_path: Path) -> None:
    h = _harness(tmp_path)
    mcp = build_mcp(h)
    registered = {t.name for t in asyncio.run(mcp.list_tools())}

    assert "procedure" in registered
    assert "intel_matches" in registered
    assert "intel_catalog" in registered

    for proc in PROCEDURES.values():
        assert proc.trigger.strip(), f"procedure {proc.id} must declare a deterministic trigger"
        for tool_name in proc.tools:
            assert tool_name in registered, f"procedure {proc.id} references nonexistent MCP tool {tool_name!r}"

    # Call procedure via MCP and verify assistant_tool trace captures allowlisted item id
    async def call_all():
        res_list = await mcp.call_tool("procedure", {})
        res_one = await mcp.call_tool("procedure", {"id": "advisory-triage"})
        res_bad = await mcp.call_tool("procedure", {"id": "not-a-real-proc"})
        return res_list, res_one, res_bad

    asyncio.run(call_all())
    traces = [r for r in h.evidence.read(limit=50) if r["kind"] == "assistant_tool" and r["payload"].get("tool") == "procedure"]
    assert [t["payload"].get("item") for t in traces] == ["list", "advisory-triage", "unknown"]


def test_budget_caps_persist_and_pause_proposer(tmp_path: Path) -> None:
    h = _harness(tmp_path)
    status = h.autonomy.set_budget(max_turns=3, max_cost_usd=1.50, max_tokens=100_000, operator="operator")
    assert not status["exceeded"]

    # Sync live usage under cap
    under = h.autonomy.budget_status({"turns": 2, "input_tokens": 20_000, "output_tokens": 5_000, "cost_usd": 0.45})
    assert not under["exceeded"]
    assert under["usage"]["total_tokens"] == 25_000

    # Sync live usage over cap -> proposer pauses cleanly
    over = h.autonomy.budget_status({"turns": 3, "input_tokens": 80_000, "output_tokens": 5_000, "cost_usd": 1.60})
    assert over["exceeded"]
    assert any("turns 3/3" in r for r in over["reasons"])
    assert any("spend $1.60/$1.50" in r for r in over["reasons"])

    async def fake_call(method: str, path: str, **kwargs):
        if path == "/state":
            return {"signed_in": True, "busy": False, "usage": {"turns": 3, "cost_usd": 1.60}}
        raise AssertionError("proposer must not POST /turn when budget is exceeded")

    prop = Proposer(h, fake_call)
    prop.operator_arrived()
    sent = asyncio.run(prop.round())
    assert sent is False
    assert "budget reached" in prop.last

    # Reset clears usage
    reset = h.autonomy.reset_usage("operator")
    assert not reset["exceeded"]
    assert reset["usage"]["turns"] == 0


def test_assistant_reduce_captures_usage_and_brain_persists(tmp_path: Path) -> None:
    events = reduce(
        {
            "type": "result",
            "subtype": "success",
            "is_error": False,
            "num_turns": 2,
            "duration_ms": 1200,
            "total_cost_usd": 0.35,
            "usage": {
                "input_tokens": 100,
                "output_tokens": 250,
                "cache_read_input_tokens": 4000,
                "cache_creation_input_tokens": 12000,
            },
        }
    )
    assert len(events) == 1
    done = events[0]
    assert done["input_tokens"] == 100
    assert done["output_tokens"] == 250
    assert done["cache_read_tokens"] == 4000
    assert done["cache_creation_tokens"] == 12000
    assert done["cost_usd"] == 0.35

    brain = Brain(workspace=tmp_path / "ws", state_dir=tmp_path / "st")
    brain._record_usage(done)
    reloaded = Brain(workspace=tmp_path / "ws", state_dir=tmp_path / "st")
    assert reloaded.usage["turns"] == 1
    assert reloaded.usage["cost_usd"] == 0.35
    assert reloaded.usage["cache_creation_tokens"] == 12000


def test_proposer_advisories_nudge_and_mcp_bearer_guard(tmp_path: Path) -> None:
    settings = Settings(
        data_dir=tmp_path / "data",
        engagements_dir=tmp_path / "eng",
        engagement_dir=Path(__file__).resolve().parents[2] / "engagements" / "demo",
        mcp_token="secret-mcp-token-123",
    )
    app = create_app(settings)
    client = TestClient(app, base_url="http://localhost:8787")

    # Unauthenticated /mcp rejected when TH_MCP_TOKEN is configured
    unauth = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert unauth.status_code == 401

    wrong = client.post(
        "/mcp",
        headers={"Authorization": "Bearer wrong-token"},
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
    )
    assert wrong.status_code == 401

    # Advisory push triggers only when unreviewed high-signal matches exist
    h: Harness = app.state.harness
    h.store.hosts["10.2.10.20"] = {
        "address": "10.2.10.20",
        "ports": {
            "80/tcp": {
                "port": 80,
                "state": "open",
                "service": "http",
                "product": "Apache httpd",
                "version": "2.4.49",
            }
        },
    }
    h.intel_cache.import_bundle(
        json.dumps(
            {
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2021-41773",
                        "vendorProject": "Apache",
                        "product": "HTTP Server",
                        "vulnerabilityName": "Apache HTTP Server 2.4.49 Path Traversal",
                        "dateAdded": "2021-11-03",
                        "shortDescription": "Path traversal in Apache HTTP Server 2.4.49.",
                        "requiredAction": "Upgrade Apache.",
                        "dueDate": "2021-11-17",
                    }
                ]
            }
        )
    )
    prop = Proposer(h, lambda *a, **kw: None)  # type: ignore[arg-type]
    sentences: list[str] = []
    prop._advisories(sentences)
    assert len(sentences) == 1
    assert "procedure('advisory-triage')" in sentences[0]
    assert "intel_matches" in sentences[0]


def test_stop_pauses_proposer_until_operator_resumes(tmp_path: Path) -> None:
    h = _harness(tmp_path)
    posted: list[dict] = []

    async def fake_call(method: str, path: str, **kwargs):
        if path == "/state":
            return {"signed_in": True, "busy": False, "usage": {"turns": 1, "cost_usd": 0.1}}
        if path == "/turn":
            posted.append(kwargs.get("json") or {})
            return {"ok": True}
        return {}

    prop = Proposer(h, fake_call)
    prop.operator_arrived()
    prop.pause_on_stop()
    # Even with kickoff pending, round() must not wake the assistant while paused by Stop
    assert asyncio.run(prop.round()) is False
    assert posted == []
    assert "stopped by the operator" in prop.last

    # Once the operator sends a new turn (or re-enables auto-propose), nudges work again
    prop.resume_from_operator()
    assert asyncio.run(prop.round()) is True
    assert len(posted) == 1


def test_claude_cli_cumulative_session_cost_records_deltas(tmp_path: Path) -> None:
    brain = Brain(workspace=tmp_path / "ws", state_dir=tmp_path / "st")
    sid = "sess-resume-1"
    ev1 = {"kind": "done", "cost_usd": 2.65, "input_tokens": 10, "output_tokens": 100}
    ev2 = {"kind": "done", "cost_usd": 5.77, "input_tokens": 10, "output_tokens": 100}
    ev3 = {"kind": "done", "cost_usd": 8.90, "input_tokens": 10, "output_tokens": 100}

    brain._record_usage(ev1, session_id=sid, cumulative_cost=True)
    brain._record_usage(ev2, session_id=sid, cumulative_cost=True)
    assert ev1["cost_usd"] == 2.65
    assert ev2["cost_usd"] == 3.12
    assert brain.usage["cost_usd"] == 5.77

    # Highwater persists across restart so resumed turn 3 still records only the delta
    reloaded = Brain(workspace=tmp_path / "ws", state_dir=tmp_path / "st")
    reloaded._record_usage(ev3, session_id=sid, cumulative_cost=True)
    assert ev3["cost_usd"] == 3.13
    assert reloaded.usage["cost_usd"] == 8.90
    # A new session adds cleanly on top of previous sessions
    ev4 = {"kind": "done", "cost_usd": 1.10, "input_tokens": 5, "output_tokens": 50}
    reloaded._record_usage(ev4, session_id="sess-new-2", cumulative_cost=True)
    assert reloaded.usage["cost_usd"] == 10.00

