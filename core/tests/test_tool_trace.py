"""The brain's trace: every MCP tool call leaves an `assistant_tool` record in the evidence log.

Until this existed nobody could tell from an engagement whether the brain had read a playbook's
tradecraft, called resume_brief, or pulled a procedure on its own. The record holds the tool's
name, the plan it created, whether the answer was an error and how long it took -- and never an
argument's value."""

from __future__ import annotations

import json

from turboharness.api import app as _app  # noqa: F401
from turboharness.mcp_server import build_mcp

from test_api import PASSPHRASE, call, client, mcp_session, sign_in


def _records(c, kind: str) -> list[dict]:
    path = c.harness.dir / "evidence.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and json.loads(line).get("kind") == kind]


def test_every_call_is_recorded_with_its_name_and_plan_but_no_argument(settings, runner):
    with client(settings, runner) as c:
        sign_in(c)
        c.harness.loot.unlock(PASSPHRASE)
        session = mcp_session(c)
        login = c.post("/api/loot", json={"kind": "password", "value": "Trace-Secret-P@ss",
                                         "account": "jon.snow", "realm": "corp.example"},
                       headers={"X-Operator-Token": c.token}).json()["id"]

        plain = call(c, session, "scope_check", {"target": "10.213.77.0/24", "action": "active_safe"})
        assert "verdict" in plain or "error" in plain, plain
        made = call(c, session, "ad_account", {"action": "read", "dc_ip": "10.213.77.10",
                                               "username": "jon.snow", "domain": "corp.example",
                                               "user": "DESKTOP-ABC12345$", "credential_id": login})
        assert made["plan_id"], made
        refused = call(c, session, "ad_account", {"action": "read", "dc_ip": "10.213.77.10",
                                                  "username": "jon.snow", "domain": "corp.example",
                                                  "user": "DESKTOP-ABC12345$", "credential_id": "nope"})
        assert "error" in refused, refused
        asked = call(c, session, "playbook", {"id": "ad_account"})
        assert asked and asked.get("id") == "ad_account" and "tradecraft" in asked, asked
        call(c, session, "playbook", {})
        call(c, session, "playbook", {"id": "not-a-playbook"})

        trace = [r["payload"] for r in _records(c, "assistant_tool")]
        assert [(t["tool"], t["plan"], t["error"]) for t in trace[-6:]] == [
            ("scope_check", None, False), ("ad_account", made["plan_id"], False),
            ("ad_account", None, True), ("playbook", None, False), ("playbook", None, False),
            ("playbook", None, True)]
        # WHICH entry was asked for is recorded for the one tool whose argument is a registry key
        assert [t.get("item") for t in trace[-3:]] == ["ad_account", "list", "unknown"]
        for record in trace:
            allowed = {"tool", "plan", "error", "ms"} | ({"item"} if record["tool"] == "playbook" else set())
            assert set(record) == allowed, record                          # nothing else, ever
            assert isinstance(record["ms"], int) and record["ms"] >= 0
        raw = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
        assert "Trace-Secret-P@ss" not in raw                                # the password is in the depot only
        for argument in ("DESKTOP-ABC12345", "10.213.77.10", "jon.snow", login):
            assert all(argument not in json.dumps(t) for t in trace), argument   # no argument values at all
        assert all(r["operator"] == "brain" for r in _records(c, "assistant_tool"))
        # the trace is in the hash chain like every other record: the auditor accepts it
        from turboharness.evidence.log import EvidenceLog
        log = EvidenceLog(c.harness.dir / "evidence.jsonl", c.harness.config.engagement)
        assert log.read(-1) and "assistant_tool" in {r["kind"] for r in log.read(500)}


def test_the_brain_still_gets_every_tool_with_its_own_name_and_text(settings, runner):
    """The record is wrapped around each tool: none of them may lose its name, its parameters or
    its description on the way."""
    import asyncio

    h = client(settings, runner).harness
    tools = asyncio.run(build_mcp(h).list_tools())
    by_name = {t.name: t for t in tools}
    assert len(tools) >= 63 and "resume_brief" in by_name and "playbook" in by_name
    assert by_name["playbook"].input_schema["properties"]["id"]["title"] == "Id"
    assert "action: read" in (by_name["ad_account"].description or "")       # each keeps its own text
    assert "counted" not in (by_name["ad_account"].description or "")


def test_the_resume_brief_lists_what_happened_to_the_engagement_not_the_brains_calls(settings, runner):
    with client(settings, runner) as c:
        sign_in(c)
        session = mcp_session(c)
        made = call(c, session, "scan_plan", {"targets": ["10.213.77.0/24"]})
        assert made["plan_id"], made
        brief = call(c, session, "resume_brief", {})
        kinds = [e["what"] for e in brief["last_events"]]
        assert "assistant_tool" not in kinds and "plan_created" in kinds
        assert _records(c, "assistant_tool")[-1]["payload"]["tool"] == "resume_brief"   # and still recorded
