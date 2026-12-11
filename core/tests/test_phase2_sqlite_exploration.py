from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path

from turboharness.exploration import build_exploration_graph, exploration_digest, record_exploration_note
from turboharness.mcp_server import build_mcp
from turboharness.models import Plan, PlanStatus, StepState, StepStatus, Transport
from turboharness.policy.scope import ActionClass
from turboharness.service import Harness
from turboharness.settings import Settings
from turboharness.store import Store
from turboharness.tools.nmap import PortRange, Profile


def _make_plan(pid: str, kind: str, target: str, status: PlanStatus, result: dict, error: str | None = None) -> Plan:
    now = datetime.now(timezone.utc)
    return Plan(
        id=pid,
        kind=kind,
        playbook=kind,
        title=f"{kind} {target}",
        action_class=ActionClass.active_safe,
        status=status,
        transport=Transport.execute,
        profile=Profile.normal,
        port_range=PortRange.top,
        requested_targets=[target],
        targets=[f"{target}/32"],
        scope=[],
        steps=[
            StepState(
                id=kind,
                title=kind,
                tool=kind,
                status=StepStatus.done if status is PlanStatus.done else StepStatus.failed,
                result=result,
                error=error,
            )
        ],
        created=now,
        finished=now,
    )


def test_sqlite_wal_migration_and_persistence(tmp_path: Path) -> None:
    json_path = tmp_path / "state.json"
    # Seed a legacy state.json first
    json_path.write_text(
        json.dumps(
            {
                "kill_switch": False,
                "autonomy_level": 2,
                "hosts": {"10.2.10.10": {"address": "10.2.10.10", "state": "up", "ports": {}}},
                "plans": {},
                "coverage": [],
                "findings": {},
                "mandates": {},
            }
        ),
        encoding="utf-8",
    )

    store = Store(json_path)
    assert store.db_path.is_file()
    stats = store.db_stats()
    assert stats["backend"] == "sqlite"
    assert stats["journal_mode"] == "wal"
    assert stats["counts"]["hosts"] == 1
    assert store.autonomy_level == 2

    # Mutate and verify reload reads from corvus.db authoritatively
    store.autonomy_level = 3
    store.budget["max_cost_usd"] = 5.0
    store.save()

    reloaded = Store(json_path)
    assert reloaded.autonomy_level == 3
    assert reloaded.budget["max_cost_usd"] == 5.0
    assert "10.2.10.10" in reloaded.hosts
    assert json_path.is_file()  # state.json mirror preserved for backwards compatibility


def test_exploration_dead_ends_notes_and_resume_brief(tmp_path: Path) -> None:
    settings = Settings(
        data_dir=tmp_path / "data",
        engagements_dir=tmp_path / "eng",
        engagement_dir=Path(__file__).resolve().parents[2] / "engagements" / "demo",
    )
    h = Harness(settings)

    h.store.plans["plan-z1"] = _make_plan(
        "plan-z1", "zerologon", "10.2.10.10", PlanStatus.done, {"host": "10.2.10.10", "vulnerable": False}
    )
    h.store.plans["plan-e1"] = _make_plan(
        "plan-e1", "enum", "10.2.10.10", PlanStatus.done, {"users": 0, "hashes": 0, "came_back_empty": "domain users"}
    )
    h.store.plans["plan-f1"] = _make_plan("plan-f1", "spray", "10.2.10.11", PlanStatus.failed, {}, error="refused")
    h.store.plans["plan-f2"] = _make_plan("plan-f2", "spray", "10.2.10.11", PlanStatus.failed, {}, error="refused")
    h.store.save()

    record_exploration_note(
        h.store,
        asset="10.2.10.12",
        kind="posture",
        status="ruled_out",
        title="SMB signing enforced",
        reason="Relay to SMB not viable on .12",
    )

    graph = build_exploration_graph(h.store)
    assert graph["counts"]["attempts"] == 4
    assert graph["counts"]["ruled_out"] == 1
    assert graph["counts"]["empty"] == 1
    assert graph["counts"]["dead_ends"] == 4  # zerologon patched + enum empty + repeated spray fail + ruled_out note

    digest = exploration_digest(h.store)
    assert len(digest["dead_ends"]) == 4

    brief = h.resume_brief()
    assert "exploration" in brief
    assert brief["exploration"]["counts"]["dead_ends"] == 4

    # Verify MCP tool `exploration_summary` returns dead ends cleanly
    mcp = build_mcp(h)
    res = asyncio.run(mcp.call_tool("exploration_summary", {"host": "10.2.10.10"}))
    assert res
