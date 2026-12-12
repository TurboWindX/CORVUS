"""Unit tests for the read-only campaign evaluation scorer (`eval_campaign`)."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from turboharness.eval_campaign import compare_scores, format_scorecard, score_campaign
from turboharness.evidence.log import EvidenceLog
from turboharness.models import Plan, PlanStatus, StepState, StepStatus, Transport
from turboharness.store import Store


def _make_dcsync_plan(plan_id: str, domain: str, *, accounts: int) -> Plan:
    return Plan(
        id=plan_id,
        kind="dcsync",
        playbook="dcsync",
        title=f"DCSync {domain}",
        action_class="intrusive",
        status=PlanStatus.done,
        transport=Transport.execute,
        profile="careful",
        requested_targets=["10.213.77.10"],
        targets=["10.213.77.10/32"],
        scope=[],
        created=datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc),
        steps=[
            StepState(
                id="dcsync",
                title="dcsync",
                tool="secretsdump",
                status=StepStatus.done,
                acting={"domain": domain},
                result={"accounts": accounts},
            )
        ],
    )


def _make_empty_plan(plan_id: str) -> Plan:
    return Plan(
        id=plan_id,
        kind="enum",
        playbook="ldap_enum",
        title="LDAP enum",
        action_class="active_safe",
        status=PlanStatus.done,
        transport=Transport.execute,
        profile="careful",
        requested_targets=["10.213.77.10"],
        targets=["10.213.77.10/32"],
        scope=[],
        created=datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc),
        steps=[
            StepState(
                id="enum",
                title="enum",
                tool="netexec",
                status=StepStatus.done,
                result={"came_back_empty": True, "left_open": True},
            )
        ],
    )


def test_score_campaign_from_standalone_evidence_log(tmp_path: Path):
    ev_path = tmp_path / "evidence.jsonl"
    log = EvidenceLog(ev_path, "goad-eval")
    log.append("assistant_prompt", {"text": "start", "length": 5}, operator="operator")
    log.append("assistant_tool", {"tool": "scan_plan"}, operator="brain")
    log.append("plan_created", {"plan": "p1", "playbook": "network_scan"}, operator="brain")
    log.append("plan_finished", {"plan": "p1", "status": "done"}, operator="system")
    log.append("plan_created", {"plan": "p2", "playbook": "spray"}, operator="brain")
    log.append("plan_rejected", {"plan": "p2"}, operator="operator")
    log.append("murder_dispatched", {"murder": "m1", "crows": 1}, operator="brain")
    log.append("assistant_tool", {"tool": "host_details", "crow": "c1", "murder": "m1"}, operator="brain")
    log.append("assistant_tool", {"tool": "host_details", "crow": "c1", "error": "outside slice"}, operator="brain")
    log.append("crow_refused", {"crow": "c1", "playbook": "dcsync"}, operator="system")
    log.append("crow_local_reject", {"crow": "c1", "tool": "fake_tool", "reason": "unknown_tool"}, operator="system")
    log.append(
        "crow_finished",
        {"murder": "m1", "crow": "c1", "status": "done", "calls": 2, "cost_usd": 0.0125, "cost_known": True},
        operator="brain",
    )
    log.append("harness_issue", {"kind": "argument_defect", "detail": "bad flag"}, operator="brain")
    log.append("plan_created", {"plan": "p3", "playbook": "dcsync"}, operator="brain")
    log.append("plan_finished", {"plan": "p3", "status": "done", "accounts": 12}, operator="system")
    log.append("finding_proposed", {"finding": "f1", "title": "DA via DCSync"}, operator="brain")
    log.append("finding_decided", {"finding": "f1", "status": "confirmed"}, operator="operator")

    score = score_campaign(ev_path)
    assert score["engagement"] == "goad-eval"
    assert score["evidence_intact"] is True
    assert score["evidence_records"] == 17
    assert score["objective"]["reached"] is True
    assert score["milestones"]["plans_to_da"] == 2  # p1 (done) + p3 (dcsync done)
    assert score["plans"]["created"] == 3
    assert score["plans"]["done"] == 2
    assert score["plans"]["rejected"] == 1
    assert score["assistant"]["tool_calls_raven"] == 1
    assert score["assistant"]["tool_calls_crow"] == 2
    assert score["assistant"]["tool_errors"] == 1
    assert score["crows"]["finished"] == 1
    assert score["crows"]["refused"] == 1
    assert score["crows"]["local_rejects"] == 1
    assert score["spend"]["total_cost_usd"] == 0.0125
    assert score["spend"]["cost_complete"] is True
    assert score["refusals"]["total"] == 4  # 1 plan_rejected + 1 crow_refused + 1 local_reject + 1 tool_error
    assert score["harness_issues"] == {"total": 1, "open": 1, "by_kind": {"argument_defect": 1}}
    assert score["findings"] == {"proposed": 1, "confirmed": 1, "dismissed": 0}


def test_score_campaign_from_engagement_dir_is_readonly_and_checks_expected_domains(tmp_path: Path):
    eng_dir = tmp_path / "goad-run"
    eng_dir.mkdir()

    store = Store(eng_dir / "state.json")
    store.plans["p-empty"] = _make_empty_plan("p-empty")
    store.plans["p-da"] = _make_dcsync_plan("p-da", "sevenkingdoms.local", accounts=15)
    store.usage.update(
        {
            "turns": 7,
            "input_tokens": 20_000,
            "output_tokens": 3_000,
            "cache_read_tokens": 50_000,
            "cache_creation_tokens": 2_000,
            "cost_usd": 0.42,
            "crow_runs": 2,
            "crow_input_tokens": 4_000,
            "crow_output_tokens": 1_000,
            "crow_cost_usd": 0.03,
        }
    )
    store.save()

    (eng_dir / "directory.json").write_text(
        json.dumps(
            {
                "objects": {
                    "S-1-5-21-1": {"t": "domain", "name": "SEVENKINGDOMS.LOCAL"},
                    "S-1-5-21-2": {"t": "domain", "name": "NORTH.SEVENKINGDOMS.LOCAL"},
                }
            }
        ),
        encoding="utf-8",
    )

    log = EvidenceLog(eng_dir / "evidence.jsonl", "goad-run")
    log.append("plan_created", {"plan": "p-empty", "playbook": "ldap_enum"}, operator="brain")
    log.append("plan_finished", {"plan": "p-empty", "status": "done"}, operator="system")
    log.append("plan_created", {"plan": "p-da", "playbook": "dcsync"}, operator="brain")
    log.append("plan_finished", {"plan": "p-da", "status": "done", "accounts": 15}, operator="system")

    before_files = sorted(p.name for p in eng_dir.iterdir())
    score = score_campaign(
        eng_dir,
        expected_domains=["sevenkingdoms.local", "north.sevenkingdoms.local"],
    )
    after_files = sorted(p.name for p in eng_dir.iterdir())
    assert after_files == before_files  # strictly read-only

    assert score["store_source"] == "corvus.db"
    assert score["objective"]["reached"] is False  # only 1 of 2 domains reached
    assert score["expected_domains"] == {
        "expected": ["sevenkingdoms.local", "north.sevenkingdoms.local"],
        "reached": ["sevenkingdoms.local"],
        "missing": ["north.sevenkingdoms.local"],
        "all_reached": False,
    }
    assert score["plans"]["empty_runs"] == 1
    assert score["plans"]["left_open"] == 1
    assert score["assistant"]["turns"] == 7
    assert score["assistant"]["turns_source"] == "corvus.db"
    assert score["spend"]["raven_tokens"] == 75_000
    assert score["spend"]["crow_tokens"] == 5_000
    assert score["spend"]["total_tokens"] == 80_000
    assert score["spend"]["total_cost_usd"] == 0.45


def test_compare_scores_and_cli_exit_codes(tmp_path: Path):
    base_dir = tmp_path / "base"
    cand_dir = tmp_path / "cand"
    base_dir.mkdir()
    cand_dir.mkdir()

    b_log = EvidenceLog(base_dir / "evidence.jsonl", "run-before")
    b_log.append("plan_created", {"plan": "p1", "playbook": "network_scan"}, operator="brain")
    b_log.append("plan_finished", {"plan": "p1", "status": "done"}, operator="system")
    b_log.append("plan_created", {"plan": "p2", "playbook": "spray"}, operator="brain")
    b_log.append("plan_finished", {"plan": "p2", "status": "failed"}, operator="system")
    b_log.append("plan_created", {"plan": "p3", "playbook": "dcsync"}, operator="brain")
    b_log.append("plan_finished", {"plan": "p3", "status": "done", "accounts": 5}, operator="system")

    c_log = EvidenceLog(cand_dir / "evidence.jsonl", "run-after")
    c_log.append("plan_created", {"plan": "p1", "playbook": "dcsync"}, operator="brain")
    c_log.append("plan_finished", {"plan": "p1", "status": "done", "accounts": 5}, operator="system")

    b_score = score_campaign(base_dir)
    c_score = score_campaign(cand_dir)
    cmp = compare_scores(b_score, c_score)
    assert cmp["metrics"]["plans_to_da"]["delta"] == -1
    assert cmp["metrics"]["plans_failed"]["delta"] == -1
    txt = format_scorecard(c_score, comparison=cmp)
    assert "Comparison vs baseline" in txt
    assert "plans_to_da" in txt

    # CLI round-trip: save baseline JSON, then compare candidate against it.
    baseline_file = tmp_path / "baseline.json"
    script = Path(__file__).resolve().parents[1] / "scripts" / "eval_campaign.py"
    p1 = subprocess.run(
        [sys.executable, str(script), str(base_dir), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p1.returncode == 0
    baseline_file.write_text(p1.stdout, encoding="utf-8")

    p2 = subprocess.run(
        [sys.executable, str(script), str(cand_dir), "--compare", str(baseline_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p2.returncode == 0
    assert "Comparison vs baseline" in p2.stdout

    # Missing expected domain -> exit code 1
    p3 = subprocess.run(
        [sys.executable, str(script), str(cand_dir), "--expect-domain", "missing.local"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p3.returncode == 1
