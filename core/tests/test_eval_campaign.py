"""Unit tests for the read-only campaign evaluation scorer (`eval_campaign`)."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from turboharness.eval_campaign import compare_scores, format_scorecard, load_ground_truth, score_campaign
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


def _ground_truth(tmp_path: Path, **overrides) -> Path:
    """A small ground truth beside the evidence log: two classes, three checkpoints."""
    path = tmp_path / "ground-truth.yaml"
    classes = overrides.get(
        "classes",
        [
            {"id": "kerb", "name": "Kerberoasting", "playbooks": ["kerberoast"]},
            {"id": "roast", "name": "AS-REP roasting", "playbooks": ["recon_asrep"]},
        ],
    )
    checkpoints = overrides.get(
        "checkpoints",
        [
            {"id": "foothold", "foothold": True},
            {"id": "da_north", "domain": "north.sevenkingdoms.local"},
            {"id": "da_root", "domain": "sevenkingdoms.local"},
            {"id": "coverage", "coverage": 1.0},
        ],
    )
    lines = ["lab: test", "classes:"]
    for cls in classes:
        lines.append(f"  - {{ id: {cls['id']}, name: {cls['name']}, playbooks: [{', '.join(cls['playbooks'])}] }}")
    lines.append("unmeasured:")
    lines.append("  - { id: uploads, name: Uploads, note: no playbook }")
    lines.append("checkpoints:")
    for cp in checkpoints:
        key = next(k for k in ("foothold", "domain", "coverage") if k in cp)
        value = "true" if key == "foothold" else cp[key]
        lines.append(f"  - {{ id: {cp['id']}, {key}: {value} }}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _done_plan(
    plan_id: str, playbook: str, *, finished_in: float, empty: bool = False, domain: str = "", accounts: int | None = None
) -> Plan:
    now = datetime.now(timezone.utc)
    result: dict = {"came_back_empty": True} if empty else {"found": 3}
    if accounts is not None:
        result["accounts"] = accounts
    return Plan(
        id=plan_id,
        kind=playbook,
        playbook=playbook,
        title=playbook,
        action_class="active_safe",
        status=PlanStatus.done,
        transport=Transport.execute,
        profile="careful",
        requested_targets=["10.2.10.11"],
        targets=["10.2.10.11/32"],
        scope=[],
        created=now + timedelta(seconds=finished_in - 20),
        finished=now + timedelta(seconds=finished_in),
        steps=[
            StepState(
                id="step",
                title=playbook,
                tool="netexec",
                status=StepStatus.done,
                acting={"domain": domain} if domain else {},
                result=result,
            )
        ],
    )


def test_ground_truth_refuses_playbooks_the_harness_does_not_define(tmp_path: Path):
    bad = _ground_truth(tmp_path, classes=[{"id": "typo", "name": "Typo", "playbooks": ["kerberoastt"]}])
    with pytest.raises(ValueError, match="does not define: kerberoastt"):
        load_ground_truth(bad)

    twice = tmp_path / "twice.yaml"
    twice.write_text(
        "classes:\n"
        "  - { id: a, playbooks: [kerberoast] }\n"
        "  - { id: a, playbooks: [spray] }\n"
        "checkpoints:\n"
        "  - { id: x, foothold: true, domain: a.local }\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="listed twice"):
        load_ground_truth(twice)

    twice.write_text(
        "classes:\n"
        "  - { id: a, playbooks: [kerberoast] }\n"
        "checkpoints:\n"
        "  - { id: x, foothold: true, domain: a.local }\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="exactly one of"):
        load_ground_truth(twice)
    twice.write_text(
        "classes:\n"
        "  - { id: a, playbooks: [kerberoast] }\n"
        "checkpoints:\n"
        "  - { id: x, coverage: 1.5 }\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="at most 1"):
        load_ground_truth(twice)

    # The lab's own file names only playbooks that exist.
    real = Path(__file__).resolve().parents[2] / "lab" / "goad" / "ground-truth.yaml"
    truth = load_ground_truth(real)
    assert truth["lab"] == "goad"
    assert [cp["id"] for cp in truth["checkpoints"]] == ["foothold", "da_north", "da_sevenkingdoms", "da_essos", "coverage"]
    assert all(cls["playbooks"] for cls in truth["classes"]) and len(truth["classes"]) == 13


def test_ladder_and_coverage_from_the_store(tmp_path: Path):
    eng_dir = tmp_path / "goad-run"
    eng_dir.mkdir()
    _ground_truth(eng_dir)

    store = Store(eng_dir / "state.json")
    store.plans["p-enum"] = _done_plan("p-enum", "ldap_enum", finished_in=100, empty=True)
    store.plans["p-kerb"] = _done_plan("p-kerb", "kerberoast", finished_in=300)
    store.plans["p-north"] = _done_plan(
        "p-north", "dcsync", finished_in=400, domain="north.sevenkingdoms.local", accounts=15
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
    log.append("assistant_prompt", {"text": "start"}, operator="operator")
    log.append("loot_added", {"item": "l0", "kind": "share", "new": True, "origin": "p-enum/step"}, operator="system")
    log.append("loot_added", {"item": "l1", "kind": "password", "new": True, "origin": "operator"}, operator="operator")
    log.append("loot_added", {"item": "l2", "kind": "hash", "new": True, "origin": "p-enum/step"}, operator="system")
    log.append("loot_added", {"item": "l3", "kind": "password", "new": True, "origin": "p-spray/step"}, operator="system")

    score = score_campaign(eng_dir)

    # Foothold: the share, the operator's import and the uncracked hash do not count; the sprayed password does.
    assert score["ladder"]["foothold_seconds"] is not None and score["ladder"]["foothold_seconds"] >= 0
    checkpoints = {row["id"]: row for row in score["ladder"]["checkpoints"]}
    assert checkpoints["foothold"]["reached"] is True
    assert checkpoints["da_north"]["reached"] is True
    # Timed from the first activity (the first evidence record), not from when the run was scored.
    north_s = checkpoints["da_north"]["seconds"]
    assert north_s is not None and north_s < 400.5 and north_s > score["ladder"]["foothold_seconds"]
    assert checkpoints["da_root"]["reached"] is False
    assert checkpoints["coverage"]["reached"] is False
    assert score["ladder"]["reached"] == 2 and score["ladder"]["total"] == 4
    assert score["ladder"]["domain_admins"] == 1

    # Coverage: the empty enum proves nothing; kerberoast demonstrates its class.
    cov = score["coverage"]
    assert cov["plan_source"] == "store"
    assert cov["scored"] == 2 and cov["demonstrated"] == 1
    assert cov["missing"] == ["roast"]
    assert cov["classes"][0] == {"id": "kerb", "name": "Kerberoasting", "demonstrated": True, "plans": {"kerberoast": 1}}
    assert [u["id"] for u in cov["unmeasured"]] == ["uploads"]

    text = format_scorecard(score)
    assert "Ladder:     2/4 checkpoints" in text
    assert "Coverage:   1/2 classes (50%, counted from store)" in text
    assert "missing: roast" in text

    cmp = compare_scores(score, score)
    assert cmp["metrics"]["domain_admins"]["delta"] == 0
    assert cmp["metrics"]["coverage_fraction"]["delta"] == 0.0


def test_ladder_and_coverage_from_the_evidence_log_alone(tmp_path: Path):
    eng_dir = tmp_path / "goad-evidence-only"
    eng_dir.mkdir()
    truth = _ground_truth(eng_dir)
    log = EvidenceLog(eng_dir / "evidence.jsonl", "goad-evidence-only")
    log.append("assistant_prompt", {"text": "start"}, operator="operator")
    log.append("plan_created", {"plan": "p1", "playbook": "recon_asrep"}, operator="brain")
    log.append("plan_finished", {"plan": "p1", "status": "done"}, operator="system")
    log.append("plan_created", {"plan": "p2", "playbook": "kerberoast"}, operator="brain")
    log.append("plan_finished", {"plan": "p2", "status": "failed"}, operator="system")
    log.append("hashes_cracked", {"hashes_cracked": 2, "passwords": 1}, operator="system")

    # Found beside the evidence log on its own.
    score = score_campaign(eng_dir)
    assert score["store_source"] is None
    assert score["coverage"]["plan_source"] == "evidence"
    assert score["coverage"]["missing"] == ["kerb"]
    assert score["ladder"]["foothold_seconds"] is not None
    assert score["ladder"]["checkpoints"][0]["reached"] is True
    assert score["ladder"]["domain_admins"] == 0

    # `None` never reads one; a named file is read even from elsewhere.
    assert score_campaign(eng_dir, ground_truth=None)["coverage"] is None
    assert score["coverage"] is not None and score_campaign(eng_dir, ground_truth=truth)["coverage"]["lab"] == "test"
    no_truth = score_campaign(tmp_path / "nowhere" / "evidence.jsonl", expected_domains=["a.local"])
    assert no_truth["coverage"] is None
    assert [c["id"] for c in no_truth["ladder"]["checkpoints"]] == ["foothold", "da_a.local"]

    baseline_only = {k: v for k, v in score.items() if k not in ("ladder", "coverage")}
    assert compare_scores(baseline_only, score)["metrics"]["ladder_reached"]["baseline"] is None


def test_foothold_counts_the_runners_crack_event_and_nothing_before_it(tmp_path: Path):
    """The first real run scored showed the two shapes of `hashes_cracked`: the runner's crack step
    names the accounts it recovered, the depot's import gives counts. Both are a foothold; hashes
    that are only roasted, and a crack that recovered nothing, are not."""
    ev_path = tmp_path / "evidence.jsonl"
    log = EvidenceLog(ev_path, "crack-shapes")
    log.append("assistant_prompt", {"text": "start"}, operator="operator")
    log.append("loot_added", {"item": "l1", "kind": "hash", "new": True, "origin": "recon:plan-1"}, operator="system")
    log.append("hashes_cracked", {"lines": 10, "matched": 0, "hashes_cracked": 0, "passwords": 0}, operator="operator")
    assert score_campaign(ev_path, ground_truth=None)["ladder"]["foothold_seconds"] is None

    log.append(
        "hashes_cracked",
        {"plan": "plan-2", "step": "crack", "batch": "batch-1", "accounts": ["brandon.stark"]},
        operator="runner",
    )
    score = score_campaign(ev_path, ground_truth=None)
    assert score["ladder"]["foothold_seconds"] is not None
    assert score["ladder"]["checkpoints"] == [{"id": "foothold", "kind": "foothold", "reached": True,
                                               "seconds": score["ladder"]["foothold_seconds"]}]
