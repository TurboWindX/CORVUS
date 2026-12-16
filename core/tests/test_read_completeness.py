"""T01/T02. Synthetic local files, real persistence and authenticated downloads."""

import asyncio
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

import pytest

from test_api import PASSPHRASE, client, sign_in
from turboharness.models import Plan, StepState
from turboharness.playbooks import acting
from turboharness.playbooks.acting import IngestResult, ReadOutcome
from turboharness.service import Harness
from turboharness.store import Store


@pytest.fixture
def expected():
    return json.loads((Path(__file__).parent / "fixtures/inventory.json").read_text(encoding="utf-8"))


@pytest.fixture
def inventory(tmp_path):
    root = tmp_path / "inventory"
    for name, contents in (
        ("docs/report.txt", b"alpha\n"),
        ("notes/report.txt", b"beta\n"),
        ("café/empty.bin", b""),
    ):
        path = root / name
        path.parent.mkdir(parents=True)
        path.write_bytes(contents)
    return root


def describe(data):
    return {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def compare(expected, actual):
    assert set(actual) == set(expected), "unexpected or missing paths"
    for name, row in expected.items():
        assert actual[name]["size"] == row["size"], f"size mismatch for {name}"
        assert actual[name]["sha256"] == row["sha256"], f"digest mismatch for {name}"


def snapshot(inventory):
    return {p.relative_to(inventory).as_posix(): describe(p.read_bytes())
            for p in inventory.rglob("*") if p.is_file()}


def test_inventory_matches_reviewed_manifest_and_detects_both_bad_expectations(inventory, expected):
    actual = snapshot(inventory)
    compare(expected, actual)
    name = "docs/report.txt"
    wrong = {**expected, name: {**expected[name], "sha256": "0" * 64}}
    with pytest.raises(AssertionError, match="digest mismatch"):
        compare(wrong, actual)
    with pytest.raises(AssertionError, match="unexpected or missing paths"):
        compare({k: v for k, v in expected.items() if k != name}, actual)
    (inventory / name).unlink()
    with pytest.raises(AssertionError, match="unexpected or missing paths"):
        compare(expected, snapshot(inventory))
    assert name in actual  # Historical results remain distinct from the next read.


def test_depot_round_trip_preserves_relative_paths_and_bytes(settings, runner, inventory, expected):
    with client(settings, runner) as c:
        sign_in(c)
        depot = c.harness.loot
        assert depot.unlock(PASSPHRASE)
        actual = {}
        for path in inventory.rglob("*"):
            if not path.is_file():
                continue
            data = path.read_bytes()
            view, new = depot.add_file([data], name=path.name, kind="pulled",
                                       path=path.relative_to(inventory).as_posix(),
                                       found_on="fixture", tool="inventory", **describe(data))
            assert new
            item = depot.items[view["id"]]
            reply = c.get(f"/api/loot/{item.id}/file", headers={"X-Operator-Token": c.token})
            assert reply.status_code == 200
            assert item.file.path not in actual
            actual[item.file.path] = describe(reply.content)
        compare(expected, actual)


@pytest.mark.parametrize(("suffix", "terminal", "state", "count"), [
    (".txt", "end", "complete", 2),
    (".csv", "end", "complete", 0),
    (".txt", "denied", "failed", 0),
    (".txt", "timeout", "failed", 0),
    (".txt", "disconnect", "partial", 1),
    (".txt", "warning", "unverified", 0),
    (".txt", "malformed", "unverified", 0),
])
def test_inventory_result_and_safe_evidence_agree(
    settings, runner, inventory, expected, monkeypatch, suffix, terminal, state, count,
):
    # A test-only producer. The read has no network targets. A zero exit code
    # cannot distinguish a complete stream from a failed one without its receipt.
    async def produce(_runner, request):
        records = sorted(p.relative_to(inventory).as_posix() for p in inventory.rglob("*" + request))
        if terminal == "disconnect":
            return 1, json.dumps(records[0]) + "\n", "disconnect"
        if terminal == "malformed":
            return 0, "[", ""
        if terminal != "end":
            return 0, "", terminal
        return 0, "".join(json.dumps(path) + "\n" for path in records) + "END\n", ""

    def ingest(_engine, _plan, _step, raw):
        code, stdout, stderr = raw
        lines = stdout.splitlines()
        finished = bool(lines and lines[-1] == "END")
        try:
            paths = [json.loads(line) for line in (lines[:-1] if finished else lines)]
        except json.JSONDecodeError:
            paths = []
        if code == 0 and finished and not stderr:
            outcome = ReadOutcome.confirmed
        elif paths:
            outcome = ReadOutcome.interrupted
        else:
            outcome = {"denied": ReadOutcome.denied, "timeout": ReadOutcome.timeout}.get(
                stderr, ReadOutcome.unrecognized
            )
        return IngestResult(result={"paths": paths}, evidence={"count": len(paths)}, read_outcome=outcome)

    fixture = acting.Acting(
        kind="inventory", tool="fixture", mode="local", coverage_check="fixture",
        reveal=False, needs_directory=False, spec_of=lambda _: suffix,
        build_request=lambda spec: spec, masked_command=lambda _: "local inventory",
        started_extra=lambda *_: {}, run=produce, ingest=ingest,
    )
    monkeypatch.setitem(acting._REGISTRY, fixture.kind, fixture)
    h = Harness(settings, runner)
    plan = Plan(
        id="fixture", playbook="inventory", title="Inventory", kind=fixture.kind,
        action_class="passive", transport="execute", profile="careful",
        requested_targets=[], targets=[], scope=[], status="approved", decided_by="operator",
        steps=[StepState(id="read", title="File inventory", tool=fixture.tool)],
        created=datetime.now(timezone.utc),
    )
    h.store.plans[plan.id] = plan
    asyncio.run(h.playbooks._run(plan.id))
    store = Store(h.dir / "state.json")
    saved = store.plans[plan.id]
    assert saved.status == "done", saved.note
    assert len(store.coverage) == (1 if state == "complete" else 0)
    if state != "complete":
        assert state in saved.note
    result = saved.steps[0].result
    assert result["paths"] == sorted(k for k in expected if k.endswith(suffix))[:count]
    event, = [row["payload"] for row in h.evidence.read() if row["kind"] == "step_finished"]
    assert result["completeness"] == event["completeness"]
    assert event["completeness"]["state"] == state
    assert event["count"] == count and "paths" not in event
    assert "report.txt" not in json.dumps(event)
    if state == "complete":
        assert "came_back_empty" not in result


def test_incomplete_signals_override_success_and_legacy_results_stay_readable():
    for flags in ({"truncated": True}, {"listed": {"cut": True}}, {"listed": {"truncated": True}}):
        result, evidence = IngestResult(result=flags, read_outcome=ReadOutcome.confirmed).project()
        assert evidence["completeness"] == result["completeness"] == {"state": "partial", "reason": "truncated"}
    result, evidence = IngestResult(untested="private reason", read_outcome=ReadOutcome.confirmed).project()
    assert result == evidence == {"completeness": {"state": "unverified", "reason": "untested"}}
    assert IngestResult(result={"count": 0}).project() == ({"count": 0}, {})
