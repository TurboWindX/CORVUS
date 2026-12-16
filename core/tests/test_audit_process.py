"""T04. Exit without Python cleanup on both sides of the audit append."""

import json
import multiprocessing
import os
from pathlib import Path
import subprocess
import sys

import pytest

from turboharness.service import Harness


def _exit_during_completion(settings, after_append):
    h = Harness(settings)
    h.evidence.append("fixture_started", {"case": "T04"})
    group, ids, _, _ = h.crows.mint_murder(
        [{"name": "audit", "brief": "fixture", "tools": ["scope_check"]}], {"scope_check"}
    )
    append = h.evidence.append

    def interrupted(kind, *args, **kwargs):
        if kind != "crow_finished":
            return append(kind, *args, **kwargs)
        if after_append:
            append(kind, *args, **kwargs)
        os._exit(73)

    h.evidence.append = interrupted
    h.record_murder_views({"crows": [
        {"id": ids["audit"], "murder_id": group, "status": "done", "cost_usd": 0.75}
    ]})


@pytest.mark.parametrize("after_append", [False, True], ids=["before_append", "after_append"])
def test_process_exit_recovers_exactly_one_completion(settings, after_append):
    # Spawn even on Linux. A fork could inherit open files and in-memory state.
    process = multiprocessing.get_context("spawn").Process(
        target=_exit_during_completion, args=(settings, after_append)
    )
    process.start()
    try:
        process.join(timeout=30)
        assert process.exitcode == 73, "child did not reach the requested crash point"
    finally:
        if process.is_alive():
            process.kill()
            process.join(timeout=5)
        process.close()

    log, = settings.data_dir.glob("*/evidence.jsonl")
    records = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert sum(r["kind"] == "crow_finished" for r in records) == int(after_append)
    for _ in range(2):
        recovered = Harness(settings)
        assert recovered.store.usage["crow_runs"] == 1
        assert recovered.store.usage["crow_cost_usd"] == 0.75
        assert not recovered.store.pending_worker_events
        records = recovered.evidence.read()
        assert records[0]["kind"] == "fixture_started"
        assert sum(r["kind"] == "crow_finished" for r in records) == 1
    verifier = Path(__file__).parents[1] / "scripts" / "verify_evidence.py"
    subprocess.run([sys.executable, "-I", str(verifier), str(recovered.evidence.path)],
                   check=True, timeout=15, capture_output=True)
