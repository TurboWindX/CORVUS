"""Remote command execution (remote_exec) end to end: with a recovered login the command runs on the
host, the stdout goes only to the engagement-local artifact (never the evidence log), and a smuggled
or unknown method is refused rather than run as something else."""

from __future__ import annotations

from pathlib import Path

# importing the acting module registers the remote_exec descriptor; the API import wires the app
from turboharness.playbooks.acting_remote_exec import create_remote_exec
from turboharness.api import app as _app  # noqa: F401

import pytest

from conftest import FakeRunner
from test_api import PASSPHRASE, client, sign_in
from test_mission import settle


def _h(c):
    return {"X-Operator-Token": c.token}


def _login(c) -> str:
    return c.post("/api/loot", json={"kind": "password", "value": "LowPriv-P@ss!", "account": "jdoe",
                                     "realm": "corp.example"}, headers=_h(c)).json()["id"]


def _run(c, cid, *, method="wmiexec", command="whoami"):
    plan = create_remote_exec(c.harness.playbooks, host="10.213.77.10", domain="corp.example",
                              username="jdoe", credential_id=cid, method=method, command=command,
                              requested_by="operator")
    c.post(f"/api/plans/{plan.id}/approve", headers=_h(c))
    settle(c, plan.id)
    return c.get(f"/api/plans/{plan.id}").json()


def test_remote_exec_runs_and_reports_pwned(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _login(c))
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    res = done["steps"][0]["result"]
    assert res["method"] == "wmiexec" and res["host"] == "10.213.77.10"
    assert res["pwned"] and res["succeeded"] and res["stdout"]


def test_remote_exec_output_only_in_artifact_not_evidence(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _login(c))
    assert done["status"] == "done"
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    # the command stdout and the login secret never reach the logged payloads
    for secret in ("nt authority\\system", "LowPriv-P@ss!"):
        assert secret not in evidence and secret not in state
    # ...but the artifact (engagement-local) is allowed to, and does, hold the stdout
    art = list(Path(c.harness.dir).rglob("remote_exec.txt"))
    assert art
    assert "nt authority\\system" in art[0].read_text(encoding="utf-8")


def test_remote_exec_rejects_bad_method(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    from turboharness.playbooks.engine import PlaybookError
    with pytest.raises((PlaybookError, ValueError)):
        _run(c, _login(c), method="rm -rf")
