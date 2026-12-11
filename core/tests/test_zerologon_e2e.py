"""Zerologon check end to end: the unauthenticated CVE probe runs like a scan once approved;
the result is metadata only (vulnerable yes/no). No secret is recovered, no depot write.
The destructive exploit (reset=True) is refused at the tool layer."""

from __future__ import annotations

from turboharness.api import app as _app  # noqa: F401

from conftest import FakeRunner
from test_api import PASSPHRASE, client, sign_in
from test_mission import settle


def _h(c):
    return {"X-Operator-Token": c.token}


def _run(c, body) -> dict:
    created = c.post("/api/zerologon", json=body, headers=_h(c))
    assert created.status_code == 200, created.text
    plan = created.json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    return c.get(f"/api/plans/{plan['id']}").json()


def _body(**extra):
    return {"host": "10.213.77.20", **extra}


def test_zerologon_reports_vulnerability(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _body())
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    res = done["steps"][0]["result"]
    assert res["vulnerable"] is True


def test_zerologon_reset_refused_at_tool_layer(settings, runner):
    """The destructive exploit (reset=True) is refused at the ZerologonRequest model layer. The API
    body model doesn't expose the reset field, and the model's own validator refuses it."""
    from turboharness.tools.zerologon import ZerologonRequest
    import pytest
    with pytest.raises(ValueError, match="destructive exploit"):
        ZerologonRequest(host="10.213.77.20", reset=True)


def test_zerologon_leaks_no_secret_anywhere(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _body())
    assert done["status"] == "done"
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    assert '"vulnerable": true' in evidence and '"vulnerable": true' in state  # the verdict is kept
    assert getattr(runner, "zerologons") and runner.zerologons[-1].password is None  # a null session


def test_an_optional_login_comes_from_the_depot_and_stays_out_of_the_plan(settings, runner):
    """Where null sessions are refused the check needs an SMB login. Its password is a depot item
    and is revealed only at run time. The plan used to carry the password as one of its own fields,
    which is state.json in the clear."""
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    password = "Zer0-Login-P@ss!"
    loot_id = c.post("/api/loot", json={"kind": "password", "value": password, "account": "jdoe",
                                        "realm": "corp.example"}, headers=_h(c)).json()["id"]
    done = _run(c, _body(username="jdoe", domain="corp.example", credential_id=loot_id))
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    assert done["steps"][0]["result"]["vulnerable"] is True
    # the runner was given the login ...
    assert runner.zerologons[-1].password == password and runner.zerologons[-1].username == "jdoe"
    # ... and nothing stored or returned holds it: not the plan, the log, the answer, or the command
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    assert password not in evidence and password not in state and password not in str(done)
    assert "********" in done["steps"][0]["command"]
    assert done["steps"][0]["acting"]["credential_id"] == loot_id
