"""noPac check end to end: the authenticated CVE check runs like a scan once approved; the result
is metadata only (vulnerable, TGT sizes). No secret is recovered, no depot write."""

from __future__ import annotations

from turboharness.api import app as _app  # noqa: F401

from conftest import FakeRunner
from test_api import PASSPHRASE, client, sign_in
from test_mission import settle


def _h(c):
    return {"X-Operator-Token": c.token}


def _login(c) -> str:
    return c.post("/api/loot", json={"kind": "password", "value": "LowPriv-P@ss!",
                                     "account": "jdoe", "realm": "corp.example"},
                  headers=_h(c)).json()["id"]


def _run(c, body) -> dict:
    created = c.post("/api/nopac", json=body, headers=_h(c))
    assert created.status_code == 200, created.text
    plan = created.json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    return c.get(f"/api/plans/{plan['id']}").json()


def _body(c, **extra):
    return {"domain": "corp.example", "username": "jdoe",
            "dc_ip": "10.213.77.20", "credential_id": _login(c), **extra}


def test_nopac_reports_vulnerability(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _body(c))
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    res = done["steps"][0]["result"]
    assert res["vulnerable"] is True
    assert res["tgt_with_pac"] == 1500
    assert res["tgt_without_pac"] == 900


def test_nopac_leaks_no_secret_anywhere(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _body(c))
    assert done["status"] == "done"
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    assert "LowPriv-P@ss!" not in evidence and "LowPriv-P@ss!" not in state
