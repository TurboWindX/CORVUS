"""LSASS dump (lsass) end to end: the intrusive dump runs like a scan once approved; the recovered
NT hash and plaintext reach the depot and NOTHING else; metadata (method, accounts, counts) is what
the plan and the evidence log carry."""

from __future__ import annotations

from pathlib import Path

# importing the API registers the lsass acting descriptor (via create_lsass)
from turboharness.api import app as _app  # noqa: F401

from conftest import FakeRunner
from test_api import PASSPHRASE, client, sign_in
from test_mission import settle


def _h(c):
    return {"X-Operator-Token": c.token}


def _login(c) -> str:
    return c.post("/api/loot", json={"kind": "password", "value": "LowPriv-P@ss!", "account": "jdoe",
                                     "realm": "corp.example"}, headers=_h(c)).json()["id"]


def _run(c, body) -> dict:
    created = c.post("/api/lsass", json=body, headers=_h(c))
    assert created.status_code == 200, created.text
    plan = created.json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    return c.get(f"/api/plans/{plan['id']}").json()


def _body(c, **extra):
    return {"host": "10.213.77.20", "domain": "corp.example", "username": "jdoe",
            "credential_id": _login(c), "method": "lsassy", **extra}


def _revealed(loot, kind):
    return {loot.reveal([i.id], "t")[0]["value"]
            for i in loot.items.values() if i.kind.value == kind}


def test_lsass_dump_stores_credentials_in_depot(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _body(c))
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    res = done["steps"][0]["result"]
    assert res["method"] == "lsassy" and res["credentials_found"] == 2
    # both recovered credentials reached the depot (encrypted) -- the end of the pipe
    assert FakeRunner.FAKE_LSASS_NT in _revealed(c.harness.loot, "hash")
    assert FakeRunner.FAKE_LSASS_PW in _revealed(c.harness.loot, "password")


def test_lsass_method_is_honored(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _body(c, method="nanodump"))
    assert done["status"] == "done"
    assert runner.lsass_dumps[-1].method.value == "nanodump"


def test_lsass_leaks_no_secret_anywhere(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _body(c))
    assert done["status"] == "done"
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    for secret in (FakeRunner.FAKE_LSASS_NT, FakeRunner.FAKE_LSASS_PW, "LowPriv-P@ss!"):
        assert secret not in evidence and secret not in state
    art = list(Path(c.harness.dir).rglob("lsass.json"))
    assert art
    body = art[0].read_text(encoding="utf-8")
    assert FakeRunner.FAKE_LSASS_NT not in body and FakeRunner.FAKE_LSASS_PW not in body
