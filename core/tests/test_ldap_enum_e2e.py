"""LDAP recon (ldap_enum) end to end: the read runs like a scan; a recovered LAPS password reaches
the depot and NOTHING else; metadata (module, counts) is what the plan and the evidence log carry;
and an unknown module is refused, never run as something else."""

from __future__ import annotations

import json
from pathlib import Path

# importing the API registers the ldap_enum acting descriptor (via create_ldap_enum)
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
    created = c.post("/api/ldap_enum", json=body, headers=_h(c))
    assert created.status_code == 200, created.text
    plan = created.json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    return c.get(f"/api/plans/{plan['id']}").json()


def _body(c, module, **extra):
    return {"dc_ip": "10.213.77.10", "domain": "corp.example", "username": "jdoe",
            "credential_id": _login(c), "module": module, **extra}


def test_laps_module_stores_password_in_depot(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _body(c, "laps"))
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    res = done["steps"][0]["result"]
    assert res["module"] == "laps" and res["secrets_found"] == 1
    # the recovered LAPS password reached the depot (encrypted) -- the end of the pipe
    hit = [i for i in c.harness.loot.items.values() if i.kind.value == "password"
           and c.harness.loot.reveal([i.id], "t")[0]["value"] == FakeRunner.FAKE_LAPS_PW]
    assert hit, "LAPS password did not reach the depot"


def test_maq_module_is_metadata_only(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _body(c, "maq"))
    assert done["status"] == "done"
    res = done["steps"][0]["result"]
    assert res["module"] == "maq" and res["secrets_found"] == 0
    assert res["metadata"]["machine_account_quota"] == 10


def test_ldap_enum_leaks_no_secret_anywhere(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _body(c, "laps"))
    assert done["status"] == "done"
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    for secret in (FakeRunner.FAKE_LAPS_PW, "LowPriv-P@ss!"):
        assert secret not in evidence and secret not in state
    art = list(Path(c.harness.dir).rglob("ldap_enum.json"))
    assert art
    assert FakeRunner.FAKE_LAPS_PW not in art[0].read_text(encoding="utf-8")


def test_gmsa_stores_the_keys_in_the_depot_and_nothing_else_anywhere(settings, runner):
    """The flag `--gmsa` (not a -M module): the readable account's NT hash and two AES keys land in the
    depot as three items a tool can log in with; the unreadable one is a name and a count."""
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _body(c, "gmsa"))
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    assert "--gmsa" in done["steps"][0]["command"] and "-M" not in done["steps"][0]["command"]
    res = done["steps"][0]["result"]
    assert res["module"] == "gmsa" and res["secrets_found"] == 3
    assert [(a["account"], a["password_read"]) for a in res["metadata"]["accounts"]] == [("SVC_WEB$", True), ("SVC_LOCKED$", False)]
    stored = [i for i in c.harness.loot.items.values() if i.note.startswith("gMSA account")]
    assert sorted((i.kind.value, i.hash_type) for i in stored) == [("hash", "nt"), ("key", ""), ("key", "")]
    values = {c.harness.loot.reveal([i.id], "t")[0]["value"] for i in stored}
    assert {FakeRunner.GMSA_NT, FakeRunner.GMSA_AES256} <= values
    assert {i.account for i in stored} == {"SVC_WEB$"}
    plan_text = json.dumps(done)
    assert all(v not in plan_text for v in values)
    for path in Path(c.harness.dir).rglob("*"):
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="ignore")
            assert all(v not in text for v in values), path


def test_rejects_unknown_module(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    body = _body(c, "write-everything")
    assert c.post("/api/ldap_enum", json=body, headers=_h(c)).status_code == 422
