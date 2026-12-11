"""A machine account (addcomputer) end to end: the account's generated password reaches the depot as
that account's login and NOTHING else; the plan says an account was left in the domain; a delete
closes the depot items of that account; and the argument vector never carries a password for the new
account (the tool makes one)."""

from __future__ import annotations

from pathlib import Path

import pytest

from turboharness.api import app as _app  # noqa: F401
from turboharness.runner_client import RunnerError
from turboharness.tools import addcomputer as ac

from conftest import FakeRunner
from test_api import PASSPHRASE, call, client, mcp_session, sign_in
from test_mission import settle

LOGIN = "LowPriv-P@ss!"


def _h(c):
    return {"X-Operator-Token": c.token}


def _login(c) -> str:
    return c.post("/api/loot", json={"kind": "password", "value": LOGIN, "account": "jdoe",
                                     "realm": "corp.example"}, headers=_h(c)).json()["id"]


def _run(c, **body) -> dict:
    made = c.post("/api/addcomputer", json={"dc_ip": "10.213.77.10", "domain": "corp.example",
                                            "username": "jdoe", "credential_id": _login(c), **body},
                  headers=_h(c))
    assert made.status_code == 200, made.text
    plan = made.json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    return c.get(f"/api/plans/{plan['id']}").json()


def test_add_stores_the_password_in_the_depot_and_says_the_account_is_left(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c)
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    res = done["steps"][0]["result"]
    assert res["added"] and res["computer"] == FakeRunner.FAKE_MACHINE and res["password_stored"]
    assert res["left_in_domain"] and "addcomputer" not in res  # no secret rides the result
    assert "LEFT THERE" in done["note"] and "operation delete" in done["note"]
    assert res["manual_revert"] == ac.manual_delete_command(
        "corp.example", "jdoe", "10.213.77.10", FakeRunner.FAKE_MACHINE)
    # the generated password is the new account's login in the depot
    machine = [i for i in c.harness.loot.items.values() if i.account == FakeRunner.FAKE_MACHINE]
    (item,) = machine
    assert item.kind.value == "password" and item.realm == "corp.example"
    assert c.harness.loot.reveal([item.id], "t")[0]["value"] == FakeRunner.FAKE_MACHINE_PW
    # the vector the runner was given: the creating login, no -computer-pass, no password flag
    (req,) = runner.addcomputers
    argv = ac.build_argv(req)
    assert "-computer-pass" not in argv and FakeRunner.FAKE_MACHINE_PW not in argv
    assert argv[0] == f"corp.example/jdoe:{LOGIN}"       # the creating login, in the identity positional
    assert ac.render_command(req) == "addcomputer.py corp.example/jdoe:******** -dc-ip 10.213.77.10 -method SAMR"
    assert LOGIN not in done["steps"][0]["command"] and FakeRunner.FAKE_MACHINE_PW not in done["steps"][0]["command"]


def test_nothing_of_either_password_reaches_disk(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c)
    assert done["status"] == "done"
    for path in Path(c.harness.dir).rglob("*"):
        if path.is_file() and path.suffix in ("", ".json", ".jsonl", ".txt"):
            text = path.read_text(encoding="utf-8", errors="ignore")
            assert FakeRunner.FAKE_MACHINE_PW not in text and LOGIN not in text, path


def test_delete_closes_the_depot_items_of_that_account(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    added = _run(c)
    item = next(i for i in c.harness.loot.items.values() if i.account == FakeRunner.FAKE_MACHINE)
    gone = _run(c, operation="delete", computer_name="desktop-abcd1234")
    assert gone["status"] == "done", gone.get("note") or gone["steps"][0]["result"]
    assert gone["steps"][0]["result"]["removed"] and gone["steps"][0]["result"]["depot_items_closed"] == 1
    assert "-delete -computer-name DESKTOP-ABCD1234$" in gone["steps"][0]["command"]
    assert c.harness.loot.items[item.id].status.value == "invalid"   # it logs in with nothing now
    assert "LEFT THERE" not in (gone.get("note") or "")
    # the login of the foothold account is untouched
    assert c.harness.loot.items[_login(c)].status.value != "invalid"
    assert added["status"] == "done"


def test_a_refusal_by_the_domain_is_reported_in_its_words(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)

    async def refused(request):
        # what the real runner client does when the job fails: the tool's words in the error
        r = ac.parse_add("[-] User jdoe machine quota exceeded!\n")
        raise RunnerError(f"machine account failed (exit 0): {r['error']}")
    runner.run_addcomputer = refused
    done = _run(c)
    assert done["status"] == "failed" and "machine quota exceeded" in done["steps"][0].get("error", "")
    assert not any(i.account == FakeRunner.FAKE_MACHINE for i in c.harness.loot.items.values())


def test_the_shapes_of_the_tool():
    r = ac.parse_add("[*] Successfully added machine account WS01$ with password a b:c.d-e.\n")
    assert r["added"] and r["computer"] == "WS01$" and r["computer_password"] == "a b:c.d-e"
    assert ac.parse_add("")["error"] == "addcomputer.py printed nothing"
    named = ac.AddComputerRequest(operation=ac.Operation.add, domain="corp.example", username="jdoe",
                                  dc_ip="10.0.0.1", computer_name="ws01", nt_hash="a" * 32)
    assert ac.build_argv(named)[3:5] == ["-computer-name", "WS01$"]      # the $ is added, the name is upper-cased
    with pytest.raises(ValueError):
        ac.AddComputerRequest(operation=ac.Operation.add, domain="corp.example", username="jdoe", dc_ip="10.0.0.1",
                              computer_name="way too long for a netbios name", password="x")
    with pytest.raises(ValueError):
        ac.AddComputerRequest(operation=ac.Operation.delete, domain="corp.example", username="jdoe",
                              dc_ip="10.0.0.1", password="x")


def test_delete_needs_a_name_and_the_assistant_can_ask(settings, runner):
    with client(settings, runner) as c:
        sign_in(c)
        c.harness.loot.unlock(PASSPHRASE)
        body = {"dc_ip": "10.213.77.10", "domain": "corp.example", "username": "jdoe",
                "credential_id": "x", "operation": "delete"}
        assert c.post("/api/addcomputer", json=body, headers=_h(c)).status_code == 422
        asked = call(c, mcp_session(c), "addcomputer",
                     {"dc_ip": "10.213.77.10", "domain": "corp.example", "username": "jdoe",
                      "credential_id": _login(c)})
        assert asked["plan_id"] and asked["status"] == "pending_approval", asked
