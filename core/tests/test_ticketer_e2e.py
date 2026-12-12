"""Ticketer (golden/silver forge) end to end: the offline forge runs like a scan once approved; the
forged ccache reaches the depot as a `ticket` loot item and NOTHING else; metadata (kind, username,
ccache name) is what the plan and evidence log carry."""

from __future__ import annotations

from pathlib import Path

from turboharness.api import app as _app  # noqa: F401
from turboharness.runner_client import RunnerError

from conftest import FakeRunner
from test_api import PASSPHRASE, client, sign_in
from test_mission import settle


def _h(c):
    return {"X-Operator-Token": c.token}


def _key(c) -> str:
    return c.post("/api/loot", json={"kind": "hash", "value": "aabbccddaabbccddaabbccddaabbccdd",
                                     "account": "krbtgt", "realm": "corp.example",
                                     "hash_type": "nt"}, headers=_h(c)).json()["id"]


def _run(c, body) -> dict:
    created = c.post("/api/ticketer", json=body, headers=_h(c))
    assert created.status_code == 200, created.text
    plan = created.json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    return c.get(f"/api/plans/{plan['id']}").json()


def _body(c, **extra):
    return {"kind": "golden", "domain": "corp.example", "domain_sid": "S-1-5-21-1-2-3",
            "username": "Administrator", "credential_id": _key(c),
            "dc_ip": "10.213.77.20", **extra}


def _revealed(loot, kind):
    return {loot.reveal([i.id], "t")[0]["value"]
            for i in loot.items.values() if i.kind.value == kind}


def test_golden_ticket_stores_ccache_in_depot(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _body(c))
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    res = done["steps"][0]["result"]
    assert res["kind"] == "golden" and res["saved"]
    assert FakeRunner.FAKE_TICKETER_CCACHE_B64 in _revealed(c.harness.loot, "ticket")


def test_silver_ticket_needs_spn(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    resp = c.post("/api/ticketer", json=_body(c, kind="silver"), headers=_h(c))
    assert resp.status_code == 422
    assert "spn" in resp.text.lower()


def test_ticketer_leaks_no_secret_anywhere(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _body(c))
    assert done["status"] == "done"
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    for secret in (FakeRunner.FAKE_TICKETER_CCACHE_B64, "aabbccddaabbccddaabbccddaabbccdd"):
        assert secret not in evidence and secret not in state
    art = list(Path(c.harness.dir).rglob("ticketer.json"))
    assert art
    assert FakeRunner.FAKE_TICKETER_CCACHE_B64 not in art[0].read_text(encoding="utf-8")


def _stored(c, done: dict) -> str:
    """Every place a failure text is persisted or returned."""
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    return evidence + state + str(done)


def test_a_secret_of_the_wrong_kind_is_refused_when_the_plan_is_created(settings, runner):
    """ticketer signs with a key. A plan naming a password-kind item used to be created, approved,
    and refused at run time -- by a pydantic error that quoted the password into the plan, the step
    and the evidence log. It is now refused at creation: nothing to approve, and the refusal names
    the tool and the reason, never the secret."""
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    password = "Pr0be-Rejected-P@ss!"
    loot_id = c.post("/api/loot", json={"kind": "password", "value": password, "account": "krbtgt",
                                        "realm": "corp.example"}, headers=_h(c)).json()["id"]
    refused = c.post("/api/ticketer", json=_body(c, credential_id=loot_id), headers=_h(c))
    assert refused.status_code == 422, refused.text
    assert "ticketer cannot use depot item" in refused.json()["detail"]
    assert "id" not in refused.json()
    assert password not in refused.text and password not in _stored(c, refused.json())


def test_an_unusable_secret_value_fails_at_run_without_leaking(settings, runner, monkeypatch):
    """What creation cannot know -- whether the VALUE of a key is usable -- is still caught after the
    reveal, by the tool's request model. Its own error text quotes the input; the failure the plan
    records must not. (The creation check accepted this item as a key; the run-time request model
    rejects its value.)"""
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    key = "Z" * 32  # key-shaped, but not hex
    loot_id = c.post("/api/loot", json={"kind": "key", "value": key, "account": "krbtgt",
                                        "realm": "corp.example"}, headers=_h(c)).json()["id"]
    # the creation-time check takes the item for a key on its metadata alone; make it accept this one
    created = c.post("/api/ticketer", json=_body(c, credential_id=loot_id), headers=_h(c))
    assert created.status_code == 200, created.text
    plan = created.json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    done = c.get(f"/api/plans/{plan['id']}").json()
    assert done["status"] == "failed"
    assert "aes_key" in done["steps"][0]["error"]  # the failure is still reported, and only it
    assert key not in _stored(c, done)


def test_tool_stderr_echoing_the_secret_is_redacted(settings, runner):
    """The other way a secret reaches an error text: a tool echoing the login on stderr, which the
    runner hands back inside its RunnerError -- here upper-cased, as a tool may print a hash."""
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)

    async def echoing(request):
        raise RunnerError(f"job failed (exit 1): [-] authentication failed: krbtgt:{request.nthash.upper()}")

    runner.run_ticketer = echoing
    done = _run(c, _body(c))
    assert done["status"] == "failed"
    failure = done["steps"][0]["error"]
    assert "authentication failed" in failure and "********" in failure
    key = "aabbccddaabbccddaabbccddaabbccdd"
    for shown in (key, key.upper()):
        assert shown not in _stored(c, done)


# -- diamond and sapphire: the online kinds, with their requester login -----------------------------

LOGIN_PW = "Pr0be-Diamond-Login-77"
AES = "c" * 64


def _login(c):
    return c.post("/api/loot", json={"kind": "password", "value": LOGIN_PW, "account": "alice",
                                     "realm": "corp.example"}, headers=_h(c)).json()["id"]


def _aes(c):
    return c.post("/api/loot", json={"kind": "key", "value": AES, "account": "krbtgt",
                                     "realm": "corp.example"}, headers=_h(c)).json()["id"]


def _online_body(c, **extra):
    return {"kind": "diamond", "domain": "corp.example", "domain_sid": "S-1-5-21-1-2-3",
            "username": "Administrator", "key_ids": [_key(c)], "login_id": _login(c),
            "auth_user": "CORP/alice", "dc_ip": "10.213.77.20", **extra}


def test_diamond_ticket_requests_a_real_ticket_and_masks_the_login(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _online_body(c))
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    assert done["steps"][0]["result"]["kind"] == "diamond" and done["steps"][0]["result"]["saved"]
    request = runner.ticketers[-1]
    assert request.kind.value == "diamond" and request.auth_user == "CORP/alice"
    assert request.password == LOGIN_PW and request.dc_ip == "10.213.77.20"
    assert "-request" in done["steps"][0]["command"]
    stored = _stored(c, done)
    assert LOGIN_PW not in stored and "aabbccddaabbccddaabbccddaabbccdd" not in stored


def test_sapphire_ticket_needs_both_keys_and_the_password(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    body = _online_body(c, kind="sapphire", impersonate="Administrator", user_id=500)
    refused = c.post("/api/ticketer", json=body, headers=_h(c))
    assert refused.status_code == 422 and "two signing-key" in refused.text
    body = {**body, "key_ids": [*body["key_ids"], _aes(c)]}
    done = _run(c, body)
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    request = runner.ticketers[-1]
    assert request.kind.value == "sapphire" and request.impersonate == "Administrator"
    assert request.nthash and request.aes_key == AES and request.user_id == 500
    assert request.password == LOGIN_PW
    assert AES not in _stored(c, done)
