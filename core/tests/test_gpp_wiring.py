"""The GPP acting path end to end: auth_traverse plan, reveal-in, found credentials -> depot,
and the evidence-hygiene guarantee (no plaintext credential, no login secret, in the log)."""

from __future__ import annotations

# importing the API registers the gpp acting descriptor (via create_gpp)
from turboharness.api import app as _app  # noqa: F401

from test_api import PASSPHRASE, client, sign_in
from test_mission import settle


def _add_login(c, value="Log1n-Pass!") -> str:
    return c.post("/api/loot", json={"kind": "password", "value": value, "account": "alice",
                                     "realm": "corp.example"}, headers={"X-Operator-Token": c.token}).json()["id"]


def test_gpp_is_auth_traverse_and_stores_found_credentials(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    h = {"X-Operator-Token": c.token}
    c.harness.loot.unlock(PASSPHRASE)
    cid = _add_login(c)

    created = c.post("/api/gpp", json={"dc_ip": "10.213.77.10", "domain": "corp.example",
                                       "username": "alice", "credential_id": cid}, headers=h)
    assert created.status_code == 200, created.text
    plan = created.json()
    assert plan["kind"] == "gpp" and plan["action_class"] == "auth_traverse"
    assert plan["targets"] == ["10.213.77.10/32"]

    if plan["status"] == "pending_approval":
        c.post(f"/api/plans/{plan['id']}/approve", headers=h)
    settle(c, plan["id"])
    done = c.get(f"/api/plans/{plan['id']}").json()
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    assert done["steps"][0]["result"] == {"found": 1, "accounts": ["svc_legacy"]}

    sent = runner.gpps[0]
    assert sent.dc_ip == "10.213.77.10" and sent.password == "Log1n-Pass!"
    # the GPP credential found is stored as a working password for its account
    items = [i for i in c.harness.loot.items.values() if i.account.lower() == "svc_legacy"]
    assert len(items) == 1 and items[0].kind.value == "password"
    assert c.harness.loot.reveal([items[0].id], "test")[0]["value"] == "G3nericL0cal!"


def test_gpp_never_writes_a_credential_to_evidence(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    h = {"X-Operator-Token": c.token}
    c.harness.loot.unlock(PASSPHRASE)
    cid = _add_login(c, value="L0gin-Secret-42")
    plan = c.post("/api/gpp", json={"dc_ip": "10.213.77.10", "domain": "corp.example",
                                    "username": "alice", "credential_id": cid}, headers=h).json()
    if plan["status"] == "pending_approval":
        c.post(f"/api/plans/{plan['id']}/approve", headers=h)
    settle(c, plan["id"])

    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    # neither the found GPP password nor the login secret reaches the evidence log or the plan
    assert "G3nericL0cal!" not in evidence and "G3nericL0cal!" not in state
    assert "L0gin-Secret-42" not in evidence and "L0gin-Secret-42" not in state
    # but the account the credential is for is recorded (metadata, not a secret)
    assert "svc_legacy" in evidence
    step = c.get(f"/api/plans/{plan['id']}").json()["steps"][0]
    assert step["acting"]["credential_id"] == cid and "password" not in step["acting"]
    assert "********" in step["command"] and "L0gin-Secret-42" not in step["command"]
