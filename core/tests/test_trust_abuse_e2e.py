"""Trust abuse (raiseChild.py) end to end: the child-to-forest escalation runs like a scan once
approved; the dumped NT hashes reach the depot and NOTHING else; metadata (accounts, counts,
enterprise_admin flag) is what the plan and evidence log carry."""

from __future__ import annotations

from pathlib import Path

from turboharness.api import app as _app  # noqa: F401

from conftest import FakeRunner
from test_api import PASSPHRASE, client, sign_in
from test_mission import settle


def _h(c):
    return {"X-Operator-Token": c.token}


def _login(c) -> str:
    return c.post("/api/loot", json={"kind": "password", "value": "ChildDA-P@ss!",
                                     "account": "childadmin", "realm": "dev.corp.example"},
                  headers=_h(c)).json()["id"]


def _run(c, body) -> dict:
    created = c.post("/api/trust_abuse", json=body, headers=_h(c))
    assert created.status_code == 200, created.text
    plan = created.json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    return c.get(f"/api/plans/{plan['id']}").json()


def _body(c, **extra):
    return {"domain": "dev.corp.example", "username": "childadmin",
            "credential_id": _login(c), "dc_ip": "10.213.77.20", **extra}


def test_the_forest_golden_ticket_reaches_the_depot(settings, runner):
    """raiseChild's golden ticket for the forest root used to ride back from the runner and be
    dropped by the ingest. It is a working login: it belongs in the depot, and nowhere else."""
    import base64
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    ticket = base64.b64encode(b"FAKE-FOREST-GOLDEN-CCACHE").decode()

    async def with_ticket(request):
        return {"dumped": [{"account": "krbtgt", "realm": "corp.example", "rid": "502",
                            "nt_hash": FakeRunner.FAKE_TRUST_NT}],
                "enterprise_admin": True, "forest": "corp.example", "target": "Administrator",
                "ticket_b64": ticket, "ticket_name": "forest_golden.ccache"}

    runner.run_trust_abuse = with_ticket
    done = _run(c, _body(c))
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    res = done["steps"][0]["result"]
    assert res["golden_ticket"] is True and res["forest"] == "corp.example"
    assert ticket in _revealed(c.harness.loot, "ticket")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    assert ticket not in state and ticket not in evidence and ticket not in str(done)


def _revealed(loot, kind):
    return {loot.reveal([i.id], "t")[0]["value"]
            for i in loot.items.values() if i.kind.value == kind}


def test_trust_abuse_stores_hashes_in_depot(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _body(c))
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    res = done["steps"][0]["result"]
    assert res["enterprise_admin"] is True
    assert res["hashes_found"] == 2
    assert FakeRunner.FAKE_TRUST_NT in _revealed(c.harness.loot, "hash")


def test_trust_abuse_target_exec_refused_at_tool_layer(settings, runner):
    """The destructive -target-exec flag is refused at the TrustAbuseRequest model layer (extra=forbid
    prevents smuggling through the API body, and the model's own validator refuses the field). This is
    defense-in-depth at the runner; the API body model simply doesn't expose the field."""
    from turboharness.tools.trust_abuse import TrustAbuseRequest
    import pytest
    with pytest.raises(ValueError, match="target_exec"):
        TrustAbuseRequest(
            domain="dev.corp.example", username="childadmin", password="test",
            target_exec="/bin/sh",
        )


def test_trust_abuse_leaks_no_secret_anywhere(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _body(c))
    assert done["status"] == "done"
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    for secret in (FakeRunner.FAKE_TRUST_NT, "ChildDA-P@ss!", "deadbeefdeadbeefdeadbeefdeadbeef"):
        assert secret not in evidence and secret not in state
    art = list(Path(c.harness.dir).rglob("trust_abuse.json"))
    assert art
    body = art[0].read_text(encoding="utf-8")
    assert FakeRunner.FAKE_TRUST_NT not in body and "deadbeefdeadbeefdeadbeefdeadbeef" not in body
