"""A coercion on its own (coerce): one NetExec coerce_plus run toward an address in scope, as a plan.
It produces no secret; the result is metadata; both the victim and the listener are policy targets;
and the map's unconstrained-delegation step names it with the two addresses filled in."""

from __future__ import annotations

import ipaddress

from turboharness.api import app as _app  # noqa: F401
from turboharness.service import Harness
from turboharness.tools import relay

from test_api import PASSPHRASE, call, client, mcp_session, sign_in
from test_directory import collection, sid
from test_mission import settle

LOGIN = "LowPriv-P@ss!"


def _h(c):
    return {"X-Operator-Token": c.token}


def _login(c) -> str:
    return c.post("/api/loot", json={"kind": "password", "value": LOGIN, "account": "jdoe",
                                     "realm": "corp.example"}, headers=_h(c)).json()["id"]


def _body(c, **extra) -> dict:
    return {"victim": "10.213.77.10", "listener_ip": "10.213.77.11", "domain": "corp.example",
            "username": "jdoe", "credential_id": _login(c), **extra}


def _run(c, **extra) -> dict:
    made = c.post("/api/coerce", json=_body(c, **extra), headers=_h(c))
    assert made.status_code == 200, made.text
    plan = made.json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    return c.get(f"/api/plans/{plan['id']}").json()


def test_a_coercion_runs_as_a_plan_and_stays_metadata(settings, runner):
    with client(settings, runner) as c:
        sign_in(c)
        c.harness.loot.unlock(PASSPHRASE)
        done = _run(c, method="Petitpotam")
        assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
        res = done["steps"][0]["result"]
        assert res == {"victim": "10.213.77.10", "listener": "10.213.77.11", "method": "Petitpotam",
                       "sent": True, "vulnerable": ["Petitpotam", "Printerbug"], "exploited": 1}
        # the tool's own line about the target (a pipe name) is not carried into the result
        assert "PIPE" not in str(done)
        # both are policy targets: the victim is contacted, the listener is talked to
        assert sorted(str(ipaddress.ip_network(s["target"])) for s in done["scope"]) == [
            "10.213.77.10/32", "10.213.77.11/32"]
        (req,) = runner.standalone_coerces
        masked = relay.render_coerce_command(req)
        assert "-M coerce_plus -o LISTENER=10.213.77.11 METHOD=Petitpotam" in masked and LOGIN not in masked
        assert LOGIN not in str(done) and LOGIN not in (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")


def test_a_listener_outside_the_scope_blocks_the_plan(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    made = c.post("/api/coerce", json=_body(c, listener_ip="192.0.2.50"), headers=_h(c))   # not in the demo scope
    assert made.status_code == 200 and made.json()["status"] == "blocked"
    assert "toward the listener 192.0.2.50" in made.json()["note"]
    assert c.post("/api/coerce", json=_body(c, method="MS17-010"), headers=_h(c)).status_code == 422
    assert runner.standalone_coerces == []


def test_the_map_names_the_coercion_with_both_addresses(settings, runner):
    """Unconstrained delegation: the controller is coerced to authenticate to the computer that
    delegates; its ticket is then in that computer's memory, where lsass finds it."""
    h = Harness(settings, runner=runner)
    h.loot.unlock(PASSPHRASE)
    h.directory.import_archive(collection(rights=True), "bh.zip", "operator")
    h.directory.data["objects"][sid(2001)]["unconstrained"] = True     # WEB01 delegates without constraint
    h.directory.data["objects"][sid(2001)]["address"] = "10.213.77.11"
    h.directory.data["objects"][sid(2000)]["address"] = "10.213.77.10"  # the domain controller
    h.directory._index()
    h.loot.add_manual("password", "P@ssw0rd!", account="alice", realm="corp.local")
    step = next(s for p in h.escalation_paths()["paths"] for s in p["steps"] if s["type"] == "unconstrained")
    assert step["tool"] == "coerce"
    assert step["arguments"]["victim"] == "10.213.77.10" and step["arguments"]["listener_ip"] == "10.213.77.11"
    assert step["arguments"]["username"] == "alice" and step["arguments"]["credential_id"]
    assert step["then"] == ["lsass", "remote_exec"]
    # still a lead, and it says why: the captured ticket has to be used, and that is unproven
    assert step["automated"] is False and "pass-the-ticket" in step["missing"]


def test_the_assistant_can_ask_for_one(settings, runner):
    with client(settings, runner) as c:
        sign_in(c)
        c.harness.loot.unlock(PASSPHRASE)
        asked = call(c, mcp_session(c), "coerce", _body(c, method="Printerbug"))
        assert asked["plan_id"] and asked["status"] == "pending_approval", asked
