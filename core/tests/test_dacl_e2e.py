"""DACL/ACL abuse (dacl) end to end through the acting engine: each write reverts in the same run,
a targeted-Kerberoast hash reaches the depot and NOTHING else, a failed revert is surfaced loudly,
and force_change_password (multi-secret) is refused by create_dacl, never half-run."""

from __future__ import annotations

from pathlib import Path

import pytest

from turboharness.playbooks.engine import PlaybookError
# importing create_dacl registers the dacl acting descriptor
from turboharness.playbooks.acting_dacl import create_dacl

from conftest import FakeRunner
from test_api import PASSPHRASE, client, sign_in
from test_mission import settle


def _h(c):
    return {"X-Operator-Token": c.token}


def _login(c) -> str:
    return c.post("/api/loot", json={"kind": "password", "value": "LowPriv-P@ss!", "account": "jdoe",
                                     "realm": "corp.example"}, headers=_h(c)).json()["id"]


def _run(c, **kw) -> dict:
    plan = create_dacl(c.harness.playbooks, dc_ip="10.213.77.10", domain="corp.example",
                       username="jdoe", credential_id=_login(c), requested_by="operator", **kw)
    c.post(f"/api/plans/{plan.id}/approve", headers=_h(c))
    settle(c, plan.id)
    return c.get(f"/api/plans/{plan.id}").json()


def test_grant_rights_writes_and_reverts(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, operation="grant_rights", target="victim",
                principal="S-1-5-21-1-2-3-1104", right="FullControl")
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    res = done["steps"][0]["result"]
    assert res["setup_ok"] and res["reverted"] and not res["revert_failed"]
    assert res["change_kind"] and res["change_object"]  # a ChangeRecord was recorded


def test_targeted_kerberoast_stores_hash_and_self_reverts(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, operation="targeted_kerberoast", target="svc_x")
    assert done["status"] == "done"
    res = done["steps"][0]["result"]
    assert res["self_reverting"] and res["reverted"] and res["hashes_found"] == 1
    hit = [i for i in c.harness.loot.items.values() if i.kind.value == "hash"
           and c.harness.loot.reveal([i.id], "t")[0]["value"] == FakeRunner.FAKE_DACL_TGS]
    assert hit, "the roast hash did not reach the depot"


def test_failed_revert_is_loud(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    runner._set_dacl_revert(False)
    done = _run(c, operation="grant_rights", target="victim",
                principal="S-1-5-21-1-2-3-1104", right="FullControl")
    assert done["status"] == "done"
    res = done["steps"][0]["result"]
    assert res["revert_failed"] and res["manual_revert"]
    assert "WARNING" in (done.get("note") or "")
    art = list(Path(c.harness.dir).rglob("dacl.txt"))
    assert art and "STILL OPEN" in art[0].read_text(encoding="utf-8")


def test_force_change_password_is_refused(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    with pytest.raises(PlaybookError):
        create_dacl(c.harness.playbooks, operation="force_change_password", dc_ip="10.213.77.10",
                    domain="corp.example", username="jdoe", credential_id=_login(c), target="victim",
                    requested_by="operator")


def test_dacl_leaks_no_secret_anywhere(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    _run(c, operation="targeted_kerberoast", target="svc_x")
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    for secret in (FakeRunner.FAKE_DACL_TGS, "LowPriv-P@ss!"):
        assert secret not in evidence and secret not in state


def test_a_kept_write_stays_and_its_inverse_takes_it_off(settings, runner):
    """A right that is reverted in the same run cannot be used by the next plan. keep=True leaves
    grant_rights / grant_ownership / add_group_member in place, the plan says so, and the inverse
    operation is a plan of its own."""
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    kept = _run(c, operation="add_group_member", target="alice", group="Backup Operators", keep=True)
    assert kept["status"] == "done", kept.get("note") or kept["steps"][0].get("error")
    res = kept["steps"][0]["result"]
    assert res["setup_ok"] and res["left_open"] and not res["reverted"] and not res["revert_failed"]
    assert "KEPT on purpose" in kept["note"] and "operation remove_group_member" in kept["note"]
    assert "REMOVE=True" not in kept["steps"][0]["command"] and "USER=alice" in kept["steps"][0]["command"]
    art = list(Path(c.harness.dir).rglob("dacl.txt"))
    assert art and "KEPT OPEN on purpose" in art[0].read_text(encoding="utf-8")

    off = _run(c, operation="remove_group_member", target="alice", group="Backup Operators")
    assert off["status"] == "done", off.get("note") or off["steps"][0]["result"]
    assert off["steps"][0]["result"]["reverted"] and "-action" not in off["steps"][0]["command"]
    assert "REMOVE=True" in off["steps"][0]["command"] and "KEPT" not in (off.get("note") or "")

    # ownership: the kept run reports who the owner was; putting that owner back needs it
    own = _run(c, operation="grant_ownership", target="erin", keep=True)
    assert own["steps"][0]["result"]["original_owner"] == "S-1-5-21-1-1-1-500"
    assert "original_owner S-1-5-21-1-1-1-500" in own["note"]
    with pytest.raises(PlaybookError, match="original_owner"):
        create_dacl(c.harness.playbooks, operation="restore_ownership", dc_ip="10.213.77.10",
                    domain="corp.example", username="jdoe", credential_id=_login(c), target="erin",
                    requested_by="operator")
    back = _run(c, operation="restore_ownership", target="erin", original_owner="S-1-5-21-1-1-1-500")
    assert back["steps"][0]["result"]["reverted"]
    assert "-new-owner-sid S-1-5-21-1-1-1-500" in back["steps"][0]["command"]

    granted = _run(c, operation="grant_rights", target="victim", principal="S-1-5-21-1-2-3-1104",
                   right="DCSync", keep=True)
    assert granted["steps"][0]["result"]["left_open"] and "operation remove_rights" in granted["note"]
    gone = _run(c, operation="remove_rights", target="victim", principal="S-1-5-21-1-2-3-1104",
                right="DCSync")
    assert "-action remove" in gone["steps"][0]["command"] and gone["steps"][0]["result"]["reverted"]

    # keep means nothing for an inverse or a self-reverting operation: refused, never ignored
    token = {"X-Operator-Token": c.token}
    body = {"operation": "targeted_kerberoast", "dc_ip": "10.213.77.10", "domain": "corp.example",
            "username": "jdoe", "credential_id": _login(c), "target": "svc_x", "keep": True}
    assert c.post("/api/dacl", json=body, headers=token).status_code == 422
    body.update(operation="remove_rights", right="FullControl")
    assert c.post("/api/dacl", json=body, headers=token).status_code == 422
