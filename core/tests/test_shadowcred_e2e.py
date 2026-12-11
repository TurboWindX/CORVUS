"""Standalone Shadow Credentials (shadowcred) end to end: the write runs like a scan; the minted PFX
and the recovered NT hash reach the depot and NOTHING else; a failed auto-revert is surfaced loudly
(plan note WARNING + a STILL OPEN artifact); and no secret leaks into evidence/state/artifact."""

from __future__ import annotations

from pathlib import Path

# importing the acting module registers the shadowcred descriptor (via create_shadowcred)
from turboharness.playbooks.acting_shadowcred import create_shadowcred

from conftest import FakeRunner
from test_api import PASSPHRASE, client, sign_in
from test_mission import settle


def _h(c):
    return {"X-Operator-Token": c.token}


def _login(c, value="LowPriv-P@ss!") -> str:
    return c.post("/api/loot", json={"kind": "password", "value": value, "account": "jdoe",
                                     "realm": "corp.example"}, headers=_h(c)).json()["id"]


def _make(c):
    return create_shadowcred(c.harness.playbooks, dc_ip="10.213.77.10", domain="corp.example",
                             username="jdoe", credential_id=_login(c), target="WS01$",
                             requested_by="operator")


def _settle(c, plan):
    c.post(f"/api/plans/{plan.id}/approve", headers=_h(c))
    settle(c, plan.id)
    return c.get(f"/api/plans/{plan.id}").json()


def test_shadowcred_stores_cert_and_hash_and_reverts(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _settle(c, _make(c))
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    res = done["steps"][0]["result"]
    assert res["minted"] and res["authenticated"] and res["reverted"] and not res["revert_failed"]
    certs = [i for i in c.harness.loot.items.values() if i.kind.value == "certificate"]
    hashes = [i for i in c.harness.loot.items.values() if i.kind.value == "hash" and i.hash_type == "nt"]
    assert len(certs) == 1 and len(hashes) == 1
    assert c.harness.loot.reveal([certs[0].id], "t")[0]["value"] == FakeRunner.FAKE_PFX_B64
    assert c.harness.loot.reveal([hashes[0].id], "t")[0]["value"] == FakeRunner.FAKE_ESC_NT


def test_shadowcred_failed_revert_is_loud(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    runner._set_sc_revert(False)
    done = _settle(c, _make(c))
    assert done["status"] == "done"
    res = done["steps"][0]["result"]
    assert res["revert_failed"] and not res["reverted"]
    assert "WARNING" in (done.get("note") or "")
    art = list(Path(c.harness.dir).rglob("shadowcred.txt"))
    assert art and "STILL OPEN" in art[0].read_text(encoding="utf-8")


def test_shadowcred_leaks_no_secret_anywhere(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _settle(c, _make(c))
    assert done["status"] == "done"
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    for secret in (FakeRunner.FAKE_PFX_B64, FakeRunner.FAKE_ESC_NT, "LowPriv-P@ss!"):
        assert secret not in evidence and secret not in state
    art = list(Path(c.harness.dir).rglob("shadowcred.txt"))
    assert art
    body_txt = art[0].read_text(encoding="utf-8")
    assert FakeRunner.FAKE_PFX_B64 not in body_txt and FakeRunner.FAKE_ESC_NT not in body_txt
