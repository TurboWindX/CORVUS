"""DPAPI dump (dpapi) end to end: the intrusive dump runs like a scan once approved; recovered rows
reach the depot routed by kind (credential -> password, masterkey -> crackable hash, gMSA -> NT,
system key -> key) and NOTHING else; metadata (mode, per-kind counts, names) is what the plan and the
evidence log carry."""

from __future__ import annotations

from pathlib import Path

# importing the API registers the dpapi acting descriptor (via create_dpapi)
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
    created = c.post("/api/dpapi", json=body, headers=_h(c))
    assert created.status_code == 200, created.text
    plan = created.json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    return c.get(f"/api/plans/{plan['id']}").json()


def _body(c, **extra):
    return {"host": "10.213.77.21", "domain": "corp.example", "username": "jdoe",
            "credential_id": _login(c), "mode": "secrets", **extra}


def _revealed(loot, kind):
    return {loot.reveal([i.id], "t")[0]["value"]
            for i in loot.items.values() if i.kind.value == kind}


def test_dpapi_secrets_mode_routes_each_kind_to_depot(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _body(c))
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    res = done["steps"][0]["result"]
    assert res["mode"] == "secrets" and res["secrets_found"] == 3
    assert res["kinds"] == {"credential": 1, "gmsa_nt": 1, "dpapi_systemkey": 1}
    # decrypted credential -> password; gMSA NT -> hash; system key -> key
    assert FakeRunner.FAKE_DPAPI_CRED in _revealed(c.harness.loot, "password")
    assert FakeRunner.FAKE_LSASS_NT in _revealed(c.harness.loot, "hash")
    assert "0xabcdef0123" in _revealed(c.harness.loot, "key")


def test_dpapi_masterkey_hash_mode_stores_crackable_hash(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _body(c, mode="masterkey_hash"))
    assert done["status"] == "done"
    res = done["steps"][0]["result"]
    assert res["mode"] == "masterkey_hash" and res["secrets_found"] == 1
    # FAKE_DPAPI_MK is "$DPAPImk$2*1*...": format version 2, context 1 -> hashcat selects by the
    # CONTEXT, so this row is a 15300 target
    hit = [i for i in c.harness.loot.items.values() if i.kind.value == "hash"
           and i.hash_type == "dpapimk_ctx12" and i.hashcat_mode == 15300
           and c.harness.loot.reveal([i.id], "t")[0]["value"] == FakeRunner.FAKE_DPAPI_MK]
    assert hit, "DPAPI masterkey hash did not reach the depot as a crackable hash"


def test_browser_and_sccm_loot_reach_the_depot(settings, runner):
    """Cookies and refresh tokens are `token` loot, SCCM task-sequence secrets and collection
    variables `other`; none of them was read out of nxc's output before."""
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)

    async def rich_dump(request):
        return [{"kind": "cookie", "winuser": "WIN10\\bob", "tag": "CHROME", "target": "intranet.corp/",
                 "account": "ASPSESSIONID", "secret": "Cookie-Value-1"},
                {"kind": "token", "winuser": "WIN10\\bob", "tag": "CHROME", "service": "web",
                 "token": "Refresh-Token-2"},
                {"kind": "secret", "tag": "Task sequences secret", "secret": "Ts-Secret-3"},
                {"kind": "variable", "tag": "Collection Variable", "name": "JoinPassword",
                 "value": "Var-Value-4"}]

    runner.run_dpapi = rich_dump
    done = _run(c, _body(c))
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    res = done["steps"][0]["result"]
    assert res["secrets_found"] == 4 and res["kinds"] == {"cookie": 1, "token": 1, "secret": 1, "variable": 1}
    tokens = _revealed(c.harness.loot, "token")
    assert {"ASPSESSIONID=Cookie-Value-1", "Refresh-Token-2"} <= tokens
    assert {"Ts-Secret-3", "Var-Value-4"} <= _revealed(c.harness.loot, "other")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    for secret in ("Cookie-Value-1", "Refresh-Token-2", "Ts-Secret-3", "Var-Value-4"):
        assert secret not in state and secret not in evidence


def test_dpapi_leaks_no_secret_anywhere(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _body(c, mode="masterkey_hash"))
    assert done["status"] == "done"
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    for secret in (FakeRunner.FAKE_DPAPI_MK, FakeRunner.FAKE_DPAPI_CRED, "LowPriv-P@ss!"):
        assert secret not in evidence and secret not in state
    art = list(Path(c.harness.dir).rglob("dpapi.json"))
    assert art
    assert FakeRunner.FAKE_DPAPI_MK not in art[0].read_text(encoding="utf-8")
