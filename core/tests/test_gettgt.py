"""Over-pass-the-hash (gettgt): the argument vector is the one getTGT.py documents (checked by the
tool-usage manifest), the ticket reaches the depot and nothing else, the account's own secret
reaches the runner request and nothing else, and a refusal is the tool's words."""

from __future__ import annotations

from pathlib import Path

from turboharness.api import app as _app  # noqa: F401
from turboharness.policy.scope import ActionClass
from turboharness.runner_client import RunnerError
from turboharness.tools import gettgt

from conftest import FakeRunner
from test_api import PASSPHRASE, call, client, mcp_session, sign_in
from test_directory import collection, sid
from test_mission import settle

HASH = "209c6174da490caeb422f3fa5a7b6f8c"
KEY = "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f"
PASSWORD = "Svc-P@ss-1"


def _h(c):
    return {"X-Operator-Token": c.token}


def _loot(c, kind: str, value: str, **more) -> str:
    return c.post("/api/loot", json={"kind": kind, "value": value, "account": "svc_web", "realm": "corp.local",
                                     **more}, headers=_h(c)).json()["id"]


def _run(c, credential_id) -> dict:
    made = c.post("/api/gettgt", json={"dc_ip": "10.213.77.10", "domain": "corp.local",
                                       "username": "svc_web", "credential_id": credential_id}, headers=_h(c))
    assert made.status_code == 200, made.text
    plan = made.json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    return c.get(f"/api/plans/{plan['id']}").json()


def test_the_vector_is_gettgt_py_s():
    r = gettgt.GetTgtRequest(domain="corp.example", username="svc", dc_ip="10.0.0.1", nt_hash="a" * 32)
    assert gettgt.render_command(r) == ("getTGT.py corp.example/svc -dc-ip 10.0.0.1 "
                                        "-hashes ********")
    assert gettgt.build_argv(r)[4] == f"aad3b435b51404eeaad3b435b51404ee:{'a' * 32}"
    assert gettgt.build_argv(r.model_copy(update={"lm_hash": "b" * 32}))[4] == f"{'b' * 32}:{'a' * 32}"
    keyed = r.model_copy(update={"nt_hash": None, "lm_hash": None, "aes_key": KEY})
    assert gettgt.render_command(keyed) == "getTGT.py corp.example/svc -dc-ip 10.0.0.1 -aesKey ********"
    assert gettgt.build_argv(keyed)[4] == KEY
    with_pw = r.model_copy(update={"nt_hash": None, "aes_key": None, "password": PASSWORD})
    assert gettgt.render_command(with_pw) == "getTGT.py corp.example/svc:******** -dc-ip 10.0.0.1"
    assert gettgt.build_argv(with_pw)[0] == f"corp.example/svc:{PASSWORD}"
    machine = gettgt.GetTgtRequest(domain="corp.example", username="WS01$", dc_ip="10.0.0.1", nt_hash="a" * 32)
    assert gettgt.build_argv(machine)[0] == "corp.example/WS01$"
    assert r.action_class() is ActionClass.auth_traverse


def test_what_the_request_refuses():
    import pytest
    base = dict(domain="corp.example", username="svc", dc_ip="10.0.0.1", password="x")
    for bad in ({"nt_hash": "a" * 32}, {"aes_key": KEY}, {"domain": "corp"}, {"dc_ip": "dc01.corp.example"},
                {"username": "a b"}, {"lm_hash": "b" * 32}, {"password": ""}):
        with pytest.raises(ValueError):
            gettgt.GetTgtRequest(**{**base, **bad})
    with pytest.raises(ValueError):
        gettgt.GetTgtRequest(domain="corp.example", username="svc", dc_ip="10.0.0.1")


def test_the_parser_reads_the_tool_s_own_lines():
    assert gettgt.parse_gettgt("Impacket v0.13.1\n[*] Saving ticket in svc.ccache\n") == {
        "saved": True, "ccache_name": "svc.ccache", "error": None}
    refused = gettgt.parse_gettgt("Impacket v0.13.1\n[-] Kerberos SessionError: KRB_AP_ERR_SKEW(Clock skew too great)\n")
    assert refused == {"saved": False, "ccache_name": None,
                       "error": "Kerberos SessionError: KRB_AP_ERR_SKEW(Clock skew too great)"}
    plain = gettgt.parse_gettgt("Impacket v0.13.1 - Copyright Fortra\n\nKerberos SessionError: KDC_ERR_PREAUTH_FAILED\n")
    assert plain["error"] == "Kerberos SessionError: KDC_ERR_PREAUTH_FAILED" and not plain["saved"]
    assert gettgt.parse_gettgt("Impacket v0.13.1\n")["error"] == "getTGT.py printed nothing"


def test_the_ticket_reaches_the_depot_and_nothing_else(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    c.harness.directory.import_archive(collection(rights=True), "bh.zip", "operator")
    loot = _loot(c, "hash", HASH, hash_type="nt")
    done = _run(c, loot)
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    assert done["action_class"] == "auth_traverse"
    assert done["steps"][0]["command"] == "getTGT.py corp.local/svc_web -dc-ip 10.213.77.10 -hashes ********"
    (req,) = runner.gettgts
    assert req.nt_hash == HASH
    tickets = [i for i in c.harness.loot.items.values() if i.kind.value == "ticket"]
    (ticket,) = tickets
    assert ticket.account and ticket.account.lower().startswith("svc_web") and ticket.realm
    assert c.harness.loot.reveal([ticket.id], "t")[0]["value"] == FakeRunner.FAKE_TICKETER_CCACHE_B64
    shown = str(done) + (c.harness.dir / "state.json").read_text(encoding="utf-8") \
        + (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    for secret in (HASH, FakeRunner.FAKE_TICKETER_CCACHE_B64):
        assert secret not in shown


def test_with_an_aes_key_and_a_password(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    keyed = _run(c, _loot(c, "key", KEY))
    assert keyed["status"] == "done" and keyed["steps"][0]["command"].endswith("-aesKey ********")
    withpw = _run(c, _loot(c, "password", PASSWORD))
    assert withpw["steps"][0]["command"].startswith("getTGT.py corp.local/svc_web:********")
    assert PASSWORD not in str(withpw) and KEY not in str(keyed)


def test_a_refusal_and_the_scope(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    loot = _loot(c, "hash", HASH, hash_type="nt")

    async def refused(request):
        raise RunnerError("ticket request failed (exit 1): Kerberos SessionError: KDC_ERR_PREAUTH_FAILED")
    runner.run_gettgt = refused
    done = _run(c, loot)
    assert done["status"] == "failed" and "KDC_ERR_PREAUTH_FAILED" in done["steps"][0].get("error", "")
    assert not any(i.kind.value == "ticket" for i in c.harness.loot.items.values())
    # a Kerberoast hash is not a login: refused before the plan exists
    roast = c.post("/api/loot", json={"kind": "hash", "value": "$krb5tgs$23$*user$realm$hash", "account": "u",
                                      "realm": "corp.local"}, headers=_h(c)).json()["id"]
    made = c.post("/api/gettgt", json={"dc_ip": "10.213.77.10", "domain": "corp.local",
                                       "username": "u", "credential_id": roast}, headers=_h(c))
    assert made.status_code == 422 and "cannot use depot item" in made.json()["detail"]
    assert c.post("/api/gettgt", json={"dc_ip": "10.213.77.10", "domain": "corp.local", "username": "u",
                                       "credential_id": "nope"}, headers=_h(c)).status_code == 422


def test_the_assistant_can_ask(settings, runner):
    with client(settings, runner) as c:
        sign_in(c)
        c.harness.loot.unlock(PASSPHRASE)
        asked = call(c, mcp_session(c), "gettgt", {"dc_ip": "10.213.77.10", "domain": "corp.local",
                                                   "username": "svc_web", "credential_id": _loot(c, "key", KEY)})
        assert asked["plan_id"] and asked["status"] == "pending_approval", asked
        assert Path
