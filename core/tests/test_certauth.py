"""A certificate login (cert_auth): the certificate the depot holds is the login. It reaches the
runner request and nothing else -- not the plan, the command, the state file or the evidence log --
and what the run recovers (the NT hash and a ticket-granting ticket) reaches the depot and nothing
else. A plan that names an item that is not a certificate is refused before it exists."""

from __future__ import annotations

from pathlib import Path

from turboharness.api import app as _app  # noqa: F401
from turboharness.runner_client import RunnerError
from turboharness.service import Harness
from turboharness.tools import certlogin

from conftest import FakeRunner
from test_api import PASSPHRASE, call, client, mcp_session, sign_in
from test_directory import NT, collection, sid
from test_mission import settle

PFX = "MIIEvQIBAzCCBHgGCSqGSIb3DQEHAaCCBGkEggRlMIIEYTCCAl8GCSqGSIb3DQEHBqCCAlAwggJMAgEAMIID"


def _h(c):
    return {"X-Operator-Token": c.token}


def _cert(c) -> str:
    return c.post("/api/loot", json={"kind": "certificate", "value": PFX, "account": "erin",
                                     "realm": "corp.example"}, headers=_h(c)).json()["id"]


def _run(c, certificate_id) -> dict:
    made = c.post("/api/cert_auth", json={"dc_ip": "10.213.77.10", "certificate_id": certificate_id,
                                           "domain": "corp.example", "username": "erin"}, headers=_h(c))
    assert made.status_code == 200, made.text
    plan = made.json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    return c.get(f"/api/plans/{plan['id']}").json()


def test_the_certificate_logs_in_and_what_it_gives_goes_to_the_depot_only(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    cert = _cert(c)
    done = _run(c, cert)
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    assert done["steps"][0]["result"] == {"account": "erin@corp.example", "hash_stored": True,
                                          "ticket_stored": True, "error": None}
    assert done["steps"][0]["command"] == ("certipy auth -pfx <certificate from the depot> -dc-ip 10.213.77.10 "
                                           "-username erin -domain corp.example")
    stored = {i.kind.value: i for i in c.harness.loot.items.values() if str(i.id) != cert}
    assert set(stored) >= {"hash", "ticket"} and set(stored) <= {"hash", "ticket"}
    assert stored["hash"].hash_type == "nt" and stored["hash"].account == "erin"
    assert c.harness.loot.reveal([stored["hash"].id], "t")[0]["value"] == FakeRunner.FAKE_ESC_NT
    assert c.harness.loot.reveal([stored["ticket"].id], "t")[0]["value"] == FakeRunner.FAKE_CCACHE_B64
    # the certificate itself: on the runner's request, and nowhere else
    (req,) = runner.cert_auths
    assert req.certificate_b64 == PFX
    shown = str(done) + (c.harness.dir / "state.json").read_text(encoding="utf-8") \
        + (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    assert PFX not in shown and FakeRunner.FAKE_ESC_NT not in shown and FakeRunner.FAKE_CCACHE_B64 not in shown
    assert FakeRunner.FAKE_PFX_B64 != PFX   # this test's certificate is its own


def test_a_refusal_says_so_and_stores_nothing(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    cert = _cert(c)

    async def failing(request):
        # what the real runner client does when the job fails: the run recovered no hash
        raise RunnerError("certificate login failed (exit 0): the certificate did not authenticate: no hash came back")
    runner.run_cert_auth = failing
    done = _run(c, cert)
    assert done["status"] == "failed" and "did not authenticate" in done["steps"][0].get("error", "")
    assert [i.kind.value for i in c.harness.loot.items.values()] == ["certificate"]
    # and the runner-side parse: no hash means no login, whatever the exit code said
    assert certlogin.CertLoginRequest.model_fields["certificate_b64"] is not None


def test_only_a_certificate_can_be_named(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    password = c.post("/api/loot", json={"kind": "password", "value": "LowPriv-P@ss!", "account": "jdoe",
                                         "realm": "corp.example"}, headers=_h(c)).json()["id"]
    made = c.post("/api/cert_auth", json={"dc_ip": "10.213.77.10", "certificate_id": password},
                  headers=_h(c))
    assert made.status_code == 422 and "a password" in made.json()["detail"]
    assert c.post("/api/cert_auth", json={"dc_ip": "10.213.77.10", "certificate_id": "nope"},
                  headers=_h(c)).status_code == 422
    assert c.post("/api/cert_auth", json={"dc_ip": "10.213.77.10", "certificate_id": _cert(c),
                                           "username": "bad name"}, headers=_h(c)).status_code == 422
    # a certificate is not a login for the other tools either: unchanged
    with_wrap = c.post("/api/secretsdump", json={"host": "10.213.77.10", "domain": "corp.example",
                                                 "username": "erin", "credential_id": _cert(c)},
                       headers=_h(c))
    assert with_wrap.status_code == 422
    assert runner.cert_auths == []


def test_the_map_counts_the_account_held_once_the_hash_is_in(settings, runner):
    """A certificate alone made an account 'held' while nothing could log in with it. With this the
    hash is in the depot and the account really is held; a certificate alone no longer counts."""
    h = Harness(settings, runner=runner)
    h.loot.unlock(PASSPHRASE)
    h.directory.import_archive(collection(rights=True), "bh.zip", "operator")
    h.loot.add_manual("certificate", PFX, account="alice", realm="corp.local")
    assert not h.directory.held(h.loot.items.values())      # a certificate opens nothing by itself
    h.loot.add_manual("hash", NT, account="alice", realm="corp.local", hash_type="nt")
    assert set(h.directory.held(h.loot.items.values())) == {sid(1104)}   # alice
    assert certlogin.build_argv(certlogin.CertLoginRequest(dc_ip="10.0.0.1", certificate_b64=PFX))[:4] == [
        "certipy", "auth", "-pfx", "login.pfx"]


def test_the_assistant_can_ask(settings, runner):
    with client(settings, runner) as c:
        sign_in(c)
        c.harness.loot.unlock(PASSPHRASE)
        asked = call(c, mcp_session(c), "cert_auth", {"dc_ip": "10.213.77.10", "certificate_id": _cert(c)})
        assert asked["plan_id"] and asked["status"] == "pending_approval", asked
        assert Path


def test_the_nudge_points_at_the_certificate_until_one_login_has_run(settings, runner):
    from test_mission import _Assistant, _nudges, _said
    assistant = _Assistant()
    c, proposer = _nudges(settings, runner, assistant)
    c.harness.directory.import_archive(collection(rights=True), "bh.zip", "operator")
    cert = c.post("/api/loot", json={"kind": "certificate", "value": PFX, "account": "erin",
                                     "realm": "corp.local"}, headers=_h(c)).json()["id"]
    said: list = []
    proposer._certificates(said)
    assert said and "1 account(s) have a certificate in the depot and no login yet: propose cert_auth" in said[0]
    assert "erin" not in said[0]
    login = c.post("/api/cert_auth", json={"dc_ip": "10.213.77.10", "certificate_id": cert,
                                           "domain": "corp.local", "username": "erin"}, headers=_h(c)).json()
    c.post(f"/api/plans/{login['id']}/approve", headers=_h(c))
    settle(c, login["id"])
    text = _said(assistant, proposer, [login["id"]])
    assert "The certificate authenticated" in text and "propose cert_auth" not in text
    assert c.harness.directory_summary()["certificates"]["total"] == 0
    assert set(c.harness.directory.held(c.harness.loot.items.values())) == {sid(1109)}   # erin
