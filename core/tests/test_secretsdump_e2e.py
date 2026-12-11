"""secretsdump end to end: the intrusive dump runs like a scan once approved; every record the
runner reports reaches the depot with the type, tags and RID the parser gave it, and NOTHING else
reaches anywhere; the plan, the evidence log and the artifact carry counts and account names only.
"""

from __future__ import annotations

import json
from pathlib import Path

import base64

# importing the API makes every acting tool available
from turboharness.api import app as _app  # noqa: F401
from turboharness.runner_client import RunnerError

from conftest import FakeRunner
from test_api import PASSPHRASE, client, sign_in
from test_mission import settle

LOGIN = "Admin-P@ss-1"
SECRETS = (FakeRunner.FAKE_SECRETS_NT, FakeRunner.FAKE_SECRETS_DCC2, FakeRunner.FAKE_SECRETS_DPAPI,
           FakeRunner.FAKE_SECRETS_PW)
TICKET = base64.b64encode(b"\x05\x04" + bytes(range(256))).decode("ascii")  # a cache's shape, not a ticket


def _h(c):
    return {"X-Operator-Token": c.token}


def _login(c) -> str:
    return c.post("/api/loot", json={"kind": "password", "value": LOGIN, "account": "jdoe",
                                     "realm": "corp.example"}, headers=_h(c)).json()["id"]


def _body(c, **extra) -> dict:
    return {"host": "10.213.77.20", "domain": "corp.example", "username": "jdoe",
            "credential_id": _login(c), **extra}


def _run(c, body) -> dict:
    created = c.post("/api/secretsdump", json=body, headers=_h(c))
    assert created.status_code == 200, created.text
    plan = created.json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    return c.get(f"/api/plans/{plan['id']}").json()


def _stored(c, done: dict) -> str:
    """Every place a secret must not be: the plan store, the evidence log, the API's answer."""
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    return evidence + state + str(done)


def _item(c, kind: str, value: str):
    return next(i for i in c.harness.loot.items.values()
                if i.kind.value == kind and c.harness.loot.reveal([i.id], "t")[0]["value"] == value)


def _artifact(c, plan: dict) -> dict:
    found = list((c.harness.dir / "raw" / plan["id"]).glob("secretsdump.json"))
    assert len(found) == 1
    return json.loads(found[0].read_text(encoding="utf-8"))


def test_secretsdump_is_intrusive_and_runs_like_a_scan(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    created = c.post("/api/secretsdump", json=_body(c), headers=_h(c))
    assert created.status_code == 200, created.text
    plan = created.json()
    assert plan["kind"] == "secretsdump" and plan["action_class"] == "intrusive"
    assert plan["targets"] == ["10.213.77.20/32"] and plan["status"] == "pending_approval"
    command = plan["steps"][0]["command"]
    assert command == ("nxc smb 10.213.77.20 -u jdoe -p ******** -d corp.example "
                       "--sam regdump --lsa regdump")
    assert "password" not in plan["steps"][0]["acting"] and LOGIN not in str(plan)
    assert runner.secretsdumps == []  # nothing ran before approval


def test_every_record_reaches_the_depot_with_its_type_tags_and_rid(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _body(c, method="secdump"))
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    request = runner.secretsdumps[-1]
    assert request.password == LOGIN and request.method.value == "secdump"  # revealed at run time
    result = done["steps"][0]["result"]
    assert result["counts"] == {"hash/nt": 1, "hash/dcc2": 1, "key/dpapi": 1, "password": 1}
    assert result["records_found"] == 4 and result["added"] == 4 and result["warnings"] == 0
    assert result["accounts"] == sorted(["WS01$", "jdoe", "WS01\\DefaultPassword"])
    assert result["backend"] == "nxc" and result["method"] == "secdump"

    nt = _item(c, "hash", FakeRunner.FAKE_SECRETS_NT)       # the machine account, out of the SAM
    assert nt.account == "WS01$" and nt.hash_type == "nt" and nt.hashcat_mode == 1000
    assert nt.tags == ["machine"] and nt.meta == {"rid": "1001", "dump": "sam"}
    cached = _item(c, "hash", FakeRunner.FAKE_SECRETS_DCC2)  # a cached domain logon
    assert cached.hash_type == "dcc2" and cached.hashcat_mode == 2100 and cached.realm == "corp.example"
    key = _item(c, "key", FakeRunner.FAKE_SECRETS_DPAPI)
    assert key.label == "dpapi_machinekey" and key.hash_type == "dpapi"
    password = _item(c, "password", FakeRunner.FAKE_SECRETS_PW)
    assert password.label == "LSA secret DefaultPassword"
    for item in (nt, cached, key, password):
        assert item.found_on == ["10.213.77.20"]
        assert item.sources[-1].tool == "netexec" and item.sources[-1].origin == f"secretsdump:{done['id']}"


def test_secretsdump_leaks_no_secret_anywhere(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, _body(c))
    assert done["status"] == "done"
    stored = _stored(c, done)
    for secret in (*SECRETS, LOGIN):
        assert secret not in stored
    artifact = _artifact(c, done)
    assert artifact["counts"] == {"hash/nt": 1, "hash/dcc2": 1, "key/dpapi": 1, "password": 1}
    assert artifact["accounts"] == sorted(["WS01$", "jdoe", "WS01\\DefaultPassword"])
    assert "records" not in artifact


def test_the_impacket_backend_pins_the_address_and_is_named_in_the_depot(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    created = c.post("/api/secretsdump", json=_body(c, backend="impacket"), headers=_h(c)).json()
    assert created["steps"][0]["command"] == (
        "/opt/impacket/bin/python /opt/impacket/bin/secretsdump.py -target-ip 10.213.77.20 "
        "corp.example/jdoe:********@10.213.77.20")
    c.post(f"/api/plans/{created['id']}/approve", headers=_h(c))
    settle(c, created["id"])
    done = c.get(f"/api/plans/{created['id']}").json()
    assert done["status"] == "done", done.get("note")
    assert done["steps"][0]["result"]["backend"] == "impacket"
    assert _item(c, "hash", FakeRunner.FAKE_SECRETS_NT).sources[-1].tool == "secretsdump.py"
    for secret in (*SECRETS, LOGIN):
        assert secret not in _stored(c, done)


def test_a_partial_failure_is_said_and_what_was_recovered_is_kept(settings, runner):
    """The usual case on a domain controller: the SAM and the LSA are dumped, then NTDS fails."""
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    original = runner.run_secretsdump

    async def partial(request):
        result = await original(request)
        return {**result, "warnings": ["Something went wrong with the DRSUAPI approach. Try again with -use-vss"]}

    runner.run_secretsdump = partial
    done = _run(c, _body(c, backend="impacket"))
    assert done["status"] == "done"
    assert "WARNING: part of the dump failed: Something went wrong with the DRSUAPI approach" in done["note"]
    assert done["steps"][0]["result"]["warnings"] == 1
    assert c.harness.loot.reveal([_item(c, "hash", FakeRunner.FAKE_SECRETS_NT).id], "t")[0]["value"]


def test_a_secret_of_the_wrong_kind_is_refused_at_creation(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    ticket = c.post("/api/loot", json={"kind": "ticket", "value": "RkFLRS1USUNLRVQtQ0NBQ0hF"},
                    headers=_h(c)).json()["id"]
    refused = c.post("/api/secretsdump", json={**_body(c), "credential_id": ticket}, headers=_h(c))
    assert refused.status_code == 422 and "secretsdump cannot use depot item" in refused.json()["detail"]
    local = c.post("/api/secretsdump", json=_body(c, domain=None, local_auth=True, backend="impacket"),
                   headers=_h(c))
    assert local.status_code == 422 and "needs a domain" in local.json()["detail"]


def test_a_failed_dump_leaks_no_login(settings, runner):
    """The runner hands back the tool's stderr inside its error, and tools echo the login they were
    given. The failure the plan records must not carry it."""
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)

    async def echoing(request):
        raise RunnerError(f"secretsdump failed (exit 1): [-] corp.example\\jdoe:{request.password} STATUS_LOGON_FAILURE")

    runner.run_secretsdump = echoing
    done = _run(c, _body(c))
    assert done["status"] == "failed"
    assert "STATUS_LOGON_FAILURE" in done["steps"][0]["error"] and "********" in done["steps"][0]["error"]
    assert LOGIN not in _stored(c, done)


def test_nothing_dumped_is_not_a_clean_success(settings, runner):
    """Zero records with no error is a parser that read nothing, not a host with no accounts."""
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)

    async def nothing(request):
        raise RunnerError("secretsdump failed (exit 0): the tool printed no record the parsers read (dumps seen: sam)")

    runner.run_secretsdump = nothing
    done = _run(c, _body(c))
    assert done["status"] == "failed" and "no record the parsers read" in done["steps"][0]["error"]
    assert all(i.kind.value != "hash" or i.hash_type != "dcc2" for i in c.harness.loot.items.values())
    assert Path(c.harness.dir / "raw" / done["id"] / "secretsdump.json").exists() is False


def test_a_ticket_dumps_the_host_and_never_rides_the_plan(settings, runner):
    """Pass-the-ticket: the plan names the depot ticket, the engine reveals the cache at run time,
    and the runner job gets it in its request and nowhere else. Not proven here: the Kerberos login
    itself (no domain controller was available; tools/tickets.py)."""
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    ticket = c.post("/api/loot", json={"kind": "ticket", "value": TICKET, "account": "administrator",
                                       "realm": "corp.example"}, headers=_h(c)).json()["id"]
    body = {"host": "10.213.77.20", "domain": "corp.example", "username": "administrator", "backend": "impacket",
            "ticket_id": ticket, "dc_ip": "10.213.77.10", "hostname": "ws01.corp.example"}
    created = c.post("/api/secretsdump", json=body, headers=_h(c))
    assert created.status_code == 200, created.text
    plan = created.json()
    assert plan["steps"][0]["command"] == (
        "/opt/impacket/bin/python /opt/impacket/bin/secretsdump.py -target-ip 10.213.77.20 -k -no-pass "
        "-dc-ip 10.213.77.10 corp.example/administrator@ws01.corp.example")
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    done = c.get(f"/api/plans/{plan['id']}").json()
    assert done["status"] == "done", done["steps"][0].get("error")
    request = runner.secretsdumps[-1]
    assert request.use_ccache and request.ccache_b64 == TICKET and request.password is None
    assert TICKET not in _stored(c, done)
    refused = c.post("/api/secretsdump", json={**body, "backend": "nxc"}, headers=_h(c))
    assert refused.status_code == 422 and "ticket logs in with backend=impacket" in refused.json()["detail"]
    no_dc = c.post("/api/secretsdump", json={k: v for k, v in body.items() if k != "dc_ip"}, headers=_h(c))
    assert no_dc.status_code == 422 and "needs dc_ip" in no_dc.json()["detail"]
