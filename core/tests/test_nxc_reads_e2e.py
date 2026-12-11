"""The three NetExec reads (nxc_reads) through the stack: what they recover reaches the depot and
nothing else, a hash the runner cannot crack is kept but never picked by a crack plan, a run with no
login sends a null session, and the assistant can ask for one."""

from __future__ import annotations

from pathlib import Path

from turboharness.api import app as _app  # noqa: F401
from turboharness.playbooks.acting_crack import select
from turboharness.tools import nxc_reads

from conftest import FakeRunner
from test_api import PASSPHRASE, call, client, mcp_session, sign_in
from test_mission import settle

PW = "oldws01"
SNTP = "1001:$sntp-ms$" + "a1" * 16 + "$" + "b2" * 48


def _h(c):
    return {"X-Operator-Token": c.token}


def _login(c) -> str:
    return c.post("/api/loot", json={"kind": "password", "value": "LowPriv-P@ss!", "account": "jdoe",
                                     "realm": "corp.example"}, headers=_h(c)).json()["id"]


def _run(c, module, **extra) -> dict:
    made = c.post("/api/nxc_reads", json={"host": "10.213.77.10", "module": module, **extra}, headers=_h(c))
    assert made.status_code == 200, made.text
    plan = made.json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    return c.get(f"/api/plans/{plan['id']}").json()


def test_pre2k_puts_the_password_and_the_ticket_in_the_depot_and_nothing_else_anywhere(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, "pre2k", domain="corp.example", username="jdoe", credential_id=_login(c))
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    res = done["steps"][0]["result"]
    assert res["module"] == "pre2k" and res["secrets_found"] == 2
    assert res["metadata"]["precreated"] == ["OLDWS01$"] and res["metadata"]["tgt_accounts"] == ["oldws01$"]
    assert "-M pre2k" in done["steps"][0]["command"] and "LowPriv-P@ss!" not in done["steps"][0]["command"]
    mine = [i for i in c.harness.loot.items.values() if i.account == "OLDWS01$"]
    assert sorted(i.kind.value for i in mine) == ["password", "ticket"]
    password = next(i for i in mine if i.kind.value == "password")
    assert password.status.value == "untested"          # a default password the tool confirmed, not a login tried
    assert c.harness.loot.reveal([password.id], "t")[0]["value"] == PW
    # in clear, on disk, nowhere: the sealed item is the only place it exists. (The tool names the
    # ticket's file after the account, which here IS the password: the label must not carry it.)
    for path in Path(c.harness.dir).rglob("*"):
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="ignore")
            assert '"oldws01"' not in text and "oldws01.ccache" not in text, path
    assert next(i for i in mine if i.kind.value == "ticket").label == "pre2k.ccache"
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    assert FakeRunner.FAKE_TICKETER_CCACHE_B64 not in evidence + state + str(done)
    assert '"secrets_found": 2' in evidence and PW not in evidence and 'oldws01"' not in state
    art = list(Path(c.harness.dir).rglob("nxc_reads.json"))
    assert art and '"oldws01"' not in art[0].read_text(encoding="utf-8")


def test_a_timeroast_hash_is_kept_for_export_and_never_handed_to_hashcat(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, "timeroast")                     # no login at all: a null session
    assert done["status"] == "done", done.get("note") or done["steps"][0]["result"]
    (req,) = runner.nxc_reads
    assert nxc_reads.render_command(req).endswith("-M timeroast")
    stored = [i for i in c.harness.loot.items.values() if i.kind.value == "hash"]
    (item,) = stored
    assert item.hash_type == "sntp_ms" and item.hashcat_mode is None and item.account == "RID-1001"
    # crack takes every hash that is not cracked yet -- except one the runner's hashcat has no
    # mode for: a plain NT hash beside it is picked, the SNTP-MS one is not
    nt = c.harness.loot.add_manual("hash", "a" * 32, account="someone", realm="corp.example", hash_type="nt")
    crackable, _total = select(c.harness.playbooks)
    assert crackable and all(row.id != item.id for row in crackable)
    assert SNTP not in (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")


def test_webdav_is_metadata_and_a_run_with_no_login_is_a_null_session(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, "webdav", domain="corp.example", username="jdoe", credential_id=_login(c))
    assert done["status"] == "done" and done["steps"][0]["result"]["metadata"]["enabled"] is True
    assert done["steps"][0]["result"]["secrets_found"] == 0
    bare = _run(c, "webdav")
    assert bare["status"] == "done", bare.get("note") or bare["steps"][0]["result"]
    assert bare["steps"][0]["command"].endswith('-u "" -p "" -M webdav')
    assert "username requires a credential_id" in c.post(
        "/api/nxc_reads", json={"host": "10.213.77.10", "module": "webdav", "username": "jdoe"},
        headers=_h(c)).json()["detail"]                # a name with no secret is neither: refused
    assert c.post("/api/nxc_reads", json={"host": "10.213.77.10", "module": "nothing"},
                  headers=_h(c)).status_code == 422
    assert c.post("/api/nxc_reads", json={"host": "ws01.corp.example", "module": "webdav"},
                  headers=_h(c)).status_code == 422          # the runner checks an address, not a name


def test_the_assistant_can_ask(settings, runner):
    with client(settings, runner) as c:
        sign_in(c)
        c.harness.loot.unlock(PASSPHRASE)
        asked = call(c, mcp_session(c), "nxc_reads", {"host": "10.213.77.10", "module": "webdav",
                                                      "domain": "corp.example", "username": "jdoe",
                                                      "credential_id": _login(c)})
        assert asked["plan_id"] and asked["status"] == "pending_approval", asked


def test_the_autologon_password_reaches_the_depot_and_nothing_else(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, "winlogon", local_auth=True, username="administrator", credential_id=_login(c))
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    assert done["steps"][0]["command"].endswith("-M reg-winlogon")
    res = done["steps"][0]["result"]
    assert res["metadata"] == {"auto_logon": "1", "user": "svc_backup", "domain": "CORP",
                               "password_set": True, "error": None} and res["secrets_found"] == 1
    (item,) = [i for i in c.harness.loot.items.values() if i.account == "svc_backup"]
    assert item.kind.value == "password" and item.status.value == "untested"
    assert c.harness.loot.reveal([item.id], "t")[0]["value"] == "Autologon-Pw-1"
    shown = str(done) + (c.harness.dir / "state.json").read_text(encoding="utf-8") \
        + (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    assert "Autologon-Pw-1" not in shown


def test_spooler_and_reach_are_metadata_and_a_module_failure_fails_the_plan(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    loot = _login(c)
    spooler = _run(c, "spooler", local_auth=True, username="administrator", credential_id=loot)
    assert spooler["steps"][0]["result"] == {"module": "spooler", "metadata": {"enabled": True, "error": None},
                                             "secrets_found": 0}
    reach = _run(c, "reach", local_auth=True, username="administrator", credential_id=loot, reach_host="10.213.77.2")
    assert reach["steps"][0]["command"].endswith("-M test_connection -o HOST=10.213.77.2")
    assert reach["steps"][0]["result"]["metadata"] == {"reachable": True, "error": None}
    from turboharness.runner_client import RunnerError

    async def refused(request):     # what the real runner does with a module that printed a failure
        raise RunnerError("nxc reads failed (exit 0): Protocol failed: [Errno 5] access denied")
    runner.run_nxc_reads = refused
    failed = _run(c, "spooler", local_auth=True, username="administrator", credential_id=loot)
    assert failed["status"] == "failed" and "Protocol failed" in failed["steps"][0].get("error", "")
    body = {"host": "10.213.77.10", "module": "reach", "local_auth": True, "username": "administrator",
            "credential_id": loot}
    assert c.post("/api/nxc_reads", json={**body, "reach_host": "ws01"}, headers=_h(c)).status_code == 422
    assert c.post("/api/nxc_reads", json=body, headers=_h(c)).status_code == 422            # nowhere to reach
    assert c.post("/api/nxc_reads", json={"host": "10.213.77.10", "module": "reach",
                                          "reach_host": "10.213.77.2"}, headers=_h(c)).status_code == 422   # no login
