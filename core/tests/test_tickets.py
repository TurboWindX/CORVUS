"""Pass-the-ticket (The Hacker Recipes ad/movement/kerberos/pass-the/ptt): a Kerberos ticket the
depot holds is a login.

What is proven here: the plumbing. A plan names the ticket's depot item; the engine reveals the
cache when the plan runs and hands it to the request; the runner writes it into the job's workspace
as `krb5ccache`, every tool the job starts finds it through `KRB5CCNAME`, and it is shredded with
the workspace. The ticket is in no plan, log or artifact, also on the failure path.

What is NOT proven here, or anywhere yet: the Kerberos login itself. No domain controller was
available. What was read off a real KDC (a throwaway MIT one) is in tools/tickets.py: the cache is
honoured through `KRB5CCNAME`, and `-dc-ip` is what reaches the KDC without DNS. impacket's
exchanges did not succeed against that KDC, and whether that is the MIT KDC or impacket is unknown.
"""

from __future__ import annotations

import base64
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# importing the API makes every acting tool available
from turboharness.api import app as _app  # noqa: F401
import turboharness.runner as runner_module
from turboharness.runner import create_runner_app
from turboharness.runner_client import RunnerError
from turboharness.tools import remote_exec, tickets

from test_api import PASSPHRASE, call, client, mcp_session, sign_in
from test_mission import settle

HOST, DC = "10.213.77.20", "10.213.77.10"
# A credential cache's shape: version 05 04, then bytes. Not a ticket: no KDC signed it.
TICKET = base64.b64encode(b"\x05\x04" + bytes(range(256)) * 3).decode("ascii")


def _h(c):
    return {"X-Operator-Token": c.token}


def _ready(c) -> str:
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    return c.post("/api/loot", json={"kind": "ticket", "value": TICKET, "account": "administrator",
                                     "realm": "corp.example", "label": "service ticket cifs/ws01"},
                  headers=_h(c)).json()["id"]


def _body(c, **more) -> dict:
    return {"host": HOST, "username": "administrator", "domain": "corp.example", "method": "psexec",
            "command": "whoami", "dc_ip": DC, "hostname": "ws01.corp.example", **more}


def _run(c, body) -> dict:
    created = c.post("/api/remote_exec", json=body, headers=_h(c))
    assert created.status_code == 200, created.text
    plan = created.json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    return c.get("/api/plans/" + plan["id"]).json()


def _everywhere(c, done: dict) -> str:
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    return evidence + state + str(done)


# -- the cache itself ------------------------------------------------------------------------------

def test_a_cache_is_checked_before_anything_is_built_on_it():
    assert tickets.ccache_bytes(tickets.STAND_IN).startswith(b"\x05\x04")
    for bad in ("", "not base64!!", base64.b64encode(b"kerberos").decode(), "bm90LWEtY2FjaGU",
                base64.b64encode(b"\x05\x03" + b"x" * 20).decode()):
        with pytest.raises(ValueError, match="ccache_b64"):
            tickets.ccache_bytes(bad)
    with pytest.raises(ValueError, match="larger than"):
        tickets.ccache_bytes(base64.b64encode(b"\x05\x04" + bytes(tickets.MAX_CCACHE)).decode())
    assert "turboharness-stand-in" in base64.b64decode(tickets.STAND_IN).decode("latin-1")
    for bad in ("10.213.77.20", "10", "ws01", "ws01..corp.example", "ws01 corp.example", "-x.corp.example",
                "ws01.corp.example,10.0.0.1", "ws01.corp.local/x"):
        with pytest.raises(ValueError, match="hostname"):
            tickets.check_fqdn(bad)
    assert tickets.check_fqdn(" WS01.Corp.Example.\n") == "ws01.corp.example"  # as the directory holds it: cleaned


# -- as a plan ------------------------------------------------------------------------------------

def test_a_ticket_logs_in_without_ever_being_written_anywhere(settings, runner):
    c = client(settings, runner)
    ticket = _ready(c)
    plan = c.post("/api/remote_exec", json=_body(c, ticket_id=ticket), headers=_h(c)).json()
    assert plan["status"] == "pending_approval" and plan["kind"] == "remote_exec" and plan["action_class"] == "intrusive"
    assert plan["steps"][0]["command"] == (
        "/opt/impacket/bin/python /opt/impacket/bin/psexec.py corp.example/administrator@ws01.corp.example "
        f"-k -no-pass -target-ip {HOST} -dc-ip {DC} -- whoami")
    assert plan["steps"][0]["acting"]["ticket_id"] == ticket and plan["steps"][0]["acting"]["credential_id"] is None
    assert TICKET not in str(plan) and runner.remote_execs == []

    done = _run(c, _body(c, ticket_id=ticket))
    assert done["status"] == "done", done["steps"][0].get("error")
    request = runner.remote_execs[-1]
    assert request.use_ccache and request.ccache_b64 == TICKET and request.password is None
    assert request.dc_ip == DC and request.hostname == "ws01.corp.example" and request.host == HOST
    assert TICKET not in _everywhere(c, done)
    assert "loot_read" in [record["kind"] for record in c.harness.evidence.read()]


def test_a_ticket_login_needs_the_kdc_address_and_the_hosts_name(settings, runner):
    c = client(settings, runner)
    ticket = _ready(c)
    for drop, said in (("dc_ip", "dc_ip"), ("hostname", "hostname")):
        refused = c.post("/api/remote_exec", json={k: v for k, v in _body(c, ticket_id=ticket).items() if k != drop},
                         headers=_h(c))
        assert refused.status_code == 422 and said in refused.json()["detail"]
    by_name = c.post("/api/remote_exec", json=_body(c, ticket_id=ticket, dc_ip="dc01.corp.example"), headers=_h(c))
    assert by_name.status_code == 422 and "IP address" in by_name.json()["detail"]
    # only the examples that can be reached by address while the ticket names the host
    for method in ("atexec", "dcomexec", "nxc_smb"):
        refused = c.post("/api/remote_exec", json=_body(c, ticket_id=ticket, method=method), headers=_h(c))
        assert refused.status_code == 422 and "Kerberos ticket logs in with" in refused.json()["detail"]
    both = c.post("/api/remote_exec", json=_body(c, ticket_id=ticket, credential_id=ticket), headers=_h(c))
    assert both.status_code == 422 and "exactly one of" in both.json()["detail"]


def test_the_item_named_must_be_a_ticket_and_a_ticket_is_not_a_login(settings, runner):
    c = client(settings, runner)
    ticket = _ready(c)
    password = c.post("/api/loot", json={"kind": "password", "value": "Admin-P@ss-1", "account": "jdoe",
                                         "realm": "corp.example"}, headers=_h(c)).json()["id"]
    as_ticket = c.post("/api/remote_exec", json=_body(c, ticket_id=password), headers=_h(c))
    assert as_ticket.status_code == 422 and f"cannot use depot item {password} (a password)" in as_ticket.json()["detail"]
    as_login = c.post("/api/remote_exec", json=_body(c, credential_id=ticket), headers=_h(c))
    assert as_login.status_code == 422 and f"cannot use depot item {ticket} (a ticket)" in as_login.json()["detail"]
    assert runner.remote_execs == []


def test_an_item_filed_as_a_ticket_that_is_no_cache_fails_at_run_time_and_never_leaks(settings, runner):
    """The depot takes what an operator files as a ticket, and nothing is revealed to create a plan
    (the creation-time check runs on a stand-in). So the plan is created, and when it runs the
    revealed value is checked before anything starts: the plan fails with the reason, the runner is
    never called, and the value is in nothing that was written."""
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    filed = c.post("/api/loot", json={"kind": "ticket", "value": "RkFLRS1USUNLRVQtQ0NBQ0hF", "account": "administrator"},
                   headers=_h(c))
    assert filed.status_code == 200
    done = _run(c, _body(c, ticket_id=filed.json()["id"]))
    assert done["status"] == "failed" and "not a Kerberos credential cache" in done["steps"][0]["error"]
    assert runner.remote_execs == [] and "FAKE-TICKET" not in _everywhere(c, done)


def test_a_failed_run_leaks_no_ticket(settings, runner):
    """A tool can echo what it was given. The failure the plan records stars the ticket out."""
    c = client(settings, runner)
    ticket = _ready(c)

    async def echoing(request):
        raise RunnerError(f"remote exec failed (exit 1): [-] cache {request.ccache_b64} KRB_AP_ERR_MODIFIED")

    runner.run_remote_exec = echoing
    done = _run(c, _body(c, ticket_id=ticket))
    assert done["status"] == "failed" and "KRB_AP_ERR_MODIFIED" in done["steps"][0]["error"]
    assert "********" in done["steps"][0]["error"] and TICKET not in _everywhere(c, done)


def test_the_assistant_names_the_ticket_and_reads_the_tradecraft(settings, runner):
    with client(settings, runner) as c:  # one event loop for the assistant's session
        ticket = _ready(c)
        session = mcp_session(c)
        asked = call(c, session, "remote_exec", {
            "host": HOST, "username": "administrator", "method": "psexec", "command": "whoami",
            "domain": "corp.example", "ticket_id": ticket, "dc_ip": DC, "hostname": "ws01.corp.example"})
        assert asked["plan_id"] and asked["status"] == "pending_approval"
        assert "-k -no-pass" in asked["steps"][0]["command"] and TICKET not in str(asked)
        refused = call(c, session, "remote_exec", {
            "host": HOST, "username": "administrator", "method": "psexec", "command": "whoami",
            "ticket_id": ticket, "credential_id": ticket})
        assert "exactly one of" in refused["error"]
        entry = call(c, session, "playbook", {"id": "remote_exec"})
        assert "ticket" in entry["tradecraft"]["when"] and any("NOT proven" in line for line in entry["tradecraft"]["selection"])


# -- in the runner ---------------------------------------------------------------------------------

class _Proc:
    def __init__(self, stdout: str):
        self.returncode = 0
        self._out = stdout.encode("utf-8")

    async def communicate(self):
        return self._out, b""


def _runner(settings, monkeypatch):
    """The runner app with the tool replaced by a double that reports what it was handed."""
    spawns: list[dict] = []

    async def fake_exec(*argv, **kwargs):
        workdir = Path(kwargs["cwd"])
        cache = workdir / "krb5ccache"
        spawns.append({
            "argv": list(argv), "cwd": str(workdir), "ccache_env": kwargs["env"].get("KRB5CCNAME"),
            "cache_bytes": cache.read_bytes() if cache.is_file() else None,
            "cache_mode": oct(cache.stat().st_mode & 0o777) if cache.is_file() else None,
            "home": kwargs["env"]["HOME"],
        })
        return _Proc("corp.example/administrator@ws01.corp.example> whoami\nnt authority\\\\system\n\n")

    monkeypatch.setattr(runner_module.asyncio, "create_subprocess_exec", fake_exec)

    async def gate():
        return {"locked": True, "selected": "10.213.77.0/24", "interface": "eth1", "problem": "", "generation": 1}

    async def table():
        return [{"dst": "10.213.77.0/24", "dev": "eth1"}]

    return TestClient(create_runner_app(settings, gate=gate, routes=table)), spawns


def _request(**more) -> dict:
    base = dict(method="psexec", host=HOST, username="administrator", domain="corp.example", command="whoami",
                use_ccache=True, ccache_b64=TICKET, dc_ip=DC, hostname="ws01.corp.example")
    base.update(more)
    return remote_exec.RemoteExecRequest(**base).model_dump(mode="json")


def _finish(c, body):
    with c:
        created = c.post("/remote_exec", json=body)
        assert created.status_code == 200, created.text
        for _ in range(200):
            state = c.get(f"/jobs/{created.json()['id']}").json()
            if state["status"] != "running":
                return state
    raise AssertionError("the job did not end")


def test_the_ticket_lands_in_the_workspace_and_the_tool_finds_it_through_krb5ccname(settings, monkeypatch):
    c, spawns = _runner(settings, monkeypatch)
    state = _finish(c, _request())
    assert state["status"] == "done", state.get("stderr")
    (spawn,) = spawns
    assert spawn["ccache_env"] == str(Path(spawn["cwd"]) / "krb5ccache")   # what the tool reads
    assert spawn["cache_bytes"] == base64.b64decode(TICKET)                 # and it is the ticket, whole
    if sys.platform != "win32":  # Windows does not keep a file mode
        assert spawn["cache_mode"] == "0o600"
    assert spawn["home"].startswith(spawn["cwd"])
    assert TICKET not in str(state) and TICKET not in " ".join(state["argv"])  # never on the command line or the job
    assert not Path(spawn["cwd"]).exists()                                   # shredded with the workspace


def test_a_job_without_a_ticket_has_no_krb5ccname(settings, monkeypatch):
    c, spawns = _runner(settings, monkeypatch)
    state = _finish(c, _request(use_ccache=False, ccache_b64=None, dc_ip=None, hostname=None, password="P@ss-1"))
    assert state["status"] == "done", state.get("stderr")
    (spawn,) = spawns
    assert spawn["ccache_env"] is None and spawn["cache_bytes"] is None


def test_a_ticket_that_is_no_cache_is_refused_before_any_job_exists(settings, monkeypatch):
    c, spawns = _runner(settings, monkeypatch)
    with c:
        refused = c.post("/remote_exec", json={**_request(), "ccache_b64": base64.b64encode(b"nope").decode()})
        malformed = c.post("/remote_exec", json={**_request(), "ccache_b64": "not base64!!"})
    assert refused.status_code == 422 and "not a Kerberos credential cache" in refused.text
    assert malformed.status_code == 422 and "base64" in malformed.text
    assert "bm9wZQ" not in refused.text and "not base64" not in malformed.text  # the refused value is not echoed
    assert spawns == []


def test_with_a_kerberos_login_the_domain_controller_is_checked_too(settings, monkeypatch):
    """The job talks to the KDC: it is a target of the plan, and the scope and the egress lock
    are checked against it like against the host."""
    c, _ = _runner(settings, monkeypatch)
    # sent raw: the model would refuse the first before it was sent, and the runner refuses it again
    with c:
        refused = c.post("/remote_exec", json={**_request(), "dc_ip": "dc01"})
        away = c.post("/remote_exec", json={**_request(), "dc_ip": "10.9.9.9"})
    assert refused.status_code == 422 and "IP address" in refused.text
    assert away.status_code in (403, 409), away.text  # outside the engagement's networks
