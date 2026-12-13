"""Password spray: the tool module, the lockout GUARD enforced in the runner, and the acting
path end to end (intrusive plan, reveal-in, validated accounts -> depot, evidence hygiene).

The guard tests are the point: an unsafe or unreadable lockout policy must spray NOTHING."""

from __future__ import annotations

import asyncio

import pytest

from fastapi.testclient import TestClient

import turboharness.runner as runner_module
from turboharness.runner import create_runner_app
from turboharness.tools import spray

# importing the API registers the spray acting descriptor (via create_spray)
from turboharness.api import app as _app  # noqa: F401

from test_api import PASSPHRASE, client, sign_in
from test_mission import settle

# The guard under test is the lockout governor as it ships: nothing about the policy is stood in.
pytestmark = pytest.mark.real_lockout


# -- the tool module ---------------------------------------------------------------------------

def test_guard_rule_and_parsers():
    assert spray.safe_to_spray(None)[0] is False      # policy unreadable -> never safe
    assert spray.safe_to_spray(0)[0] is True           # lockout disabled -> safe
    assert spray.safe_to_spray(1)[0] is False          # one bad attempt locks -> unsafe
    assert spray.safe_to_spray(2)[0] is True           # one attempt + one margin -> safe
    assert spray.safe_to_spray(10)[0] is True
    assert spray.parse_pass_pol("Account Lockout Threshold: 5") == 5
    assert spray.parse_pass_pol("Account Lockout Threshold: None") == 0
    assert spray.parse_pass_pol("nothing here") is None
    hits = spray.parse_spray(
        "SMB 10.0.0.1 445 DC [-] corp.example\\alice:pw STATUS_LOGON_FAILURE\n"
        "SMB 10.0.0.1 445 DC [+] corp.example\\bob:pw\n"
        "SMB 10.0.0.1 445 DC [+] corp.example\\DC01$:pw\n"
        "LDAP 10.0.0.1 389 DC [+] corp.example\\carol:pw (Pwn3d!)\n"
    )
    assert hits == ["bob", "carol"]  # alice failed, DC01$ is a machine account


def test_candidate_is_masked_in_argv_and_command():
    req = spray.SprayRequest(domain="corp.example", domain_controller="10.0.0.1",
                             users=["alice", "bob"], password="Spring2026!")
    assert "Spring2026!" not in spray.render_command(req) and "********" in spray.render_command(req)
    assert "--continue-on-success" in spray.build_argv(req, userfile="/tmp/u.txt")
    assert "--pass-pol" in spray.passpol_argv(req) and "Spring2026!" not in " ".join(spray.passpol_argv(req))


# -- the GUARD, enforced in the runner (the safety-critical test) ------------------------------

class _FakeProc:
    def __init__(self, stdout_text: str, stderr_text: str = ""):
        self.returncode = 0
        self._out = stdout_text.encode("utf-8")
        self._err = stderr_text.encode("utf-8")

    async def communicate(self):
        return self._out, self._err

    def kill(self):  # pragma: no cover - timeout path not exercised here
        pass

    async def wait(self):  # pragma: no cover
        return 0


def _runner_with_exec(settings, monkeypatch, passpol_text: str, spray_text: str, *,
                      policy_exit=0, spray_stderr="") -> tuple[TestClient, list]:
    calls: list[list[str]] = []

    async def fake_exec(*argv, **kwargs):
        calls.append(list(argv))
        if "--pass-pol" in argv:
            proc = _FakeProc(passpol_text)
            proc.returncode = policy_exit
            return proc
        return _FakeProc(spray_text, spray_stderr)

    monkeypatch.setattr(runner_module.asyncio, "create_subprocess_exec", fake_exec)
    locked = {"locked": True, "selected": "10.213.77.0/24", "interface": "eth1", "problem": "", "generation": 1}

    async def gate():
        return locked

    async def table():
        return [{"dst": "10.213.77.0/24", "dev": "eth1"}, {"dst": "default", "dev": "eth0"}]

    return TestClient(create_runner_app(settings, gate=gate, routes=table)), calls


BODY = {"domain": "corp.example", "domain_controller": "10.213.77.10",
        "users": ["alice", "bob"], "password": "Spring2026!"}
HIT = "SMB 10.213.77.10 445 DC [+] corp.example\\bob:Spring2026!\n"


def _run(c: TestClient, body=BODY) -> dict:
    with c:
        job_id = c.post("/spray", json=body).json()["id"]
        for _ in range(200):
            state = c.get(f"/jobs/{job_id}").json()
            if state["status"] != "running":
                return state
    raise AssertionError("spray job did not finish")


def test_guard_blocks_spray_when_threshold_is_unsafe(settings, monkeypatch):
    c, calls = _runner_with_exec(settings, monkeypatch, "Account Lockout Threshold: 1", HIT)
    state = _run(c)
    assert state["status"] == "failed"
    assert "lockout guard" in state["stderr"] and "Nothing was sprayed" in state["stderr"]
    # the guard ran the pass-pol read but NEVER the spray itself
    assert any("--pass-pol" in call for call in calls)
    assert not any("--continue-on-success" in call for call in calls)


def test_guard_blocks_spray_when_policy_is_unreadable(settings, monkeypatch):
    c, calls = _runner_with_exec(settings, monkeypatch, "[-] could not bind anonymously", HIT)
    state = _run(c)
    assert state["status"] == "failed" and "could not read" in state["stderr"]
    assert not any("--continue-on-success" in call for call in calls)


@pytest.mark.parametrize(("report", "code"), [
    ("Account Lockout Threshold: None available", 0),
    ("Account Lockout Threshold: 5?", 0),
    ("Account Lockout Threshold: 5000", 0),
    ("Account Lockout Threshold:\n5", 0),
    ("Account Lockout Threshold: 5\nAccount Lockout Threshold: 1", 0),
    ("Account Lockout Threshold: unknown\nAccount Lockout Threshold: 5", 0),
    ("Account Lockout Threshold: 5", 1),
])
def test_failed_or_ambiguous_policy_never_sends_a_credential(settings, monkeypatch, report, code):
    client, calls = _runner_with_exec(settings, monkeypatch, report, "", policy_exit=code)
    result = _run(client)
    assert result["status"] == "failed" and "Nothing was sprayed" in result["stderr"]
    assert len(calls) == 1 and "--pass-pol" in calls[0]
    assert BODY["password"] not in repr((calls, result))


def test_guard_allows_spray_when_threshold_is_safe(settings, monkeypatch):
    c, calls = _runner_with_exec(settings, monkeypatch, "Account Lockout Threshold: 5", HIT)
    state = _run(c)
    assert state["status"] == "done" and state["valid"] == ["bob"]
    # both the guard read AND the spray ran, in that order
    assert any("--pass-pol" in call for call in calls)
    assert any("--continue-on-success" in call for call in calls)
    assert "Spring2026!" not in state["argv"]  # the job never stores the candidate


@pytest.mark.parametrize("credential", [
    {"password": "private-spray-candidate"},
    {"nt_hash": "a1" * 16, "lm_hash": "b2" * 16},
])
def test_runner_redacts_credential_before_truncating_stderr(settings, monkeypatch, credential):
    forms = list(credential.values())
    if "nt_hash" in credential:
        forms += [value.upper() for value in credential.values()]
    diagnostic = " ".join(forms) + "x" * 3988
    client, _ = _runner_with_exec(settings, monkeypatch, "Account Lockout Threshold: 5", HIT,
                                  spray_stderr=diagnostic)
    body = {k: v for k, v in BODY.items() if k != "password"}
    result = _run(client, {**body, **credential})
    assert result["status"] == "done"
    expected = diagnostic
    for value in forms:
        expected = expected.replace(value, "********")
    assert result["stderr"] == expected[-4000:]


# -- the acting path end to end ----------------------------------------------------------------

def _add_password(c, value="Spr@y-Candidate!") -> str:
    return c.post("/api/loot", json={"kind": "password", "value": value, "account": "svc_reuse",
                                     "realm": "corp.example"}, headers={"X-Operator-Token": c.token}).json()["id"]


def test_spray_is_intrusive_stores_validated_accounts(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    h = {"X-Operator-Token": c.token}
    c.harness.loot.unlock(PASSPHRASE)
    cid = _add_password(c)

    plan = c.post("/api/spray", json={"domain_controller_ip": "10.213.77.10", "domain": "corp.example",
                                      "users": ["svc_web", "svc_sql"], "credential_id": cid}, headers=h)
    assert plan.status_code == 200, plan.text
    plan = plan.json()
    assert plan["kind"] == "spray" and plan["action_class"] == "intrusive"
    assert plan["targets"] == ["10.213.77.10/32"] and plan["status"] == "pending_approval"

    c.post(f"/api/plans/{plan['id']}/approve", headers=h)
    settle(c, plan["id"])
    done = c.get(f"/api/plans/{plan['id']}").json()
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    assert done["steps"][0]["result"] == {"valid": 1, "accounts": ["svc_web"]}

    sent = runner.sprays[0]
    assert sent.domain_controller == "10.213.77.10" and sent.password == "Spr@y-Candidate!"
    # the account that authenticated is stored as a working credential, reusing the candidate value
    items = [i for i in c.harness.loot.items.values() if i.account.lower() == "svc_web"]
    assert len(items) == 1 and items[0].kind.value == "password"
    assert c.harness.loot.reveal([items[0].id], "test")[0]["value"] == "Spr@y-Candidate!"
    # what the spray proved is on the item: it is a working login, and it worked on the DC over SMB.
    # (Before it was, the item stayed "untested" with no works_on: no held account, no login counted.)
    assert items[0].status.value == "valid"
    assert [(w.asset, w.service) for w in items[0].works_on] == [("10.213.77.10", "smb")]


def test_spray_never_writes_the_candidate_to_evidence(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    h = {"X-Operator-Token": c.token}
    c.harness.loot.unlock(PASSPHRASE)
    cid = _add_password(c, value="C@ndidate-Secret-99")
    plan = c.post("/api/spray", json={"domain_controller_ip": "10.213.77.10", "domain": "corp.example",
                                      "users": ["svc_web"], "credential_id": cid}, headers=h).json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=h)
    settle(c, plan["id"])

    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    assert "C@ndidate-Secret-99" not in evidence and "C@ndidate-Secret-99" not in state
    assert "svc_web" in evidence  # the validated account name is metadata, recorded
    step = c.get(f"/api/plans/{plan['id']}").json()["steps"][0]
    assert step["acting"]["credential_id"] == cid and "password" not in step["acting"]
    assert "********" in step["command"] and "C@ndidate-Secret-99" not in step["command"]
