"""The lockout governor: a count of logins sent, per account, that every job is held to.

Everything here runs against stand-ins: a fake child process in place of every tool, a clock the
test sets, and a ledger file in a temporary folder. No domain controller is contacted. What a
real one does with each kind of failed login is not settled by these tests (see lockout.py).

The tests are marked `real_lockout`: the governor runs as it ships, with nothing about the
policy stood in (see conftest.roomy_lockout for what the other tests get).
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import turboharness.runner as runner_module
from turboharness import lockout, lockout_read
from turboharness.engagements import dump_scope_yaml
from turboharness.playbooks.acting_plugin import PluginRequest
from turboharness.policy.scope import ActionClass, LockoutConfig, load_scope
from turboharness.runner import create_runner_app
from turboharness.runner_client import RunnerError
from turboharness.settings import Settings
from turboharness.tools import web

pytestmark = pytest.mark.real_lockout

DC = "10.213.77.10"
SECRET = "Spring2026!-candidate"
ALICE, BOB = lockout.Account("domain:corp.example", "alice"), lockout.Account("domain:corp.example", "bob")
POLICY_3 = "SMB 10.213.77.10 445 DC Account Lockout Threshold: 3\nSMB 10.213.77.10 445 DC Reset Account Lockout Counter: 30 minutes\n"
MISS = "SMB 10.213.77.10 445 DC [-] corp.example\\alice:x STATUS_LOGON_FAILURE\n"
SPRAY = {"domain": "corp.example", "domain_controller": DC, "users": ["alice", "bob"], "password": SECRET}
DECLARED = """
lockout:
  domains:
    corp.example: {threshold: 5, window_minutes: 30, netbios: CORP}
  local_accounts: {threshold: 5, window_minutes: 30}
"""


# -- stand-ins -----------------------------------------------------------------------------------

class _Proc:
    def __init__(self, out: str = "", code: int = 0, err: str = "", hold=None):
        self.returncode, self._out, self._err, self._hold = code, out, err, hold

    async def communicate(self, data=None):
        if self._hold is not None:
            await self._hold()
        return self._out.encode("utf-8"), self._err.encode("utf-8")

    def kill(self):  # pragma: no cover
        pass

    async def wait(self):
        return self.returncode


class Clock:
    def __init__(self, now: float = 1_800_000_000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now


def _spray_only(argv) -> str:
    return POLICY_3 if "--pass-pol" in argv else MISS


def _runner(settings, monkeypatch, path: Path, answer=_spray_only, *, clock=None, seeded=True):
    """A runner app over the ledger at `path`, whose every child process is `answer(argv)`:
    a string (stdout), or a _Proc. Returns (client, calls): each call is its argument list."""
    calls: list[list[str]] = []

    async def fake_exec(*argv, **kwargs):
        calls.append([str(a) for a in argv])
        reply = answer(list(argv))
        return reply if isinstance(reply, _Proc) else _Proc(reply)

    def open_governor(_settings):
        governor = lockout.Governor(path, clock or Clock())
        if seeded:
            governor.ledger.seed([], complete=True)
        return governor

    monkeypatch.setattr(runner_module.asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(runner_module, "open_governor", open_governor)
    locked = {"locked": True, "selected": "10.213.77.0/24", "interface": "eth1", "problem": "", "generation": 1}

    async def gate():
        return locked

    async def table():
        return [{"dst": "10.213.77.0/24", "dev": "eth1"}, {"dst": "default", "dev": "eth0"}]

    return TestClient(create_runner_app(settings, gate=gate, routes=table)), calls


def _wait(c: TestClient, job_id: str) -> dict:
    for _ in range(2000):
        state = c.get(f"/jobs/{job_id}").json()
        if state["status"] != "running":
            return state
    raise AssertionError("the job did not finish")


def _job(c: TestClient, path: str, body: dict) -> dict:
    reply = c.post(path, json=body)
    assert reply.status_code == 200, reply.text
    return _wait(c, reply.json()["id"])


def _declare(settings, text: str = DECLARED) -> None:
    scope = settings.engagement_dir / "scope.yaml"
    scope.write_text(scope.read_text(encoding="utf-8") + text, encoding="utf-8")


def _count(path: Path, account: lockout.Account, clock=None, window_s: int = 1800) -> int:
    ledger = lockout.Ledger(path, clock or Clock())
    try:
        return ledger.standing(account, window_s)[0]
    finally:
        ledger.close()


def _sprayed(calls) -> list[list[str]]:
    return [call for call in calls if "--continue-on-success" in call]


# -- 1. the count is kept across jobs --------------------------------------------------------------

def test_the_third_spray_in_a_window_skips_accounts_that_stand_at_two(settings, monkeypatch, roomy_lockout):
    c, calls = _runner(settings, monkeypatch, roomy_lockout)
    with c:
        first = _job(c, "/spray", SPRAY)
        second = _job(c, "/spray", {**SPRAY, "password": SECRET + "2"})
        third = _job(c, "/spray", {**SPRAY, "password": SECRET + "3"})
    assert [len(s["lockout"]["sent"]) for s in (first, second, third)] == [2, 2, 0]
    assert len(_sprayed(calls)) == 2, "the third job must not start the spray at all"
    # nothing was tried, and the job says so: done, with every account named and why
    assert third["status"] == "done" and third["valid"] == []
    assert {skip["name"] for skip in third["lockout"]["skipped"]} == {"alice", "bob"}
    assert all("2 of 3" in skip["why"] and skip["free_at"] for skip in third["lockout"]["skipped"])
    assert third["lockout"]["limits"]["domain:corp.example"] == {"threshold": 3, "window_s": 1800, "source": "read"}
    assert _count(roomy_lockout, ALICE) == 2


def test_an_account_with_room_is_sprayed_while_its_neighbour_is_skipped(settings, monkeypatch, roomy_lockout):
    users: list[str] = []

    def answer(argv):
        if "--pass-pol" in argv:
            return POLICY_3
        users.append(Path(argv[argv.index("-u") + 1]).read_text(encoding="utf-8"))
        return MISS

    c, _ = _runner(settings, monkeypatch, roomy_lockout, answer)
    with c:
        _job(c, "/spray", {**SPRAY, "users": ["alice"]})
        _job(c, "/spray", {**SPRAY, "users": ["alice"], "password": SECRET + "2"})
        third = _job(c, "/spray", {**SPRAY, "password": SECRET + "3"})
    assert users[-1].split() == ["bob"], "only the account with room is in the file the tool reads"
    assert third["lockout"]["sent"] == [["domain:corp.example", "bob"]]
    assert [skip["name"] for skip in third["lockout"]["skipped"]] == ["alice"]


# -- 2. one domain, one queue ----------------------------------------------------------------------

def test_two_jobs_on_one_domain_take_turns(settings, monkeypatch, roomy_lockout):
    settings = settings.model_copy(update={"max_parallel_jobs": 4})
    order: list[str] = []

    def answer(argv):
        if "--pass-pol" in argv:
            return POLICY_3

        async def hold():
            order.append("start")
            await asyncio.sleep(0.05)
            order.append("end")

        return _Proc(MISS, hold=hold)

    c, _ = _runner(settings, monkeypatch, roomy_lockout, answer)
    with c:
        a = c.post("/spray", json={**SPRAY, "users": ["alice"]}).json()["id"]
        b = c.post("/spray", json={**SPRAY, "users": ["bob"]}).json()["id"]
        _wait(c, a), _wait(c, b)
    assert order == ["start", "end", "start", "end"], "the second job began while the first was still sending"


def test_a_job_cancelled_while_it_waits_its_turn_sends_nothing(settings, monkeypatch, roomy_lockout):
    settings = settings.model_copy(update={"max_parallel_jobs": 4})
    release = asyncio.Event()

    def answer(argv):
        if "--pass-pol" in argv:
            return POLICY_3
        return _Proc(MISS, hold=release.wait)

    c, calls = _runner(settings, monkeypatch, roomy_lockout, answer)
    with c:
        first = c.post("/spray", json={**SPRAY, "users": ["alice"]}).json()["id"]
        for _ in range(200):
            if _sprayed(calls):
                break
            c.get(f"/jobs/{first}")
        second = c.post("/spray", json={**SPRAY, "users": ["bob"]}).json()["id"]
        assert c.post(f"/jobs/{second}/cancel").json() == {"killed": 0}
        c.portal.call(release.set)
        _wait(c, first)
        assert _wait(c, second)["status"] == "cancelled"
    assert len(_sprayed(calls)) == 1 and _count(roomy_lockout, BOB) == 0


# -- 3. what the directory itself counts -----------------------------------------------------------

def test_an_account_the_directory_counts_at_two_is_skipped_with_an_empty_ledger(settings, monkeypatch, roomy_lockout):
    asked: list[dict] = []
    directory = {"policy": {"threshold": 3, "window_s": 1800, "duration_s": 1800},
                 "accounts": {"alice": {"bad": 2, "locked": False}, "bob": {"bad": 0, "locked": False},
                              "carol": {"bad": 0, "locked": True}}}

    def answer(argv):
        if "--pass-pol" in argv:
            return POLICY_3
        if argv[1].endswith("lockout_read.py"):
            return json.dumps(directory)
        return MISS

    c, calls = _runner(settings, monkeypatch, roomy_lockout, answer)
    body = {**SPRAY, "users": ["alice", "bob", "carol"], "reader_username": "svc_reader", "reader_password": "R3ader-pw!"}
    with c:
        state = _job(c, "/spray", body)
    assert state["lockout"]["sent"] == [["domain:corp.example", "bob"]]
    whys = {skip["name"]: skip["why"] for skip in state["lockout"]["skipped"]}
    assert "2 of 3" in whys["alice"] and "locked" in whys["carol"]
    # the reader's own login was counted like any other, and proven by the answer it got
    reader = lockout.Account("domain:corp.example", "svc_reader")
    assert _count(roomy_lockout, reader) == 0 and lockout.Ledger(roomy_lockout).proven(reader)
    # its secret went to the child on standard input, never on a command line or onto the job
    assert not any("R3ader-pw!" in " ".join(call) for call in calls)
    assert "R3ader-pw!" not in json.dumps(state)
    del asked


def test_a_directory_answer_that_is_not_the_scripts_own_is_no_answer():
    assert lockout_read.parse("not json") is None
    assert lockout_read.parse(json.dumps({"accounts": {"a": {"bad": -1, "locked": False}}})) is None
    assert lockout_read.parse(json.dumps({"accounts": {"a": {"bad": 1, "locked": "no"}}})) is None
    assert lockout_read.parse(json.dumps({"policy": {"threshold": 5000, "window_s": 60}})) is None
    good = lockout_read.parse(json.dumps({"policy": {"threshold": 5, "window_s": 1800}, "accounts": {"A": {"bad": 1, "locked": False}}}))
    assert (good.threshold, good.window_s, good.accounts) == (5, 1800, {"a": (1, False)})


def test_a_read_can_raise_the_count_and_never_lower_it(tmp_path):
    clock = Clock()
    ledger = lockout.Ledger(tmp_path / "l.sqlite", clock)
    ledger.seed([], complete=True)
    limit = lockout.Limit(5, 1800, "read")
    for n in range(3):
        ledger.reserve(f"job{n}", [ALICE], "password", {ALICE.scope: limit})
    ledger.observe(ALICE, 0, False)  # this controller saw none of them
    assert ledger.standing(ALICE, 1800)[0] == 3
    ledger.observe(ALICE, 4, False)  # the account's own user has been busy
    assert ledger.standing(ALICE, 1800)[0] == 4
    clock.now += 60
    ledger.reserve("later", [BOB], "password", {BOB.scope: limit})
    ledger.observe(BOB, 2, False)
    clock.now += 60
    ledger.reserve("after", [BOB], "password", {BOB.scope: limit})
    assert ledger.standing(BOB, 1800)[0] == 3, "what the directory said, plus what was sent since"


# -- 4. the window ---------------------------------------------------------------------------------

def test_a_count_expires_when_the_observation_window_has_passed(settings, monkeypatch, roomy_lockout):
    clock = Clock()
    c, calls = _runner(settings, monkeypatch, roomy_lockout, clock=clock)
    with c:
        _job(c, "/spray", SPRAY)
        clock.now += 60
        _job(c, "/spray", SPRAY)
        clock.now += 60
        assert _job(c, "/spray", SPRAY)["lockout"]["sent"] == []
        clock.now += 29 * 60  # thirty minutes to the second after the last login: still counted
        assert _job(c, "/spray", SPRAY)["lockout"]["sent"] == []
        clock.now += 1             # a full window with nothing sent: the count is back to 0
        assert _count(roomy_lockout, ALICE, clock) == 0
        assert len(_job(c, "/spray", SPRAY)["lockout"]["sent"]) == 2
    assert len(_sprayed(calls)) == 3


def test_a_login_older_than_the_window_still_counts_while_the_count_has_not_been_quiet(tmp_path):
    """Two wrong passwords 29 minutes apart, looked at 31 minutes after the first. A domain that
    resets its count only after a quiet window still holds 2, so 2 is what is counted."""
    clock = Clock()
    ledger = lockout.Ledger(tmp_path / "l.sqlite", clock)
    ledger.seed([], complete=True)
    limit = lockout.Limit(5, 1800, "read")
    ledger.reserve("one", [ALICE], "password", {ALICE.scope: limit})
    clock.now += 29 * 60
    ledger.reserve("two", [ALICE], "password", {ALICE.scope: limit})
    clock.now += 2 * 60
    count, _, free_at = ledger.standing(ALICE, 1800)
    assert count == 2 and free_at == clock.now - 2 * 60 + 1800
    clock.now += 28 * 60 + 1
    assert ledger.standing(ALICE, 1800)[0] == 0


def test_a_window_that_was_not_read_is_taken_to_be_the_longest_there_is(settings, monkeypatch, roomy_lockout):
    clock = Clock()
    c, _ = _runner(settings, monkeypatch, roomy_lockout, clock=clock,
                   answer=lambda argv: "Account Lockout Threshold: 3\n" if "--pass-pol" in argv else MISS)
    with c:
        first = _job(c, "/spray", SPRAY)
        _job(c, "/spray", SPRAY)
        clock.now += 30 * 86400
        late = _job(c, "/spray", SPRAY)
    assert first["lockout"]["limits"]["domain:corp.example"]["window_s"] == lockout.MAX_WINDOW_S
    assert late["lockout"]["sent"] == [], "thirty days later the count still stands"


# -- 5. a restart ----------------------------------------------------------------------------------

def test_the_count_survives_a_restart_of_the_runner(settings, monkeypatch, roomy_lockout):
    clock = Clock()
    for expected in (2, 2, 0):
        c, _ = _runner(settings, monkeypatch, roomy_lockout, clock=clock)  # a new runner, the same file
        with c:
            assert len(_job(c, "/spray", SPRAY)["lockout"]["sent"]) == expected
        clock.now += 30


# -- 6. a ledger that cannot be trusted ------------------------------------------------------------

def test_a_ledger_that_cannot_be_read_sends_nothing(settings, monkeypatch, roomy_lockout):
    roomy_lockout.parent.mkdir(parents=True)
    roomy_lockout.write_bytes(b"this is not a database" * 64)
    c, calls = _runner(settings, monkeypatch, roomy_lockout, seeded=False)
    with c:
        state = _job(c, "/spray", SPRAY)
        assert c.get("/lockout").json()["readable"] is False
    assert state["status"] == "failed" and "attempt ledger" in state["stderr"] and "Nothing was sprayed" in state["stderr"]
    assert calls == [], "not even the policy read is made"


def test_a_new_ledger_sends_nothing_until_it_is_given_what_went_before(settings, monkeypatch, roomy_lockout):
    c, calls = _runner(settings, monkeypatch, roomy_lockout, seeded=False)
    at = "2027-01-15T08:00:00+00:00"
    with c:
        assert c.get("/lockout").json() == {"readable": True, "seeded": False}
        refused = _job(c, "/spray", SPRAY)
        assert refused["status"] == "failed" and "new" in refused["stderr"] and calls == []
        seeded = c.post("/lockout/seed", json={"complete": True, "records": [
            {"job": "old1", "at": at, "kind": "password", "sent": [[ALICE.scope, "alice"]], "accepted": []},
            {"job": "old2", "at": at, "kind": "password", "sent": [[ALICE.scope, "alice"]], "accepted": []},
        ]}).json()
        assert seeded == {"added": 2, "seeded": True}
    clock = Clock(lockout._epoch(at) + 60)
    c, _ = _runner(settings, monkeypatch, roomy_lockout, clock=clock, seeded=False)
    with c:
        state = _job(c, "/spray", SPRAY)
    assert state["lockout"]["sent"] == [[BOB.scope, "bob"]], "what the evidence log said was sent is counted"


def test_seeding_only_ever_adds(tmp_path):
    clock = Clock()
    ledger = lockout.Ledger(tmp_path / "l.sqlite", clock)
    ledger.seed([], complete=True)
    decision = ledger.reserve("job1", [ALICE], "password", {ALICE.scope: lockout.Limit(5, 1800, "read")})
    row = {"job": "job1", "at": clock.now, "kind": "password", "sent": [[ALICE.scope, "alice"]],
           "accepted": [[ALICE.scope, "alice"]]}
    assert ledger.seed([row], complete=True) == 0, "a row the ledger holds is left as it is"
    assert ledger.standing(ALICE, 1800)[0] == 1 and not ledger.proven(ALICE)
    with pytest.raises(lockout.LedgerError):
        ledger.seed([{"at": clock.now}], complete=True)
    assert decision.sent == [ALICE]


# -- 7. approval cannot reach it -------------------------------------------------------------------

def test_a_mandate_cannot_spray_an_account_that_is_at_its_limit(settings, runner, monkeypatch, roomy_lockout):
    """A level 3 mandate approves the spray with no operator. The plan runs, the runner's governor
    finds the account at its limit, and nothing is sprayed. What it decided is in the evidence
    log, with no secret in it."""
    from turboharness.autonomy import MandateRequest
    from turboharness.playbooks.acting_spray import create_spray
    from test_api import PASSPHRASE, client, sign_in
    from test_mission import settle

    scope = settings.engagement_dir / "scope.yaml"
    scope.write_text(scope.read_text(encoding="utf-8").replace("kind: client", "kind: lab"), encoding="utf-8")
    clock = Clock()
    c, calls = _runner(settings, monkeypatch, roomy_lockout, clock=clock)
    limit = lockout.Limit(3, 1800, "read")
    records: list[dict] = []
    with c:
        ledger = lockout.Ledger(roomy_lockout, clock)
        for n in range(2):
            ledger.reserve(f"earlier{n}", [lockout.Account(ALICE.scope, "svc_web")], "password", {ALICE.scope: limit})
        ledger.close()

        async def run_spray(request):  # the core's runner client, driving the real runner app
            state = _job(c, "/spray", request.model_dump(mode="json"))
            records.append(state.get("lockout"))
            if state["status"] != "done":
                raise RunnerError(f"spray {state['status']}: {state.get('stderr')}")
            return state["valid"]

        runner.run_spray = run_spray
        runner.drain_lockout = lambda: [records.pop() for _ in list(records)]
        core = client(settings, runner)
        sign_in(core)
        h = core.harness
        h.loot.unlock(PASSPHRASE)
        item = core.post("/api/loot", json={"kind": "password", "value": SECRET, "account": "svc_reuse",
                                            "realm": "corp.example"}, headers={"X-Operator-Token": core.token}).json()["id"]
        h.autonomy.set_level(3, "operator")
        mandate = h.autonomy.create(MandateRequest(
            name="Night sweep", targets=["10.213.77.0/24"], playbooks=["spray"], ceiling="intrusive",
            max_profile="normal",
            hours=2, max_plans=2, roe_reference="lab"), "operator")
        with core:  # the brain's request arrives inside the core's own event loop
            plan = core.portal.call(create_spray, h.playbooks, DC, "corp.example", ["svc_web"], item)
            settle(core, plan.id)
        plan = h.store.plans[plan.id]
    assert plan.decided_by == f"mandate:{mandate.id}", plan.autonomy
    assert plan.status.value == "done"
    assert _sprayed(calls) == [], "the mandate approved the plan; the runner still sent nothing"
    kept = [r for r in h.evidence.read() if r["kind"] == "lockout"]
    assert kept and kept[-1]["payload"]["sent"] == []
    assert kept[-1]["payload"]["skipped"][0]["name"] == "svc_web"
    assert kept[-1]["payload"]["limits"][ALICE.scope]["source"] == "read"
    assert SECRET not in json.dumps(h.evidence.read(), default=str)
    # nothing was tried, so nothing is recorded as checked, and the plan says why
    assert plan.steps[0].result == {
        "valid": 0, "accounts": [], "tried": 0, "skipped": 1,
        "completeness": {"state": "unverified", "reason": "untested"},
    }
    assert "Nothing was sprayed" in plan.note and "held back" in plan.note
    assert not [entry for entry in h.store.coverage if entry.plan == plan.id]


def test_no_request_field_can_tell_the_governor_to_stand_down(settings, monkeypatch, roomy_lockout):
    c, calls = _runner(settings, monkeypatch, roomy_lockout)
    with c:
        for extra in ({"approved": True}, {"mandate": "m1"}, {"force": True}, {"lockout": {"threshold": 0}},
                      {"skip_guard": True}, {"autonomy": 3}):
            assert c.post("/spray", json={**SPRAY, **extra}).status_code == 422
    assert calls == []


# -- 8. every tool counts, not only the spray ------------------------------------------------------

REMOTE_EXEC = {"domain": "corp.example", "username": "alice", "password": SECRET, "host": DC,
               "method": "psexec", "command": "whoami"}


def test_a_wrong_password_sent_by_another_tool_is_on_the_ledger(settings, monkeypatch, roomy_lockout):
    _declare(settings)
    c, _ = _runner(settings, monkeypatch, roomy_lockout, lambda argv: "[-] SMB SessionError: STATUS_LOGON_FAILURE\n")
    with c:
        state = _job(c, "/remote_exec", REMOTE_EXEC)
        assert state["lockout"]["sent"] == [[ALICE.scope, "alice"]] and state["lockout"]["accepted"] == []
        assert state["lockout"]["limits"][ALICE.scope] == {"threshold": 5, "window_s": 1800, "source": "declared"}
        assert _count(roomy_lockout, ALICE) == 1
        # and the spray that follows sees it: three more, and the fifth would be the last attempt
        for _ in range(3):
            _job(c, "/remote_exec", REMOTE_EXEC)
        refused = _job(c, "/remote_exec", REMOTE_EXEC)
    assert refused["status"] == "failed" and "lockout governor" in refused["stderr"] and "Nothing was sent" in refused["stderr"]
    assert _count(roomy_lockout, ALICE) == 4


def test_a_login_netexec_reports_as_accepted_stops_counting_and_erases_nothing(settings, monkeypatch, roomy_lockout):
    _declare(settings)
    outcome = {"text": MISS}
    c, _ = _runner(settings, monkeypatch, roomy_lockout, lambda argv: outcome["text"])
    body = {"domain": "corp.example", "username": "alice", "password": SECRET, "host": DC}
    with c:
        _job(c, "/lsass", body)
        _job(c, "/lsass", body)
        outcome["text"] = "SMB 10.213.77.10 445 DC [+] corp.example\\alice:******** (Pwn3d!)\n"
        good = _job(c, "/lsass", body)
    assert good["lockout"]["accepted"] == [[ALICE.scope, "alice"]]
    assert _count(roomy_lockout, ALICE) == 2, "the two failures before it are still counted: a success is not a reset"


def test_a_guest_session_is_not_proof_of_a_login(settings, monkeypatch, roomy_lockout):
    _declare(settings)
    c, _ = _runner(settings, monkeypatch, roomy_lockout,
                   lambda argv: "SMB 10.213.77.10 445 DC [+] corp.example\\alice:******** (Guest)\n")
    with c:
        state = _job(c, "/lsass", {"domain": "corp.example", "username": "alice", "password": SECRET, "host": DC})
    assert state["lockout"]["accepted"] == [] and _count(roomy_lockout, ALICE) == 1


def test_no_limit_read_and_none_declared_sends_nothing(settings, monkeypatch, roomy_lockout):
    c, calls = _runner(settings, monkeypatch, roomy_lockout, lambda argv: "[-] could not bind anonymously\n")
    with c:
        state = _job(c, "/remote_exec", REMOTE_EXEC)
    assert state["status"] == "failed" and "could not read the account-lockout policy" in state["stderr"]
    assert not any(SECRET in " ".join(call) for call in calls) and _count(roomy_lockout, ALICE) == 0


# -- the declared limit ----------------------------------------------------------------------------

def test_the_stricter_of_read_and_declared_applies():
    read, declared = lockout.Limit(10, 600, "read"), lockout.Limit(5, 1800, "declared")
    assert lockout.strictest(read, declared) == lockout.Limit(5, 1800, "read+declared")
    assert lockout.strictest(lockout.Limit(3, 3600, "read"), declared) == lockout.Limit(3, 3600, "read+declared")
    assert lockout.strictest(None, declared) == declared and lockout.strictest(read, None) == read
    assert lockout.strictest(None, None) is None
    # the domain says lockout is off, the operator says five: five
    assert lockout.strictest(lockout.Limit(0, 0, "read"), declared).threshold == 5


def test_a_declaration_cannot_say_lockout_is_off():
    with pytest.raises(ValueError):
        LockoutConfig.model_validate({"domains": {"corp.example": {"threshold": 0, "window_minutes": 30}}})
    with pytest.raises(ValueError):
        LockoutConfig.model_validate({"local_accounts": {"threshold": 0, "window_minutes": 30}})
    with pytest.raises(ValueError):
        LockoutConfig.model_validate({"domains": {"CORP": {"threshold": 5, "window_minutes": 30}}})
    with pytest.raises(ValueError):
        LockoutConfig.model_validate({"domains": {"corp.example": {"threshold": 5, "window_minutes": 30, "off": True}}})


def test_a_declared_limit_lets_a_job_run_where_the_policy_cannot_be_read(settings, monkeypatch, roomy_lockout):
    _declare(settings)
    c, _ = _runner(settings, monkeypatch, roomy_lockout,
                   lambda argv: "[-] access denied\n" if "--pass-pol" in argv else MISS)
    with c:
        state = _job(c, "/spray", SPRAY)
    assert state["status"] == "done" and len(state["lockout"]["sent"]) == 2
    assert state["lockout"]["limits"][ALICE.scope]["source"] == "declared"
    assert "declared" in state["guard"]


def test_a_read_and_a_declaration_together_give_the_stricter(settings, monkeypatch, roomy_lockout):
    _declare(settings)
    c, _ = _runner(settings, monkeypatch, roomy_lockout)
    with c:
        state = _job(c, "/spray", SPRAY)
    assert state["lockout"]["limits"][ALICE.scope] == {"threshold": 3, "window_s": 1800, "source": "read+declared"}


def test_the_declaration_is_kept_when_the_scope_form_saves(settings, tmp_path):
    from turboharness.engagements import EngagementManager

    _declare(settings)
    config = load_scope(settings.engagement_dir / "scope.yaml")
    assert config.lockout.domains["corp.example"].threshold == 5
    assert load_scope_text(dump_scope_yaml(config), tmp_path).lockout == config.lockout
    del EngagementManager


def load_scope_text(text: str, folder: Path):
    path = folder / "roundtrip.yaml"
    path.write_text(text, encoding="utf-8")
    return load_scope(path)


def test_no_assistant_tool_can_write_the_declaration():
    """The declaration is the operator's. The assistant's tools are the MCP server's; none of
    them takes a lockout limit, and none writes the scope file."""
    source = (Path(lockout.__file__).parent / "mcp_server.py").read_text(encoding="utf-8")
    assert "save_config" not in source and "dump_scope_yaml" not in source
    assert not re.search(r"lockout_threshold|window_minutes|local_accounts", source)


# -- who a request logs in as ----------------------------------------------------------------------

NOTHING = lockout.Declared.nothing()
KNOWN = lockout.Declared({"corp.example": lockout.Limit(5, 1800, "declared")}, {"corp": "corp.example"}, None)


def test_one_account_is_one_row_however_it_is_written():
    rows = {tuple(lockout.accounts_for(name, domain, local_host=None, declared=KNOWN))
            for name, domain in (("Alice", "corp.example"), ("alice", "CORP.EXAMPLE."), ("CORP\\alice", None),
                                 ("alice@corp.example", None), ("corp.example\\ALICE", "corp.example"))}
    assert rows == {(ALICE,)}


def test_a_login_that_cannot_be_placed_is_refused():
    with pytest.raises(lockout.Unidentified, match="short name"):
        lockout.accounts_for("alice", "CORP", local_host=None, declared=NOTHING)
    with pytest.raises(lockout.Unidentified, match="names no domain"):
        lockout.accounts_for("alice", None, local_host=None, declared=NOTHING)
    assert lockout.accounts_for("Administrator", "corp.example", local_host="10.0.0.5", declared=NOTHING) == [
        lockout.Account("host:10.0.0.5", "administrator")]


def test_a_name_that_carries_another_domain_is_counted_on_both():
    rows = lockout.accounts_for("other.example\\alice", "corp.example", local_host=None, declared=NOTHING)
    assert rows == [lockout.Account("domain:other.example", "alice"), ALICE]


def _web(**over) -> web.WebRequest:
    return web.WebRequest(**{"mode": "request", "url": "http://10.213.77.20/owa/", "auth": "basic",
                             "username": "alice", "secret": SECRET, **over})


def test_web_basic_is_counted_where_the_password_is_checked():
    host = lockout.Account("host:10.213.77.20", "alice")
    assert lockout.login_of(_web(), NOTHING).accounts == (host,)
    assert lockout.login_of(_web(username="CORP\\alice"), KNOWN).accounts == (ALICE,)
    assert lockout.login_of(_web(username="alice@corp.example"), NOTHING).accounts == (ALICE,)
    # a bare name the directory knows: on the host and on the domain, both
    assert lockout.login_of(_web(directory_domains=["corp.example"]), NOTHING).accounts == (host, ALICE)
    # tokens are not password guesses
    assert lockout.login_of(_web(auth="bearer", username=None), NOTHING) is None
    for kind, name in (("cookie", "session"), ("header", "X-Api-Key")):
        assert lockout.login_of(_web(auth=kind, auth_name=name, username=None), NOTHING) is None


def test_the_core_names_the_directory_domains_of_a_bare_web_user():
    from turboharness.playbooks.acting_web import _directory_domains

    class Directory:
        _by_sam = {"alice": ["S-1", "S-2"]}

        def domain_of(self, sid):
            return {"S-1": "corp.example", "S-2": "other.example"}[sid]

    class Engine:
        directory = Directory()

    assert _directory_domains(Engine, "basic", "Alice") == ["corp.example", "other.example"]
    assert _directory_domains(Engine, "basic", "CORP\\alice") == []
    assert _directory_domains(Engine, "bearer", "alice") == []
    assert _directory_domains(Engine, "basic", "nobody") == []


def test_a_plugin_given_a_secret_must_say_whose_it_is():
    base = {"plugin_id": "demo", "expected_digest": "a" * 64, "targets": ["10.213.77.20"],
            "action_class": ActionClass.intrusive}
    assert lockout.login_of(PluginRequest(**base), NOTHING) is None
    with pytest.raises(lockout.Unidentified, match="whose"):
        lockout.login_of(PluginRequest(**base, secret=SECRET), NOTHING)
    named = lockout.login_of(PluginRequest(**base, secret=SECRET, secret_account="alice", secret_domain="corp.example"), NOTHING)
    assert named.accounts == (ALICE,)
    local = lockout.login_of(PluginRequest(**base, secret=SECRET, secret_account="admin"), NOTHING)
    assert local.accounts == (lockout.Account("host:10.213.77.20", "admin"),)


# -- 9. no way around it ---------------------------------------------------------------------------

_L = {"domain": "corp.example", "username": "alice", "password": SECRET}
_D = {**_L, "dc_ip": DC}
_PFX = base64.b64encode(b"\x30\x82\x01\x00" + b"\x00" * 256).decode()

# One request for every runner route that can carry a login: the least that its model accepts.
# A route added later that can carry one and is not here fails
# test_every_route_that_can_log_in_is_accounted_for, and with a body here it must pass the two
# tests below it.
LOGIN_BODIES: dict[str, dict] = {
    "/collect": {**_L, "domain_controller": DC, "nameserver": DC},
    "/certipy": _D,
    "/certipy_esc": {**_D, "ca": "CORP-CA", "template": "User"},
    "/certipy_adwrite": {**_D, "variant": "esc9", "ca": "CORP-CA", "template": "User", "target_account": "alice",
                         "victim_upn": "administrator@corp.example"},
    "/kerberoast": {**_L, "domain_controller": DC},
    "/spray": {"domain": "corp.example", "domain_controller": DC, "users": ["alice"], "password": SECRET},
    "/gpp": _D,
    "/spider": {**_L, "target": DC},
    "/dcsync": {**_L, "domain_controller": DC},
    "/ldap_enum": {**_D, "target": "bob", "module": "daclread"},
    "/remote_exec": REMOTE_EXEC,
    "/delegation": {**_D, "operation": "enum"},
    "/shadowcred": {**_D, "target": "bob"},
    "/dacl": {**_D, "target": "bob", "operation": "grant_ownership"},
    "/nxc_reads": {**_L, "host": DC, "module": "pre2k"},
    "/gettgt": _D,
    "/cert_auth": {"domain": "corp.example", "username": "alice", "dc_ip": DC, "certificate_b64": _PFX},
    "/mssql": {**_L, "host": DC, "operation": "logins"},
    "/coerce": {**_L, "victim": "10.213.77.11", "listener_ip": "10.213.77.5"},
    "/dns_records": _D,
    "/gpo_abuse": {**_D, "operation": "add", "gpo_name": "Default Domain Policy", "command": "whoami"},
    "/esc5": {**_D, "ca": "CORP-CA", "ca_host": DC, "upn": "administrator@corp.example"},
    "/ad_account": {**_D, "action": "read", "user": "bob"},
    "/addcomputer": {**_D, "operation": "add"},
    "/lsass": {**_L, "host": DC},
    "/dpapi": {**_L, "host": DC},
    "/ticketer": {"kind": "sapphire", "domain": "corp.example", "domain_sid": "S-1-5-21-1-2-3",
                  "username": "administrator", "auth_user": "alice", "password": SECRET, "dc_ip": DC,
                  "aes_key": "aa" * 32, "nthash": "bb" * 16, "impersonate": "administrator", "user_id": 500},
    "/web": {"mode": "request", "url": f"http://{DC}/", "auth": "basic", "username": "corp.example\\alice",
             "secret": SECRET},
    "/trust_abuse": _D,
    "/fileread": {**_L, "host": DC, "files": [{"share": "C$", "path": "x.txt"}]},
    "/snaffle": {**_L, "hosts": [DC]},
    "/pullfile": {"login": {**_L, "hosts": [DC]}, "files": ["C$\\x.txt"]},
    "/secretsdump": {**_L, "host": DC, "dc_ip": DC},
    "/nopac": _D,
    "/zerologon": {**_L, "host": DC},
}
# Routes that can carry a login's secret and are proven another way, each by the test it names.
PROVEN_OTHERWISE = {
    "/plugin": "test_acting_plugin.py: a secret without its account is refused, and a named one is counted",
    "/relay/{sid}/coerce": "test_every_child_that_logs_in_is_started_inside_the_governor",
}
# Routes whose request holds such a field and sends no login with it. Changing this set is a
# decision about the governor: it is spelled out here so that it cannot happen by omission.
SENDS_NO_LOGIN = {
    "/relay/krbrelayx": "a listener: it is given an account's keys to decrypt what arrives, and logs in to nothing with them",
}
_SECRETISH = re.compile(r"pass|pwd|hash|key|secret|token|ccache|pfx|cert|ticket|cred|auth", re.I)


def _models(model, seen=None):
    """A request model and every model nested in it."""
    from pydantic import BaseModel

    seen = seen if seen is not None else []
    if isinstance(model, type) and issubclass(model, BaseModel) and model not in seen:
        seen.append(model)
        for field in model.model_fields.values():
            for inner in (field.annotation, *getattr(field.annotation, "__args__", ())):
                _models(inner, seen)
    return seen


def _post_routes() -> dict[str, list]:
    app = create_runner_app(Settings())
    return {route.path: [model for body in route.dependant.body_params for model in _models(body.field_info.annotation)]
            for route in app.routes if "POST" in getattr(route, "methods", ())}


def test_every_route_that_can_log_in_is_accounted_for():
    can_log_in = {path for path, models in _post_routes().items()
                  if any(set(model.model_fields) & set(lockout.LOGIN_SECRETS) for model in models)}
    assert can_log_in == set(LOGIN_BODIES) | set(PROVEN_OTHERWISE) | set(SENDS_NO_LOGIN)


def test_every_field_that_looks_like_a_secret_is_placed():
    """The governor finds a login by the names of a request's fields. A field whose name looks
    like a secret must be in one of its two tables: counted as a login, or named as not one, with
    the reason. A playbook that brings a new kind of secret under a new name fails here."""
    unplaced = sorted({f"{model.__name__}.{name}" for models in _post_routes().values() for model in models
                       for name in model.model_fields
                       if _SECRETISH.search(name) and name not in lockout.LOGIN_SECRETS and name not in lockout.NOT_A_LOGIN})
    assert not unplaced, f"say in lockout.py whether these are a login's secret: {unplaced}"


@pytest.mark.parametrize("path", sorted(LOGIN_BODIES))
def test_a_job_that_logs_in_sends_nothing_when_the_governor_has_no_limit(settings, monkeypatch, roomy_lockout, path):
    """No policy can be read and none is declared: whatever the tool, its login is not sent. The
    only children that may start are the anonymous policy reads, which hold no secret."""
    c, calls = _runner(settings, monkeypatch, roomy_lockout, lambda argv: "[-] nothing to read here\n")
    with c:
        reply = c.post(path, json=LOGIN_BODIES[path])
        if reply.status_code == 409:
            assert "lockout governor" in reply.text and "Nothing was sent" in reply.text
        else:
            assert reply.status_code == 200, reply.text
            state = _wait(c, reply.json()["id"])
            assert state["status"] == "failed", state
            assert "lockout g" in state["stderr"] and "Nothing was s" in state["stderr"], state["stderr"]
    assert all("--pass-pol" in call for call in calls), calls
    assert SECRET not in json.dumps(calls)
    assert _count(roomy_lockout, ALICE) == 0


@pytest.mark.parametrize("path", sorted(set(LOGIN_BODIES) - {"/web"}))
def test_a_job_that_logs_in_is_on_the_ledger_before_its_tool_starts(settings, monkeypatch, roomy_lockout, path):
    """With a limit declared the job runs, and by the time its first child starts the login is
    already written down. (/web starts no child: test_web_basic_is_counted... covers its rows.)"""
    _declare(settings)
    seen_at_start: list[int] = []

    def answer(argv):
        if "--pass-pol" not in argv:
            seen_at_start.append(_count(roomy_lockout, ALICE))
        return ""

    c, calls = _runner(settings, monkeypatch, roomy_lockout, answer)
    with c:
        reply = c.post(path, json=LOGIN_BODIES[path])
        assert reply.status_code == 200, reply.text
        state = _wait(c, reply.json()["id"])
    expected = 2 if path == "/gpp" else 1  # /gpp runs two nxc modules by default
    assert state["lockout"]["sent"] == [[ALICE.scope, "alice"]], state
    assert _count(roomy_lockout, ALICE) == expected
    assert all(count == expected for count in seen_at_start), "a tool started before its login was written down"
    assert SECRET not in json.dumps(state)


def test_every_child_that_logs_in_is_started_inside_the_governor():
    """The structure the two tests above rest on, read off the source: every job endpoint hands
    its request to _start, which asks the governor; nothing else starts a supervised job; and the
    one coercion that is not a job is wrapped the same way."""
    source = (Path(lockout.__file__).parent / "runner.py").read_text(encoding="utf-8")
    assert source.count("return _start(request, egress, ") == source.count("return _start(") == 40
    assert len(re.findall(r"(?<!def )\b_start\(", source)) == 40
    assert source.count("_supervise(job, workdir, steps,") == 1, "a second way to start a job"
    assert source.count("login = _login(request)") == 2  # _start, and the relay coercion
    assert "await _governed(login, fire, set(egress.get(\"_targets\") or ()), \"coerce\")(job, workdir)" in source
    assert source.count("relay.build_coerce_argv(request), workdir=workdir") == 1
    start = source[source.index("    def _start(request, egress: dict"):]
    assert start.index("login = _login(request)") < start.index("jobs[job_id] = job")


# -- 10. nothing secret is kept --------------------------------------------------------------------

def test_no_secret_reaches_the_ledger_the_record_or_the_error_text(settings, monkeypatch, roomy_lockout):
    _declare(settings)
    nt = "0123456789abcdef0123456789abcdef"

    def answer(argv):
        if "--pass-pol" in argv:
            return POLICY_3
        return _Proc(MISS, code=1, err=f"login failed for alice with {SECRET} / {nt.upper()} " + "x" * 5000)

    c, _ = _runner(settings, monkeypatch, roomy_lockout, answer)
    with c:
        states = [_job(c, "/spray", SPRAY), _job(c, "/remote_exec", REMOTE_EXEC),
                  _job(c, "/lsass", {"domain": "corp.example", "username": "bob", "nt_hash": nt, "host": DC})]
    everything = json.dumps(states)
    assert SECRET not in everything and nt not in everything.lower()
    on_disk = b"".join(p.read_bytes() for p in roomy_lockout.parent.iterdir())
    assert SECRET.encode() not in on_disk and nt.encode() not in on_disk.lower()
    assert b"alice" in on_disk and b"corp.example" in on_disk  # what is kept: names
    ledger = lockout.Ledger(roomy_lockout)
    kinds = {row[0] for row in ledger._run("SELECT DISTINCT kind FROM attempts")}
    assert kinds <= {"password", "hash", "key", "ticket", "certificate"}
