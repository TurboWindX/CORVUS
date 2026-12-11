"""crack end to end: a crack plan is created from the depot's metadata (nothing revealed), gated
like every acting plan, and once approved each password the runner finds is stored in the depot the
moment it is reported -- linked to every account that had the hash -- while the plan, the evidence
log and the artifact carry counts and account names only, however the plan ends.
"""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

# importing the API makes every acting tool available
from turboharness.api import app as _app  # noqa: F401
from turboharness.runner_client import RunnerError

from conftest import FakeRunner
from test_api import PASSPHRASE, call, client, mcp_session, sign_in
from test_mission import settle

NT_PASSWORD = "8846f7eaee8fb117ad06bdd830b7586c"   # NT of "password"
NT_OTHER = "32ed87bdb5fdc5e9cba88547376818d4"      # NT of "123456"
NT_MACHINE = "7f1e0f2a3b4c5d6e7f8091a2b3c4d5e6"     # a machine account's
DCC2 = "$DCC2$10240#689520079#6895b08e3a9c81f6d1c2b3a4d5e6f708"
TGS = "$krb5tgs$23$*svc_sql$CORP.LOCAL$MSSQLSvc/db*$aa11bb22ccdd$eeff00112233"
MASTERKEY = "$DPAPImk$2*1*S-1-5-21-1-2-3-1105*des-cbc-md5*ProtectedSecret*XX*XX*XX*XX*" + "ab" * 20
FOUND = (FakeRunner.FAKE_CRACK_PASSWORD, FakeRunner.FAKE_CRACK_PASSWORD_2)


def _h(c):
    return {"X-Operator-Token": c.token}


def _hash(c, value: str, account: str, hash_type="nt", realm="CORP", found_on="10.213.77.20", **extra) -> str:
    return c.post("/api/loot", json={"kind": "hash", "value": value, "account": account, "realm": realm,
                                     "hash_type": hash_type, "found_on": found_on, **extra}, headers=_h(c)).json()["id"]


def _crack(c, **body) -> dict:
    created = c.post("/api/crack", json=body, headers=_h(c))
    assert created.status_code == 200, created.text
    return created.json()


def _run(c, **body) -> dict:
    plan = _crack(c, **body)
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    return c.get(f"/api/plans/{plan['id']}").json()


def _ready(c) -> None:
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)


def _stored(c, done: dict) -> str:
    """Every place a secret must not be: the plan store, the evidence log, the API's answer."""
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    return evidence + state + str(done)


def _events(c, kind: str) -> list[dict]:
    """The payloads of the evidence records of one kind."""
    return [record["payload"] for record in
            (json.loads(line) for line in (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8").splitlines())
            if record["kind"] == kind]


def _passwords(c) -> list:
    return [i for i in c.harness.loot.items.values() if i.kind.value == "password" and i.sources
            and i.sources[-1].origin.startswith("crack:")]


# -- creating the plan ---------------------------------------------------------------------------

def test_nothing_to_crack_is_said_in_words(settings, runner):
    c = client(settings, runner)
    _ready(c)
    empty = c.post("/api/crack", json={}, headers=_h(c))
    assert empty.status_code == 422 and "nothing to crack" in empty.json()["detail"]
    unknown = c.post("/api/crack", json={"kinds": ["ntlm"]}, headers=_h(c))
    assert unknown.status_code == 422 and "unknown hash type: ntlm" in unknown.json()["detail"]
    assert runner.cracks == []


def test_the_plan_is_created_from_the_depots_metadata_and_shows_no_hash(settings, runner):
    c = client(settings, runner)
    _ready(c)
    wanted = [_hash(c, NT_PASSWORD, "jdoe"), _hash(c, NT_OTHER, "alice"), _hash(c, DCC2, "bob", "dcc2"),
              _hash(c, TGS, "svc_sql", "krb5tgs_rc4")]
    # left out: a machine account's hash, a blank password's, one that is cracked already, and one
    # of a type hashcat has no mode for
    c.harness.loot.items[_hash(c, NT_MACHINE, "WS01$")].tags.append("machine")
    blank = _hash(c, "31d6cfe0d16ae931b73c59d7e0c089c0", "nobody")
    c.harness.loot.items[blank].tags.append("blank")
    c.harness.loot.items[_hash(c, "c" * 32, "carol")].cracked_as = "loot-older"
    c.harness.loot.items[_hash(c, MASTERKEY, "dave", "dpapimk_unsupported")].hashcat_mode = None
    c.harness.loot.add_manual(kind="password", value="A-Password-77", account="eve", realm="CORP")

    plan = _crack(c)
    assert plan["kind"] == "crack" and plan["action_class"] == "intrusive" and plan["status"] == "pending_approval"
    assert plan["requested_targets"] == ["10.213.77.20/32"] and plan["targets"] == ["10.213.77.20/32"]
    assert "2 nt" in plan["title"] and "1 krb5tgs_rc4" in plan["title"] and "1 dcc2" in plan["title"]
    assert "masterkey" not in plan["title"] and "WS01" not in plan["title"]
    command = plan["steps"][0]["command"]
    assert command.startswith("hashcat -m 1000 -a 0 -w 4 --potfile-disable")
    assert " && hashcat -m 2100 " in command and "hashcat -m 13100 " in command   # one run per hashcat mode
    assert command.count("/opt/wordlists/rockyou.txt") == 3 and "-r " not in command
    spec = plan["steps"][0]["acting"]
    assert spec["loot_ids"] == wanted and spec["target"] == "10.213.77.20" and spec["rules"] is None
    for secret in (NT_PASSWORD, NT_OTHER, DCC2, TGS, "A-Password-77", "c" * 32):
        assert secret not in str(plan)
    assert runner.cracks == []                                   # nothing ran before approval
    assert not _events(c, "loot_read")                           # and nothing was revealed to create it


def test_the_selection_takes_what_is_named_and_the_rules_that_are_asked_for(settings, runner):
    c = client(settings, runner)
    _ready(c)
    nt = _hash(c, NT_PASSWORD, "jdoe")
    _hash(c, NT_OTHER, "alice")
    tgs = _hash(c, TGS, "svc_sql", "krb5tgs_rc4")
    plan = _crack(c, loot_ids=[tgs, nt], rules="best64", wordlist="custom.txt")
    assert plan["steps"][0]["acting"]["loot_ids"] == [tgs, nt]        # as named, in the order named
    assert plan["steps"][0]["acting"]["rules"] == "best64"
    assert "-r /usr/share/hashcat/rules/best64.rule" in plan["steps"][0]["command"]
    assert "/opt/wordlists/custom.txt" in plan["steps"][0]["command"]

    kinds = _crack(c, kinds=["krb5tgs_rc4"])
    assert kinds["steps"][0]["acting"]["loot_ids"] == [tgs]
    refused = c.post("/api/crack", json={"loot_ids": ["loot-nope"]}, headers=_h(c))
    assert refused.status_code == 422 and "unknown depot item" in refused.json()["detail"]
    password = c.harness.loot.add_manual(kind="password", value="Pw-12345678", account="eve", realm="CORP")["id"]
    refused = c.post("/api/crack", json={"loot_ids": [password]}, headers=_h(c))
    assert refused.status_code == 422 and "is not a hash hashcat can crack" in refused.json()["detail"]
    bad = c.post("/api/crack", json={"rules": "onerule"}, headers=_h(c))
    assert bad.status_code == 422 and "rule sets the runner carries" in bad.json()["detail"]


def test_where_the_hashes_came_from_is_the_policy_target_and_scope_gates_it(settings, runner):
    c = client(settings, runner)
    _ready(c)
    _hash(c, NT_PASSWORD, "jdoe", found_on="10.213.77.0/24")          # a range: its network address is used
    assert _crack(c)["steps"][0]["acting"]["target"] == "10.213.77.0"
    assert _crack(c, target="10.213.77.21")["steps"][0]["acting"]["target"] == "10.213.77.21"
    outside = _hash(c, NT_OTHER, "alice", found_on="10.9.9.9")        # outside the engagement's scope
    blocked = _crack(c, loot_ids=[outside])
    assert blocked["status"] == "blocked"
    assert "does not allow password cracking for 10.9.9.9" in blocked["note"]
    nowhere = c.post("/api/loot", json={"kind": "hash", "value": NT_PASSWORD, "account": "jdoe",
                                        "hash_type": "nt"}, headers=_h(c)).json()["id"]
    refused = c.post("/api/crack", json={"loot_ids": [nowhere]}, headers=_h(c))
    assert refused.status_code == 422 and "crack needs `target`" in refused.json()["detail"]
    assert c.post("/api/crack", json={"loot_ids": [nowhere], "target": "ws01"}, headers=_h(c)).status_code == 422


def test_the_limit_is_said_on_the_plan(settings, runner):
    c = client(settings, runner)
    _ready(c)
    for number in range(5):
        _hash(c, f"{number:032x}", f"user{number}")
    plan = _crack(c, limit=2)
    assert len(plan["steps"][0]["acting"]["loot_ids"]) == 2
    assert "3 more uncracked hashes are not in this run (the limit is 2): crack again when it ends." in plan["note"]
    assert len(_crack(c, limit=0)["steps"][0]["acting"]["loot_ids"]) == 5


# -- running it ----------------------------------------------------------------------------------

def test_each_password_reaches_the_depot_the_moment_it_is_found_linked_to_every_account(settings, runner):
    c = client(settings, runner)
    _ready(c)
    jdoe = _hash(c, NT_PASSWORD, "jdoe", found_on="10.213.77.20/32")
    shared = _hash(c, NT_PASSWORD, "alice")                    # two accounts, one hash
    tgs = _hash(c, TGS, "svc_sql", "krb5tgs_rc4")
    done = _run(c)
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    request = runner.cracks[-1]
    assert {h.id for h in request.hashes} == {jdoe, shared, tgs}  # the values, revealed at run time
    assert next(h for h in request.hashes if h.id == jdoe).value == NT_PASSWORD
    assert request.target == "10.213.77.20" and request.wordlist == "rockyou.txt" and request.rules is None

    for loot_id, password in ((jdoe, FakeRunner.FAKE_CRACK_PASSWORD), (shared, FakeRunner.FAKE_CRACK_PASSWORD),
                              (tgs, FakeRunner.FAKE_CRACK_PASSWORD_2)):
        item = c.harness.loot.items[loot_id]
        assert item.cracked_as and c.harness.loot.items[item.cracked_as].sealed      # stored encrypted
        found = c.harness.loot.reveal([item.cracked_as], "t")[0]
        assert found["value"] == password and found["kind"] == "password"
        assert found["label"] == "cracked from " + item.hash_type + " hash"
        assert c.harness.loot.items[item.cracked_as].cracked_from == [loot_id]
        assert c.harness.loot.items[item.cracked_as].sources[-1].origin == f"crack:{done['id']}"
        assert c.harness.loot.items[item.cracked_as].sources[-1].tool == "hashcat"
    assert c.harness.loot.items[jdoe].found_on == ["10.213.77.20/32"]      # the hash itself is as it was

    result = done["steps"][0]["result"]
    assert result["hashes"] == 3 and result["cracked"] == 3
    assert result["by_type"] == {"nt": {"hashes": 2, "cracked": 2}, "krb5tgs_rc4": {"hashes": 1, "cracked": 1}}
    assert result["accounts_cracked"] == ["CORP\\alice", "CORP\\jdoe", "CORP\\svc_sql"]
    assert [(a["mode"], a["ended"]) for a in result["attempts"]] == [(1000, True), (13100, True)]
    assert result["progress"]["status"] == "exhausted"
    batches = _events(c, "hashes_cracked")
    assert batches[0]["plan"] == done["id"]                           # one entry per batch found
    assert batches[0]["batch"] == {"matched": 3, "not_in_depot": 0, "hashes_cracked": 3, "passwords": 3}
    assert sorted(batches[0]["accounts"]) == ["CORP\\alice", "CORP\\jdoe", "CORP\\svc_sql"]


def test_nothing_found_is_a_clean_end_and_the_hashes_stay_to_crack(settings, runner):
    c = client(settings, runner)
    _ready(c)
    nt = _hash(c, NT_PASSWORD, "jdoe")
    runner.crack_finds = False
    done = _run(c)
    assert done["status"] == "done"
    assert done["steps"][0]["result"] == {**done["steps"][0]["result"], "cracked": 0}
    assert c.harness.loot.items[nt].cracked_as is None and _passwords(c) == []
    assert _events(c, "hashes_cracked") == []                          # nothing found, nothing logged as found
    again = _crack(c)                                                  # still uncracked: a later plan takes it
    assert again["steps"][0]["acting"]["loot_ids"] == [nt]


def test_a_second_plan_waits_for_the_first(settings, runner):
    # One event loop for the whole test: a plan that is still running has to survive the request
    # that started it.
    with client(settings, runner) as c:
        _ready(c)
        _hash(c, NT_PASSWORD, "jdoe")
        gate = asyncio.Event()

        async def slow(request, live=None):
            await gate.wait()
            return await FakeRunner.run_crack(runner, request, live)

        runner.run_crack = slow
        plan = _crack(c)
        c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
        refused = c.post("/api/crack", json={}, headers=_h(c))
        assert refused.status_code == 422 and f"a crack plan is already running ({plan['id']})" in refused.json()["detail"]
        c.post(f"/api/plans/{plan['id']}/cancel", headers=_h(c))
        gate.set()
        settle(c, plan["id"])
        assert _crack(c)["status"] == "pending_approval"


def test_cracks_nothing_else_after_a_run_everything_cracked(settings, runner):
    c = client(settings, runner)
    _ready(c)
    _hash(c, NT_PASSWORD, "jdoe")
    _run(c)
    empty = c.post("/api/crack", json={}, headers=_h(c))
    assert empty.status_code == 422 and "nothing to crack" in empty.json()["detail"]


# -- stopping it ---------------------------------------------------------------------------------

def test_stopping_the_plan_loses_nothing_found_by_then(settings, runner):
    """There is no time limit: the operator stops the plan when they have what they need. What was
    found is already in the depot, because each password is stored as it is reported."""
    with client(settings, runner) as c:      # one event loop: the plan runs across several requests
        _ready(c)
        nt = _hash(c, NT_PASSWORD, "jdoe")
        found = asyncio.Event()

        async def long_run(request, live=None):
            state = {"cracked": [], "attempts": [], "live": {"status": "running", "speed": "9702.6 kH/s",
                                                             "recovered": [0, 1], "progress": [44032, 14344391]},
                     "closed": False}
            live(dict(state))
            state["cracked"] = [{"id": item.id, "hash": item.value, "password": FakeRunner.FAKE_CRACK_PASSWORD}
                                for item in request.hashes]
            live(dict(state))
            found.set()
            await asyncio.sleep(30)
            return state

        runner.run_crack = long_run
        plan = _crack(c)
        c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
        for _ in range(400):
            if found.is_set() and c.harness.loot.items[nt].cracked_as:
                break
            time.sleep(0.02)
        running = c.get(f"/api/plans/{plan['id']}").json()
        assert running["status"] == "running"
        assert running["steps"][0]["result"]["cracked"] == 1
        tab = c.get("/api/cracking").json()
        assert tab["running"] is True and tab["plans"][0]["id"] == plan["id"]
        assert tab["plans"][0]["progress"]["task"] == "hashcat: 1 of 1 recovered, 9702.6 kH/s"
        assert tab["to_crack"]["nt"] == {"hashes": 1, "cracked": 1, "left": 0}

        stopped = c.post(f"/api/plans/{plan['id']}/cancel", headers=_h(c)).json()
        assert stopped["status"] == "cancelled"
        done = c.get(f"/api/plans/{plan['id']}").json()
        assert done["steps"][0]["status"] == "cancelled"
        assert done["steps"][0]["result"]["cracked"] == 1                # what it had found is still said
        stored = c.harness.loot.reveal([c.harness.loot.items[nt].cracked_as], "t")[0]
        assert stored["value"] == FakeRunner.FAKE_CRACK_PASSWORD
        assert FakeRunner.FAKE_CRACK_PASSWORD not in _stored(c, done)


# -- hygiene -------------------------------------------------------------------------------------

def test_crack_leaks_no_secret_anywhere(settings, runner):
    c = client(settings, runner)
    _ready(c)
    _hash(c, NT_PASSWORD, "jdoe")
    _hash(c, TGS, "svc_sql", "krb5tgs_rc4")
    done = _run(c)
    assert done["status"] == "done"
    stored = _stored(c, done)
    for secret in (*FOUND, NT_PASSWORD, TGS):
        assert secret not in stored
    artifact = json.loads((c.harness.dir / "raw" / done["id"] / "crack.json").read_text(encoding="utf-8"))
    assert artifact["cracked"] == 2 and artifact["accounts_cracked"] == ["CORP\\jdoe", "CORP\\svc_sql"]
    for secret in (*FOUND, NT_PASSWORD, TGS):
        assert secret not in str(artifact)
    # the hashes were revealed to build the request, and the read is on the log without their values
    reads = _events(c, "loot_read")
    assert len(reads) == 1 and len(reads[0]["items"]) == 2
    started = _events(c, "step_started")[0]
    assert started["hashes"] == 2 and started["modes"] == [1000, 13100] and started["rules"] is None
    for secret in (*FOUND, NT_PASSWORD, TGS):
        assert secret not in str(started)


def test_a_failed_run_leaks_no_password_and_what_it_found_is_kept(settings, runner):
    """hashcat's error output can echo a command line. The failure the plan records stars out every
    secret the run had shown by then -- the hashes, and any password found before the failure."""
    c = client(settings, runner)
    _ready(c)
    nt = _hash(c, NT_PASSWORD, "jdoe")
    seen = []

    async def failing(request, live=None):
        for state in ({"cracked": [], "attempts": [], "live": {}, "closed": False},
                      {"cracked": [{"id": item.id, "hash": item.value, "password": "Early-Pass-31337"}
                                   for item in request.hashes], "attempts": [], "live": {}, "closed": True}):
            live(dict(state))
            seen.append(dict(state))
        raise RunnerError(f"crack failed (exit 255): hashcat -m 1000 {request.hashes[0].value} {request.hashes[0].value.lower()} "
                          "Early-Pass-31337 No hashes loaded")

    runner.run_crack = failing
    done = _run(c)
    assert done["status"] == "failed" and "No hashes loaded" in done["steps"][0]["error"]
    assert "********" in done["steps"][0]["error"]
    stored = _stored(c, done)
    for secret in (NT_PASSWORD, NT_PASSWORD.upper(), "Early-Pass-31337"):
        assert secret not in stored
    # found before the failure, stored before the failure
    assert c.harness.loot.reveal([c.harness.loot.items[nt].cracked_as], "t")[0]["value"] == "Early-Pass-31337"


def test_a_summary_that_carried_a_password_is_refused(settings, runner):
    """Structural: whatever built the summary, a recovered password must not reach the plan or the
    log. (An account named like its password is a name, and is not a leak.)"""
    c = client(settings, runner)
    _ready(c)
    nt = _hash(c, NT_PASSWORD, "jdoe")
    from turboharness.playbooks import acting_crack

    original = acting_crack._summary

    def leaky(engine, plan, step, state):
        first = (state.get("cracked") or [{}])[0]
        return {**original(engine, plan, step, state), "oops": first.get("password", "")}

    acting_crack._summary = leaky
    try:
        done = _run(c)
    finally:
        acting_crack._summary = original
    assert done["status"] == "failed" and "still contains a password or a hash" in done["steps"][0]["error"]
    assert FakeRunner.FAKE_CRACK_PASSWORD not in _stored(c, done)
    assert c.harness.loot.items[nt].cracked_as          # it was stored before the summary was checked


def test_hashes_cracked_since_the_plan_was_created_are_skipped(settings, runner):
    c = client(settings, runner)
    _ready(c)
    jdoe = _hash(c, NT_PASSWORD, "jdoe")
    other = _hash(c, NT_OTHER, "alice")
    plan = _crack(c)
    c.harness.loot.import_cracked(f"{NT_PASSWORD}:password", "pot.txt", "operator")     # cracked another way
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    done = c.get(f"/api/plans/{plan['id']}").json()
    assert done["status"] == "done"
    assert [h.id for h in runner.cracks[-1].hashes] == [other]
    assert done["steps"][0]["result"]["cracked"] == 2                       # one by the other route, one here
    c.harness.loot.import_cracked(f"{NT_OTHER}:123456", "pot.txt", "operator")
    again = _run(c, loot_ids=[jdoe, other])
    assert again["status"] == "failed"
    assert "every hash this plan was created for was cracked since it was created" in again["steps"][0]["error"]


def test_more_hashes_than_one_read_allows_are_revealed_in_batches(settings, runner):
    """The depot reads at most 50 items at a time. A domain's hashes are more than that."""
    c = client(settings, runner)
    _ready(c)
    ids = [_hash(c, f"{number:032x}", f"user{number}") for number in range(120)]
    done = _run(c)
    assert done["status"] == "done", done["steps"][0].get("error")
    assert [h.id for h in runner.cracks[-1].hashes] == ids
    assert sum(len(read["items"]) for read in _events(c, "loot_read")) == 120
    assert all(len(read["items"]) <= 50 for read in _events(c, "loot_read"))
    assert done["steps"][0]["result"]["cracked"] == 120


def test_a_hash_removed_since_the_plan_was_created_does_not_fail_the_plan(settings, runner):
    c = client(settings, runner)
    _ready(c)
    gone = _hash(c, NT_PASSWORD, "jdoe")
    kept = _hash(c, NT_OTHER, "alice")
    plan = _crack(c)
    c.harness.loot.delete(gone, "operator")
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    done = c.get("/api/plans/" + plan["id"]).json()
    assert done["status"] == "done" and [h.id for h in runner.cracks[-1].hashes] == [kept]


# -- the assistant -------------------------------------------------------------------------------

def test_the_assistant_can_ask_for_a_crack_and_sees_how_far_it_is(settings, runner):
    with client(settings, runner) as c:     # the assistant's session outlives one request
        _ready(c)
        nt = _hash(c, NT_PASSWORD, "jdoe")
        session = mcp_session(c)
        asked = call(c, session, "crack", {})
        assert asked["plan_id"] and asked["status"] == "pending_approval"
        assert asked["operator_action"].startswith("Operator must approve")
        for secret in (NT_PASSWORD, FakeRunner.FAKE_CRACK_PASSWORD):
            assert secret not in str(asked)
        done = _run(c)
        status = call(c, session, "plan_status", {"plan_id": done["id"]})
        assert status["steps"][0]["result"]["cracked"] == 1 and status["steps"][0]["result"]["hashes"] == 1
        assert status["steps"][0]["progress"]["status"] == "exhausted"
        listed = call(c, session, "loot_list", {"kind": "hash", "search": "jdoe"})
        assert listed["items"][0]["cracked"] is True and listed["items"][0]["loot_id"] == nt
        refused = call(c, session, "crack", {"kinds": ["nope"]})
        assert "unknown hash type" in refused["error"]


def test_the_cracking_tab_lists_the_plans_with_counts_only(settings, runner):
    c = client(settings, runner)
    _ready(c)
    _hash(c, NT_PASSWORD, "jdoe")
    done = _run(c)
    tab = c.get("/api/cracking").json()
    assert tab["running"] is False and [p["id"] for p in tab["plans"]] == [done["id"]]
    assert tab["plans"][0]["progress"] == {"percent": None, "task": None}     # not running: nothing live
    assert tab["to_crack"]["nt"] == {"hashes": 1, "cracked": 1, "left": 0}
    for secret in (*FOUND, NT_PASSWORD):
        assert secret not in str(tab)
    assert Path(c.harness.dir / "raw" / done["id"] / "crack.json").exists()
