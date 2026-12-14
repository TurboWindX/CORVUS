import asyncio

from turboharness.proposer import FINISHED, KICKOFF, Proposer
from turboharness.tools import nmap

from test_api import PASSPHRASE, client, sign_in


def settle(c, plan_id: str) -> None:
    for _ in range(400):
        if c.get(f"/api/plans/{plan_id}").json()["status"] in ("done", "failed", "cancelled"):
            return
    raise AssertionError("plan did not finish")


def test_progress_is_read_from_nmap_commentary():
    live = nmap.new_live()
    for line in (
        "Starting Nmap 7.95 ( https://nmap.org )",
        "Discovered open port 445/tcp on 10.213.77.10",
        "Discovered open port 445/tcp on 10.213.77.10",  # said twice, counted once
        "Discovered open port 88/tcp on 10.213.77.10",
        "Discovered open port 80/tcp on not-an-address",
        "Discovered open port 99999/tcp on 10.213.77.11",
        "Discovered open port 80/tcp on 10.213.77.11; rm -rf /",
        "SYN Stealth Scan Timing: About 43.20% done; ETC: 15:02 (0:00:08 remaining)",
        "Completed SYN Stealth Scan against 10.213.77.10 in 12.31s (4 hosts left)",
        "<script>alert(1)</script> Timing: About 99% done",
    ):
        nmap.read_live(line, live)
    assert live == {"percent": 43.2, "task": "SYN Stealth Scan", "open": {"10.213.77.10": [445, 88], "10.213.77.11": []},
                    "finished": ["10.213.77.10"]}
    discovery = nmap.NmapRequest(mode="host_discovery", targets=["10.213.77.0/24"])
    ports = nmap.NmapRequest(mode="port_scan", targets=["10.213.77.10"])
    assert "-v" not in nmap.live_flags(discovery) and "-v" in nmap.live_flags(ports)


def test_mission_follows_the_numbers(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    headers = {"X-Operator-Token": c.token}
    start = c.get("/api/mission").json()
    # a client engagement with no authorization recorded: a reminder in setup, the work can still start
    assert start["setup"]["ready"] is True and start["setup"]["ok"] is False
    assert start["hosts"] == []  # nothing discovered yet, so the ledger is empty
    step = next(s for s in start["suggestions"] if s["kind"] == "plan")
    assert step["targets"] == ["10.213.77.0/24"] and step["ports"] == "top" and "disabled" not in step
    assert not any("finding" in s["label"].lower() for s in start["suggestions"])  # no findings move before anything is live
    assert [chip["label"] for chip in start["chips"]][:1] == ["Scan the scope"]

    plan = c.post("/api/plans", json={"targets": step["targets"], "ports": step["ports"]}, headers=headers).json()
    waiting = c.get("/api/mission").json()
    assert waiting["waiting"] == [plan["id"]]
    # one plan at a time from the panel: every scan suggestion is gated while one is in flight
    assert all(s.get("disabled") for s in waiting["suggestions"] if s["kind"] == "plan")

    c.post(f"/api/plans/{plan['id']}/approve", headers=headers)
    settle(c, plan["id"])
    after = c.get("/api/mission").json()
    assert after["discovery"]["live"] == 3 and "3 live host(s)" in after["discovery"]["line"]
    assert {h["address"] for h in after["hosts"]} == {"10.213.77.10", "10.213.77.11", "10.213.77.12"}
    # every live host carries, in its ledger, the discovery that found it
    assert all(h["attempts"] and h["attempts"][0]["plan"] == plan["id"] for h in after["hosts"])
    deeper = next(s for s in after["suggestions"] if s["kind"] == "plan" and s["ports"] == "all")
    assert deeper["targets"] == ["10.213.77.10", "10.213.77.11", "10.213.77.12"]
    assert "What next?" in [chip["label"] for chip in after["chips"]]

    c.post("/api/killswitch", json={"engaged": True}, headers=headers)
    killed = c.get("/api/mission").json()
    assert killed["setup"]["ready"] is False
    assert all(s["disabled"] == "Nothing can be sent yet." for s in killed["suggestions"] if s["kind"] == "plan")


def test_a_running_step_shows_on_the_graph_and_can_be_stopped(settings):
    from conftest import FakeRunner

    class Slow(FakeRunner):
        async def run_nmap(self, request, progress=None):
            if request.mode is nmap.NmapMode.port_scan:
                progress({"percent": 43.2, "task": "SYN Stealth Scan", "open": {"10.213.77.10": [80, 445]}, "finished": []})
                await asyncio.sleep(30)
            return await super().run_nmap(request, progress)

    c = client(settings, Slow())
    sign_in(c)
    headers = {"X-Operator-Token": c.token}
    with c:
        plan = c.post("/api/plans", json={"targets": ["10.213.77.0/24"]}, headers=headers).json()
        assert c.get("/api/graph").json()["activity"] == []
        c.post(f"/api/plans/{plan['id']}/approve", headers=headers)
        for _ in range(200):
            graph = c.get("/api/graph").json()
            if graph["activity"] and graph["activity"][0]["mode"] == "port_scan" and graph["activity"][0]["percent"]:
                break
        entry = graph["activity"][0]
        assert entry["percent"] == 43.2 and entry["open_ports_seen"] == 2 and entry["target_count"] == 3
        nodes = {node["id"]: node for node in graph["nodes"]}
        assert nodes["host:10.213.77.10"]["activity"]["mode"] == "port_scan" and nodes["host:10.213.77.10"]["live_ports"] == 2
        assert nodes["host:10.213.77.10"]["open_ports"] == 0  # seen, not stored: the result is not in yet
        assert nodes["vantage:runner"]["activity"]["plan"] == plan["id"]

        assert c.post(f"/api/plans/{plan['id']}/cancel").status_code == 401
        stopped = c.post(f"/api/plans/{plan['id']}/cancel", headers=headers).json()
        assert stopped["status"] == "cancelled"
        assert c.get("/api/graph").json()["activity"] == []
        assert c.post(f"/api/plans/{plan['id']}/cancel", headers=headers).status_code == 409


def test_the_assistant_speaks_first_only_when_it_may(settings, runner):
    c = client(settings.model_copy(update={"assistant_url": "http://assistant.invalid"}), runner)
    sent, state = [], {"signed_in": True, "busy": False, "conversation": False, "problem": ""}

    async def call(method, path, **kwargs):
        if path == "/state":
            return dict(state)
        sent.append(kwargs["json"])
        return {"started": True}

    proposer = Proposer(c.harness, call, debounce=0)

    def go() -> bool:
        return asyncio.run(proposer.round())

    assert not go() and "operator" in proposer.last  # nobody has logged in: the subscription is not spent
    proposer.operator_arrived()
    state["signed_in"] = False
    assert not go() and proposer.last == "assistant not signed in"
    state["signed_in"] = True
    assert go() and sent == [{"text": KICKOFF, "origin": "harness"}]  # the engagement was opened
    assert not go() and len(sent) == 1  # said once

    sign_in(c)
    headers = {"X-Operator-Token": c.token}
    plan = c.post("/api/plans", json={"targets": ["10.213.77.0/24"]}, headers=headers).json()
    assert not go()  # a plan waiting for approval is not news
    with c:
        c.post(f"/api/plans/{plan['id']}/approve", headers=headers)
        settle(c, plan["id"])
    state["busy"] = True
    assert not go() and "busy" in proposer.last  # it waits for the assistant to finish
    state["busy"] = False
    # after a scan the nudge says where the work stands in the assessment loop, and that a check
    # for one vulnerability is not due yet (the cheapest steps come first)
    assert go() and sent[-1]["text"].startswith(FINISHED.format(plans=f"Plan {plan['id']} (done)"))
    assert "not due yet" in sent[-1]["text"] and sent[-1]["origin"] == "harness"
    assert not go()
    kinds = [record["kind"] for record in c.harness.evidence.read()]
    assert kinds.count("assistant_nudge") == 2

    c.post("/api/killswitch", json={"engaged": True}, headers=headers)
    proposer._finished.append(plan["id"])
    assert not go() and proposer.last == "kill switch engaged"
    c.post("/api/killswitch", json={"engaged": False}, headers=headers)
    proposer.set_enabled(False)
    assert not go() and proposer.last == "switched off" and proposer._finished == []
    assert Proposer(c.harness, call).enabled is False  # the choice is kept across restarts

    # the operator spoke before the opening speech could be made: no speech on top
    fresh = client(settings.model_copy(update={"assistant_url": "http://assistant.invalid", "data_dir": settings.data_dir / "b"}), runner)
    late = Proposer(fresh.harness, call)
    late.operator_arrived()
    state["conversation"] = True
    count = len(sent)
    assert not asyncio.run(late.round()) and late.kicked_off and len(sent) == count


def test_authorization_is_context_for_the_record_not_a_permission(settings, runner):
    import pytest
    import yaml

    from test_api import rpc
    from turboharness.policy.scope import ScopeConfig

    file = settings.engagement_dir / "scope.yaml"
    plain = file.read_text(encoding="utf-8")

    c = client(settings, runner)  # a client engagement that records none: said, not hidden
    setup = c.get("/api/mission").json()["setup"]
    assert setup["ready"] is True and setup["ok"] is False
    assert [x["ok"] for x in setup["checks"] if x["label"].startswith("Authorization")] == [False]
    assert c.harness.resume_brief()["engagement"]["authorization"] is None

    file.write_text(plain + """
authorization:
  purpose: Security audit of the Active Directory of Example Corp
  authorized_by: J. Doe, CISO, Example Corp
  reference: RoE 2026-014
""", encoding="utf-8")
    c = client(settings, runner)
    setup = c.get("/api/mission").json()["setup"]
    assert setup["ok"] is True
    brief = c.harness.resume_brief()["engagement"]
    assert brief["kind"] == "client" and brief["authorization"]["reference"] == "RoE 2026-014" and "allows nothing" in brief["note"]
    assert c.get("/api/engagement").json()["authorization"]["authorized_by"] == "J. Doe, CISO, Example Corp"
    # it changes no verdict: an excluded address stays denied, an unknown one stays unknown
    sign_in(c)
    plan = c.post("/api/plans", json={"targets": ["10.213.77.1", "192.0.2.7"]}, headers={"X-Operator-Token": c.token}).json()
    assert plan["status"] == "blocked"

    base = yaml.safe_load(plain)
    for bad in ({"purpose": "two" + chr(10) + "lines"}, {"purpose": "x" * 301}, {"allow": "everything"}):
        with pytest.raises(ValueError):
            ScopeConfig(**{**base, "authorization": bad})


def _nudges(settings, runner, assistant) -> tuple:
    """A proposer wired to a recording assistant, with an operator present and the assistant idle."""
    c = client(settings.model_copy(update={"assistant_url": "http://assistant.invalid"}), runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    # These tests supply the complete batch. test_proposer covers the wait for more completions.
    proposer = Proposer(c.harness, assistant.call, debounce=0)
    proposer.operator_arrived()
    return c, proposer


def _said(assistant, proposer, plans) -> str:
    """Let the proposer speak about `plans`, and return what it said."""
    proposer._finished[:] = list(plans)
    count = len(assistant.sent)
    assert asyncio.run(proposer.round()), proposer.last
    assert len(assistant.sent) == count + 1
    return assistant.sent[-1]["text"]


class _Assistant:
    def __init__(self) -> None:
        self.sent: list[dict] = []

    async def call(self, method, path, **kwargs):
        if path == "/state":
            return {"signed_in": True, "busy": False, "conversation": False, "problem": ""}
        self.sent.append(kwargs["json"])
        return {"started": True}


def test_the_nudge_after_a_plan_says_what_it_left_and_what_reads_it(settings, runner):
    """Scans keep the scan's message. Anything else is told by what it stored, so the cheap chains
    (roast, crack, use; collect, read the map) do not wait for the assistant to think of them."""
    from test_crack_e2e import NT_PASSWORD, TGS, _crack, _hash, _run

    assistant = _Assistant()
    c, proposer = _nudges(settings, runner, assistant)
    jdoe = _hash(c, NT_PASSWORD, "jdoe")
    _hash(c, TGS, "svc_sql", "krb5tgs_rc4")

    roast = _crack(c, loot_ids=[jdoe])            # stands in for any plan that leaves a hash behind
    text = _said(assistant, proposer, [roast["id"]])
    plans = f"Plan {roast['id']} (pending_approval)"
    assert text.startswith(f"[From the harness, not typed by the operator.] {plans} finished. ")
    assert "Read how it ended with plan_status" in text  # it has not run: nothing is claimed about what it stored
    assert "2 uncracked hashes are in the depot, and nothing logs in with a hash of a password: propose crack" in text
    assert NT_PASSWORD not in text and TGS not in text

    done = _run(c)                                 # the crack plan itself, finished
    text = _said(assistant, proposer, [done["id"]])
    assert f"2 of the 2 hashes it was given are cracked and in the depot. Ask escalation_paths." in text
    assert "uncracked hashes" not in text          # what it left is what there is: nothing
    assert "first route" in text or "every step automated" in text and "playbook" in text

    scan = c.post("/api/plans", json={"targets": ["10.213.77.0/24"]}, headers={"X-Operator-Token": c.token}).json()
    text = _said(assistant, proposer, [scan["id"]])
    assert text.startswith(FINISHED.format(plans=f"Plan {scan['id']} (pending_approval)"))


def test_the_nudge_after_a_machine_account_a_kept_write_and_a_ticket(settings, runner):
    """The three plans of a resource-based delegation each say what runs next, in order."""
    assistant = _Assistant()
    c, proposer = _nudges(settings, runner, assistant)
    token = {"X-Operator-Token": c.token}

    def run(path, body):
        plan = c.post(path, json=body, headers=token).json()
        c.post(f"/api/plans/{plan['id']}/approve", headers=token)
        settle(c, plan["id"])
        return plan["id"]

    login = {"dc_ip": "10.213.77.10", "domain": "corp.example", "username": "jdoe",
             "credential_id": c.post("/api/loot", json={"kind": "password", "value": "LowPriv-P@ss!",
                                                        "account": "jdoe", "realm": "corp.example"},
                                     headers=token).json()["id"]}
    text = _said(assistant, proposer, [run("/api/addcomputer", login)])
    assert "machine account DESKTOP-ABCD1234$ is in the domain and its password is in the depot" in text
    assert "rbcd and keep=true" in text and "then delegation constrained" in text and "rbcd_remove" in text
    assert "LowPriv-P@ss!" not in text and "Xk9_pQ2rS7tUvW3z" not in text

    kept = dict(login, operation="rbcd", delegate_from="DESKTOP-ABCD1234$", delegate_to="WS01$", keep=True)
    text = _said(assistant, proposer, [run("/api/delegation", kept)])
    assert "WS01$ now trusts DESKTOP-ABCD1234$" in text and "delegation constrained, logged in as DESKTOP-ABCD1234$" in text

    ticket = dict(login, operation="constrained", impersonate="administrator", spn="cifs/ws01.corp.example")
    text = _said(assistant, proposer, [run("/api/delegation", ticket)])
    assert "service ticket is in the depot" in text and "by ticket_id" in text

    closed = dict(login, operation="rbcd_remove", delegate_from="DESKTOP-ABCD1234$", delegate_to="WS01$")
    text = _said(assistant, proposer, [run("/api/delegation", closed)])
    assert "kept on purpose" not in text and "service ticket" not in text

    gone = dict(login, operation="delete", computer_name="desktop-abcd1234")
    text = _said(assistant, proposer, [run("/api/addcomputer", gone)])
    assert "is out of the domain" in text and "is in the domain and its password" not in text


def test_a_name_that_is_not_a_name_is_never_quoted_back(settings, runner):
    """What a tool reports about a target is the target's text: a value outside the alphabet a name
    may use is dropped from the nudge, not quoted into it."""
    assistant = _Assistant()
    c, proposer = _nudges(settings, runner, assistant)
    token = {"X-Operator-Token": c.token}
    loot = c.post("/api/loot", json={"kind": "password", "value": "LowPriv-P@ss!", "account": "jdoe",
                                     "realm": "corp.example"}, headers=token).json()["id"]
    made = c.post("/api/addcomputer", json={"dc_ip": "10.213.77.10", "domain": "corp.example",
                                            "username": "jdoe", "credential_id": loot}, headers=token).json()
    c.post(f"/api/plans/{made['id']}/approve", headers=token)
    settle(c, made["id"])
    plan = c.harness.store.plans[made["id"]]
    plan.steps[0].result = {**plan.steps[0].result, "computer": "EVIL $(shutdown now)$"}
    text = _said(assistant, proposer, [made["id"]])
    assert "shutdown" not in text and "is in the domain and its password" not in text


def test_the_nudge_after_a_coercion_says_what_to_dump(settings, runner):
    """A coercion captures nothing itself: the nudge says where the authentication went and what
    reads what it left there."""
    assistant = _Assistant()
    c, proposer = _nudges(settings, runner, assistant)
    token = {"X-Operator-Token": c.token}
    loot = c.post("/api/loot", json={"kind": "password", "value": "LowPriv-P@ss!", "account": "jdoe",
                                     "realm": "corp.example"}, headers=token).json()["id"]
    plan = c.post("/api/coerce", json={"victim": "10.213.77.10", "listener_ip": "10.213.77.11",
                                       "domain": "corp.example", "username": "jdoe", "credential_id": loot},
                  headers=token).json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=token)
    settle(c, plan["id"])
    text = _said(assistant, proposer, [plan["id"]])
    assert "authenticated toward 10.213.77.11" in text and "propose lsass there" in text
    assert "PIPE" not in text and "LowPriv-P@ss!" not in text


def test_a_plan_that_came_back_with_nothing_says_so(settings, runner):
    """These tools print a refused login and exit 0: done with an empty result must not read as
    'there was nothing to find'."""
    assistant = _Assistant()
    c, proposer = _nudges(settings, runner, assistant)
    token = {"X-Operator-Token": c.token}
    loot = c.post("/api/loot", json={"kind": "password", "value": "LowPriv-P@ss!", "account": "jdoe",
                                     "realm": "corp.example"}, headers=token).json()["id"]

    async def nothing(request):
        return []                       # what a refused replication parses to
    runner.run_dcsync = nothing
    plan = c.post("/api/dcsync", json={"domain_controller_ip": "10.213.77.10", "domain": "corp.example",
                                       "username": "jdoe", "credential_id": loot}, headers=token).json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=token)
    settle(c, plan["id"])
    done = c.get(f"/api/plans/{plan['id']}").json()
    assert done["status"] == "done", done.get("note") or done["steps"][0]
    assert done["steps"][0]["result"].get("accounts") == 0
    assert done["steps"][0]["result"]["came_back_empty"] == "account hashes"
    assert "came back with no account hashes" in done["note"] and "refused" in done["note"]
    assert '"came_back_empty": "account hashes"' in (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    text = _said(assistant, proposer, [plan["id"]])
    assert "came back with no account hashes" in text and "do not propose the same plan again" in text
    assert "It stored what it found in the depot" not in text
    # and it is not the objective: an empty dump is not domain admin
    c.harness.directory.import_archive(__import__("test_directory", fromlist=["collection"]).collection(rights=True),
                                       "bh.zip", "operator")
    assert c.harness.objective()["reached"] is False

    # a spray that finds no valid password found an answer: nothing is said
    from turboharness.playbooks.engine import _came_back_empty
    assert _came_back_empty("spray", {"valid": 0, "accounts": []}) == ""
    assert _came_back_empty("dcsync", {"accounts": 3}) == "" and _came_back_empty("lsass", {"accounts": []}) == "credentials"


def test_the_nudge_after_a_sql_server_operation_gives_the_order(settings, runner):
    from test_mission import _Assistant, _nudges, _said
    assistant = _Assistant()
    c, proposer = _nudges(settings, runner, assistant)
    token = {"X-Operator-Token": c.token}
    loot = c.post("/api/loot", json={"kind": "password", "value": "LowPriv-P@ss!", "account": "sql_svc",
                                     "realm": "corp.example"}, headers=token).json()["id"]

    def run(operation, **extra):
        plan = c.post("/api/mssql", json={"operation": operation, "host": "10.213.77.10", "username": "sql_svc",
                                          "domain": "corp.example", "credential_id": loot, **extra},
                      headers=token).json()
        c.post(f"/api/plans/{plan['id']}/approve", headers=token)
        settle(c, plan["id"])
        return _said(assistant, proposer, [plan["id"]])

    assert "can become a sysadmin" in run("priv") and "mssql privesc" in assistant.sent[-1]["text"]
    assert "left so on purpose" in run("privesc") and "operation rollback" in assistant.sent[-1]["text"]
    assert "reaches 1 linked server(s)" in run("links")
    text = run("exec", command="whoami")
    assert "the target's text" in text and "network service" not in text and "LowPriv-P@ss!" not in text


def test_the_nudge_after_a_ticket_request_and_the_three_reads(settings, runner):
    from test_mission import _Assistant, _nudges, _said
    assistant = _Assistant()
    c, proposer = _nudges(settings, runner, assistant)
    token = {"X-Operator-Token": c.token}

    def run(path, body):
        plan = c.post(path, json=body, headers=token).json()
        c.post(f"/api/plans/{plan['id']}/approve", headers=token)
        settle(c, plan["id"])
        return _said(assistant, proposer, [plan["id"]])

    loot = c.post("/api/loot", json={"kind": "key", "value": "f" * 64, "account": "svc_web",
                                     "realm": "corp.example"}, headers=token).json()["id"]
    text = run("/api/gettgt", {"dc_ip": "10.213.77.10", "domain": "corp.example",
                               "username": "svc_web", "credential_id": loot})
    assert "A ticket-granting ticket for that account is in the depot" in text and "by ticket_id" in text
    text = run("/api/nxc_reads", {"host": "10.213.77.10", "module": "webdav"})
    assert "WebClient runs on that host" in text and "HTTP relay" in text
    text = run("/api/nxc_reads", {"host": "10.213.77.10", "module": "pre2k"})
    assert "1 pre-created computer account(s) accepted their default password" in text and "oldws01" not in text
    text = run("/api/nxc_reads", {"host": "10.213.77.10", "module": "timeroast"})
    assert "1 SNTP-MS hash(es)" in text and "do not propose crack" in text
    assert "sntp-ms" not in text
