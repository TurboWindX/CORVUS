"""tools/resolver.py and the runner's resolve job, then the plan end to end.

nmap's output in the fixtures is its own, read off a list scan run in the runner image (nmap 7.95)
against a public resolver. No lab was available: the names are a lab's names only in shape.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

# importing the API makes every acting tool available
from turboharness.api import app as _app  # noqa: F401
import turboharness.runner as runner_module
from turboharness.policy.scope import ActionClass
from turboharness.runner import create_runner_app
from turboharness.tools import resolver

from test_api import PASSPHRASE, call, client, mcp_session, sign_in
from test_directory import collection, sid
from test_mission import settle

DC = "10.213.77.10"  # inside the test engagement's scope


def _req(**kw) -> resolver.ResolveRequest:
    base = dict(nameserver=DC, names=["web01.corp.local", "file01.corp.local"])
    base.update(kw)
    return resolver.ResolveRequest(**base)


NMAP = """Starting Nmap 7.95 ( https://nmap.org ) at 2026-12-09 02:17 UTC
Failed to resolve "no-such-host.invalid".
Nmap scan report for web01.corp.local (10.213.77.10)
Other addresses for web01.corp.local (not scanned): 10.213.77.99
Nmap scan report for file01.corp.local (10.213.77.11)
rDNS record for 10.213.77.11: file01.corp.local
Nmap scan report for localhost (127.0.0.1)
Other addresses for localhost (not scanned): ::1
Nmap done: 4 IP addresses (0 hosts up) scanned in 0.19 seconds
"""

NOTHING = """Starting Nmap 7.95 ( https://nmap.org ) at 2026-12-09 02:17 UTC
Failed to resolve "web01.corp.local".
Failed to resolve "file01.corp.local".
Nmap done: 0 IP addresses (0 hosts up) scanned in 13.17 seconds
"""


# -- the command nmap is given -------------------------------------------------------------------

def test_the_list_scan_resolves_with_the_nameserver_and_sends_nothing_to_the_hosts():
    argv = resolver.build_argv(_req())
    assert argv == ["nmap", "-sL", "--dns-servers", DC, "web01.corp.local", "file01.corp.local"]
    assert "-Pn" not in argv and "-sS" not in argv and "-n" not in argv  # no host is probed, names are resolved
    assert resolver.ACTION_CLASS is ActionClass.active_safe


def test_a_name_is_a_name_and_never_an_nmap_target():
    """Each name goes on nmap's command line, and an nmap target can be a range, a wildcard, a
    list, an octet or an address. The names come from a collection: the client's data."""
    for bad in ("10", "127.1", "10.213.77.0/24", "10.213.77.10-20", "*.corp.local", "a,10.0.0.1",
                "-x.corp.local", "ws01", "a_b.corp.local", "ws01\n-x", "ws01.corp.local\x00",
                "x" * 64 + ".corp.local", "10.0.0.1", "10.1.2.3.", "a..b.local", "a.b.local\n",
                "a.b.local,x", "[aaaa::1]", "a.b.local:53"):
        with pytest.raises(ValidationError):
            _req(names=[bad])
    assert _req(names=["WEB01.Corp.Local"]).names == ["web01.corp.local"]  # as the directory holds it, asked in lower case
    with pytest.raises(ValidationError, match="each name once"):
        _req(names=["web01.corp.local", "WEB01.CORP.LOCAL"])
    with pytest.raises(ValidationError):
        _req(names=[])


def test_the_nameserver_is_an_address_and_the_spec_round_trips():
    for bad in ("dc01", "10.0.0.1/24", ""):
        with pytest.raises(ValidationError, match="domain controller's IP address"):
            _req(nameserver=bad)
    spec = resolver.ResolveSpec(dc_ip=DC, names=["web01.corp.local"])
    assert spec.action_class() is ActionClass.active_safe
    request = spec.to_request()
    assert request.nameserver == DC and request.names == ["web01.corp.local"]
    assert resolver.valid_name("ws01.corp.local") and not resolver.valid_name("10.0.0.0/8")


def test_the_shown_command_names_a_few_and_counts_the_rest():
    shown = resolver.render_command(_req())
    assert shown == f"nmap -sL --dns-servers {DC} web01.corp.local file01.corp.local"
    many = resolver.render_command(_req(names=[f"c{n}.corp.local" for n in range(9)]))
    assert many == f"nmap -sL --dns-servers {DC} c0.corp.local c1.corp.local c2.corp.local c3.corp.local c4.corp.local ... (9 names)"


# -- reading nmap's output -----------------------------------------------------------------------

def test_what_nmap_resolved_is_read_back_per_name_asked():
    out = resolver.parse_output(NMAP, ["web01.corp.local", "file01.corp.local", "no-such-host.invalid", "localhost"])
    assert out["addresses"] == {"web01.corp.local": ["10.213.77.10", "10.213.77.99"],  # the reported one first
                                "file01.corp.local": ["10.213.77.11"],
                                "localhost": ["127.0.0.1"]}                            # ::1 is not an address to scan
    assert out["unresolved"] == ["no-such-host.invalid"]
    assert out["not_found"] == ["no-such-host.invalid"] and out["nothing_answered"] is False
    # a name that was not asked for is not taken, whatever nmap printed about it
    assert "localhost" not in resolver.parse_output(NMAP, ["web01.corp.local"])["unresolved"]


def test_a_nameserver_that_answered_nothing_is_said_apart_from_names_it_does_not_know():
    out = resolver.parse_output(NOTHING, ["web01.corp.local", "file01.corp.local"])
    assert out["addresses"] == {} and len(out["not_found"]) == 2 and out["nothing_answered"] is True
    assert out["not_found"] == ["file01.corp.local", "web01.corp.local"]


def test_the_answer_is_taken_as_addresses_or_not_at_all():
    """The runner's answer crossed a network: what is not an IPv4 address of a valid name is dropped."""
    assert resolver.safe_addresses({
        "web01.corp.local": ["10.0.0.5", "not-an-ip", "fe80::1", 7], "bad name!": ["10.0.0.6"],
        "x": "nope", "dc01.corp.local": [], "FILE01.Corp.Local": ["10.0.0.7"],
    }) == {"web01.corp.local": ["10.0.0.5"], "file01.corp.local": ["10.0.0.7"]}
    assert resolver.safe_addresses(None) == {} and resolver.safe_addresses([]) == {}


# -- through the real runner app -----------------------------------------------------------------

class _Proc:
    def __init__(self, stdout: str):
        self.returncode = 0
        self._out = stdout.encode("utf-8")

    async def communicate(self):
        return self._out, b""


def _runner(settings, monkeypatch, answer: str):
    spawns: list[dict] = []

    async def fake_exec(*argv, **kwargs):
        spawns.append({"argv": list(argv), **kwargs})
        return _Proc(answer)

    monkeypatch.setattr(runner_module.asyncio, "create_subprocess_exec", fake_exec)

    async def gate():
        return {"locked": True, "selected": "10.213.77.0/24", "interface": "eth1", "problem": "", "generation": 1}

    async def table():
        return [{"dst": "10.213.77.0/24", "dev": "eth1"}]

    return TestClient(create_runner_app(settings, gate=gate, routes=table)), spawns


def _finish(c, body):
    with c:
        created = c.post("/resolve", json=body)
        assert created.status_code == 200, created.text
        for _ in range(200):
            state = c.get(f"/jobs/{created.json()['id']}").json()
            if state["status"] != "running":
                return state
    raise AssertionError("the job did not end")


def test_a_resolve_job_hands_back_the_addresses(settings, monkeypatch):
    c, spawns = _runner(settings, monkeypatch, NMAP)
    request = _req(names=["web01.corp.local", "file01.corp.local", "no-such-host.invalid"])
    state = _finish(c, request.model_dump(mode="json"))
    assert state["status"] == "done", state.get("stderr")
    assert state["resolve"] == {
        "addresses": {"web01.corp.local": ["10.213.77.10", "10.213.77.99"], "file01.corp.local": ["10.213.77.11"]},
        "unresolved": ["no-such-host.invalid"], "not_found": ["no-such-host.invalid"], "nothing_answered": False,
    }
    (spawn,) = spawns
    assert spawn["argv"] == resolver.build_argv(request)
    assert not Path(spawn["cwd"]).exists()  # the workspace is shredded like every job's


def test_nothing_answered_is_a_finished_job_that_says_so(settings, monkeypatch):
    c, _ = _runner(settings, monkeypatch, NOTHING)
    state = _finish(c, _req(names=["web01.corp.local"]).model_dump(mode="json"))
    assert state["status"] == "done" and state["resolve"]["nothing_answered"] is True


def test_resolve_asks_only_the_domain_controller_and_it_must_be_an_address_in_scope(settings, monkeypatch):
    c, _ = _runner(settings, monkeypatch, NMAP)
    # sent raw: the model would refuse to build such a request at all, and the runner refuses it again
    hostname = {"nameserver": "dc01.corp.local", "names": ["web01.corp.local"]}
    away = {"nameserver": "10.9.9.9", "names": ["web01.corp.local"]}
    with c:
        refused = c.post("/resolve", json=hostname)
        denied = c.post("/resolve", json=away)
    assert refused.status_code == 422 and "IP address" in refused.text
    # outside the engagement's networks: the egress lock has no route for it through the locked adapter
    assert denied.status_code in (403, 409), denied.text


# -- as a plan, end to end -----------------------------------------------------------------------

def _ready(c) -> None:
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    c.harness.directory.import_archive(collection(rights=True), "bh.zip", "operator")


def _resolve(c, **body) -> dict:
    created = c.post("/api/directory/resolve", json={"domain_controller_ip": DC, **body}, headers=_h(c))
    assert created.status_code == 200, created.text
    return created.json()


def _h(c):
    return {"X-Operator-Token": c.token}


def _run(c, **body) -> dict:
    plan = _resolve(c, **body)
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    return c.get("/api/plans/" + plan["id"]).json()


def test_the_plan_takes_every_computer_without_an_address_and_names_the_command(settings, runner):
    c = client(settings, runner)
    _ready(c)
    plan = _resolve(c)
    assert plan["kind"] == "resolve" and plan["action_class"] == "active_safe" and plan["status"] == "pending_approval"
    assert plan["steps"][0]["acting"]["names"] == ["dc01.corp.local", "file01.corp.local", "web01.corp.local"]
    assert plan["steps"][0]["command"] == f"nmap -sL --dns-servers {DC} dc01.corp.local file01.corp.local web01.corp.local"
    assert runner.resolves == []  # nothing was asked before approval
    refused = c.post("/api/directory/resolve", json={"domain_controller_ip": "dc01"}, headers=_h(c))
    assert refused.status_code == 422 and "IP address" in refused.json()["detail"]


def test_the_computers_get_their_addresses_and_the_summary_compares_them_with_the_scan(settings, runner):
    """The owner's diagnosis of a run that found no first credential: "we haven't even found all
    the hosts". The directory knows them; after this the harness lists the ones never scanned."""
    c = client(settings, runner)
    _ready(c)
    before = c.harness.directory_summary()
    assert before["addresses"] == {"computers": 3, "resolved": 0, "unresolved": {"total": 3, "names": [
        "DC01.CORP.LOCAL", "FILE01.CORP.LOCAL", "WEB01.CORP.LOCAL"]}}
    assert before["computers"]["unscanned"] == {"total": 0, "addresses": [], "sample": []}

    done = _run(c)
    assert done["status"] == "done", done["steps"][0].get("error") or done.get("note")
    assert runner.resolves[-1].nameserver == DC
    result = done["steps"][0]["result"]
    assert (result["asked"], result["resolved"], result["not_found"], result["nothing_answered"]) == (3, 3, 0, False)
    ad = c.harness.directory
    assert ad.data["objects"][sid(2001)]["address"] == "10.213.77.10"
    assert ad.data["objects"][sid(2000)]["address"] == "10.9.9.9"
    assert ad.computer_view(sid(2002))["address"] == "10.213.77.11"

    # the host list learns the addresses without being told the hosts are up: a scan says that
    assert c.harness.store.hosts["10.213.77.11"]["state"] == "unknown"
    assert "file01" in c.harness.store.hosts["10.213.77.11"]["hostnames"]
    assert "web01" in c.harness.store.hosts["10.213.77.10"]["hostnames"]
    assert "dc01" in c.harness.store.hosts["10.9.9.9"]["hostnames"]

    summary = c.harness.directory_summary()
    assert summary["addresses"]["resolved"] == 3 and summary["addresses"]["unresolved"]["total"] == 0
    assert summary["computers"]["with_address"] == 3
    # never port-scanned and in scope: two addresses, ready for a scan. DC01 is outside the scope.
    assert summary["computers"]["unscanned"]["addresses"] == ["10.213.77.10", "10.213.77.11"]
    assert summary["computers"]["outside_scope"] == {"total": 1, "computers": ["DC01.CORP.LOCAL (10.9.9.9)"]}

    kinds = [record["kind"] for record in c.harness.evidence.read()]
    assert "directory_resolved" in kinds
    artifact = json.loads((c.harness.dir / "raw" / done["id"] / "resolve.json").read_text(encoding="utf-8"))
    assert artifact["resolved"] == 3 and artifact["unscanned"]["total"] == 2


def test_a_computer_that_was_port_scanned_is_not_listed_to_scan_again(settings, runner):
    c = client(settings, runner)
    _ready(c)
    c.harness.store.hosts["10.213.77.10"] = {
        "address": "10.213.77.10", "state": "up", "mac": "", "hostnames": ["web01.corp.local"],
        "ports": {"445/tcp": {"port": 445, "protocol": "tcp", "state": "open"}}, "first_seen": "", "sources": [],
    }
    _run(c)
    assert c.harness.directory_summary()["computers"]["unscanned"]["addresses"] == ["10.213.77.11"]


def test_the_routes_get_a_hosts_address_from_the_directory_when_no_scan_found_it(settings, runner):
    c = client(settings, runner)
    _ready(c)
    c.harness.loot.add_manual("hash", "8846f7eaee8fb117ad06bdd830b7586c", account="alice", realm="CORP", hash_type="nt")
    def file01_session():
        # the route over FILE01's LAPS password: its last step dumps the session on FILE01
        route = next(p for p in c.harness.escalation_paths()["paths"] if [s["type"] for s in p["steps"]] == ["laps", "session"])
        return route["steps"][1]

    step = file01_session()
    assert "host" not in step["arguments"] and any(line.startswith("host:") for line in step["to_supply"])
    _run(c)
    step = file01_session()
    assert step["arguments"]["host"] == "10.213.77.11" and not any(line.startswith("host:") for line in step["to_supply"])


def test_once_every_computer_has_an_address_only_a_refresh_asks_again(settings, runner):
    c = client(settings, runner)
    _ready(c)
    _run(c)
    again = c.post("/api/directory/resolve", json={"domain_controller_ip": DC}, headers=_h(c))
    assert again.status_code == 422 and "every collected computer already has an address" in again.json()["detail"]
    refreshed = _resolve(c, refresh=True)
    assert len(refreshed["steps"][0]["acting"]["names"]) == 3
    # a collection with nothing loaded has nothing to resolve
    empty = client(settings.model_copy(update={"data_dir": settings.data_dir / "empty"}), runner)
    sign_in(empty)
    refused = empty.post("/api/directory/resolve", json={"domain_controller_ip": DC}, headers=_h(empty))
    assert refused.status_code == 422 and "needs a directory collection first" in refused.json()["detail"]


def test_names_that_are_not_computer_names_are_left_out_and_said(settings, runner):
    c = client(settings, runner)
    _ready(c)
    c.harness.directory.data["objects"][sid(2003)] = {"t": "computer", "name": "ODD HOST.CORP.LOCAL", "domain": "CORP.LOCAL"}
    plan = _resolve(c)
    assert plan["steps"][0]["acting"]["names"] == ["dc01.corp.local", "file01.corp.local", "web01.corp.local"]
    assert "1 names were not asked: not computer names" in plan["note"]


def test_nothing_answered_is_written_on_the_plan(settings, runner):
    c = client(settings, runner)
    _ready(c)

    async def silent(request):
        return {"addresses": {}, "unresolved": list(request.names), "not_found": [], "nothing_answered": True}

    runner.run_resolve = silent
    done = _run(c)
    assert done["status"] == "done"
    assert "Nothing answered for any of the 3 names" in done["note"] and "port 53" in done["note"]
    assert c.harness.directory_summary()["addresses"]["resolved"] == 0


def test_the_assistant_can_ask_for_it_and_read_the_tradecraft(settings, runner):
    # one event loop for the assistant's session
    with client(settings, runner) as fresh:
        sign_in(fresh)
        fresh.harness.loot.unlock(PASSPHRASE)
        fresh.harness.directory.import_archive(collection(rights=True), "bh.zip", "operator")
        session = mcp_session(fresh)
        asked = call(fresh, session, "resolve_hosts", {"domain_controller_ip": DC})
        assert asked["plan_id"] and asked["status"] == "pending_approval" and asked["operator_action"]
        entry = call(fresh, session, "playbook", {"id": "resolve"})
        assert entry["tradecraft"]["when"].strip() and "scan_plan" in " ".join(entry["tradecraft"]["chain"])
        refused = call(fresh, session, "resolve_hosts", {"domain_controller_ip": "dc01"})
        assert "IP address" in refused["error"]


def test_the_nudge_after_a_resolution_says_what_to_scan(settings, runner):
    import asyncio

    from test_mission import _Assistant, _nudges

    assistant = _Assistant()
    c, proposer = _nudges(settings, runner, assistant)
    c.harness.directory.import_archive(collection(rights=True), "bh.zip", "operator")
    done = _run(c)
    proposer._finished[:] = [done["id"]]
    assert asyncio.run(proposer.round()), proposer.last
    text = assistant.sent[-1]["text"]
    assert "2 computers have an address and were never port-scanned: propose scan_plan for them" in text
    assert "1 are outside the engagement's scope" in text and "do not scan them" in text
