"""The Kerberos username check (recon_asrep with user_source kerberos): the nmap vector is the one
the script documents (checked by the tool-usage manifest), the parser reads nmap's script lines, the
runner writes the candidate list into the job's workspace and roasts the names the KDC knows, and
the plan carries those names for what comes next. No secret goes in or comes out."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from turboharness.api import app as _app  # noqa: F401
from turboharness.runner import create_runner_app
from turboharness.tools import kerbuser, netexec

from conftest import FakeRunner
from test_api import PASSPHRASE, call, client, mcp_session, sign_in
from test_enum import settle

DC, REALM = "10.213.77.10", "sevenkingdoms.local"
NAMES = ["robert.baratheon", "Cersei.Lannister", "robert.baratheon", " tywin.lannister "]

NMAP_FOUND = (
    "Starting Nmap 7.95 ( https://nmap.org )\nNmap scan report for 10.213.77.10\nHost is up (0.001s latency).\n\n"
    "PORT   STATE SERVICE      REASON\n88/tcp open  kerberos-sec syn-ack\n| krb5-enum-users:\n"
    "| Discovered Kerberos principals\n|     robert.baratheon@SEVENKINGDOMS.LOCAL\n"
    "|_    cersei.lannister@SEVENKINGDOMS.LOCAL\n\nNmap done: 1 IP address (1 host up) scanned\n")
NMAP_NONE = "88/tcp open  kerberos-sec syn-ack\n\nNmap done: 1 IP address (1 host up) scanned\n"
HASH = "$krb5asrep$23$robert.baratheon@SEVENKINGDOMS.LOCAL:aa11bb22$ccddeeff"


def test_the_vector_is_nmaps_and_the_script_args_are_its_own():
    spec = netexec.ReconSpec(domain_controller=DC, domain=REALM, user_source="kerberos", candidates=NAMES)
    assert spec.candidates == ["robert.baratheon", "Cersei.Lannister", "tywin.lannister"]   # unique, trimmed
    assert netexec.build_argv(spec, "kerberos") == [
        "nmap", "-Pn", "-n", "-p", "88", "--script", "krb5-enum-users", "--script-args",
        "krb5-enum-users.realm=SEVENKINGDOMS.LOCAL,userdb=candidates.txt", DC]
    assert netexec.render_command(spec, "kerberos").endswith("userdb=candidates.txt " + DC)
    assert spec.action_class() == netexec.ACTION_CLASS          # the lowest active class: no password is sent


def test_what_the_spec_refuses():
    netexec.ReconSpec(domain_controller=DC, domain=REALM, user_source="kerberos", candidates=["a"])
    for bad in ({"candidates": []}, {"candidates": ["robert@sevenkingdoms.local"]}, {"candidates": ["a b"]},
                {"candidates": [""]}, {"candidates": [f"user{i}" for i in range(2001)]}, {"candidates": ["DOM\\Administrator"]}):
        with pytest.raises(ValidationError):
            netexec.ReconSpec(domain_controller=DC, domain=REALM, user_source="kerberos", **bad)
    with pytest.raises(ValidationError):       # candidates go with the Kerberos source only
        netexec.ReconSpec(domain_controller=DC, domain=REALM, user_source="rid_brute", candidates=["a"])



class _Proc:
    returncode = 0

    def __init__(self, text: str):
        self._out = text.encode("utf-8")

    async def communicate(self):
        return self._out, b""


def test_the_runner_asks_then_roasts_what_the_kdc_knows(settings, monkeypatch):
    import turboharness.runner as runner_module
    seen: dict = {}

    async def fake_exec(*argv, **kwargs):
        from pathlib import Path
        seen.setdefault("calls", []).append(list(argv))
        if argv[0] == "nmap":
            seen["nmap_env"] = dict(kwargs.get("env") or {})
            script_args = argv[argv.index("--script-args") + 1]
            userdb = script_args.split("userdb=")[1]
            seen["candidates_written"] = Path(userdb).read_text(encoding="utf-8").split("\n")
            return _Proc(NMAP_FOUND)
        assert argv[0] == "nxc" and "--asreproast" in argv, argv
        users_file = Path(argv[argv.index("--usersfile") + 1]) if "--usersfile" in argv else None
        if users_file and users_file.exists():
            seen["roasted"] = users_file.read_text(encoding="utf-8").split("\n")
        Path(argv[argv.index("--asreproast") + 1]).write_text(HASH + "\n", encoding="utf-8")
        return _Proc(HASH + "\n")

    monkeypatch.setattr(runner_module.asyncio, "create_subprocess_exec", fake_exec)
    locked = {"locked": True, "selected": "10.213.77.0/24", "interface": "eth1", "problem": "", "generation": 1}

    async def gate():
        return locked

    async def table():
        return [{"dst": "10.213.77.0/24", "dev": "eth1"}]

    with TestClient(create_runner_app(settings, gate=gate, routes=table)) as c:
        posted = c.post("/enum", json={"domain_controller": DC, "domain": REALM, "user_source": "kerberos",
                                       "candidates": NAMES})
        assert posted.status_code == 200, posted.text
        for _ in range(200):
            state = c.get(f"/jobs/{posted.json()['id']}").json()
            if state["status"] != "running":
                break
    assert state["status"] == "done", state.get("stderr")
    nmap_call, roast_call = seen["calls"]
    assert nmap_call[0] == "nmap" and roast_call[0] == "nxc"
    assert seen["candidates_written"] == ["robert.baratheon", "Cersei.Lannister", "tywin.lannister"]
    assert state["users"] == ["robert.baratheon", "cersei.lannister"] and state["asked"] == 3
    assert state["hashes"][0]["account"] == "robert.baratheon" and state["hashes"][0]["hash"] == HASH
    assert state["argv"][0] == "nmap"                                   # the job's command is the check


def test_the_runner_fails_the_job_when_the_realm_is_wrong(settings, monkeypatch):
    import turboharness.runner as runner_module

    async def fake_exec(*argv, **kwargs):
        return _Proc("| krb5-enum-users: Invalid Kerberos REALM, aborting ...\n|_\nNmap done")

    monkeypatch.setattr(runner_module.asyncio, "create_subprocess_exec", fake_exec)
    locked = {"locked": True, "selected": "10.213.77.0/24", "interface": "eth1", "problem": "", "generation": 1}

    async def gate():
        return locked

    async def table():
        return [{"dst": "10.213.77.0/24", "dev": "eth1"}]

    with TestClient(create_runner_app(settings, gate=gate, routes=table)) as c:
        posted = c.post("/enum", json={"domain_controller": DC, "domain": REALM, "user_source": "kerberos",
                                       "candidates": ["a"]})
        for _ in range(200):
            state = c.get(f"/jobs/{posted.json()['id']}").json()
            if state["status"] != "running":
                break
    assert state["status"] == "failed" and "does not know that realm" in state["stderr"]


def test_through_the_stack_the_plan_carries_the_names_the_kdc_knows(settings, runner):
    async def answer(request):
        assert request.user_source == "kerberos" and request.candidates == ["robert.baratheon", "cersei.lannister"]
        return {"users": ["robert.baratheon", "cersei.lannister"], "asked": 2,
                "hashes": [{"account": "robert.baratheon", "realm": REALM, "hash": HASH}]}
    runner.run_enum = answer
    with client(settings, runner) as c:
        sign_in(c)
        c.harness.loot.unlock(PASSPHRASE)
        h = {"X-Operator-Token": c.token}
        made = c.post("/api/enum", json={"domain_controller_ip": DC, "domain": REALM, "user_source": "kerberos",
                                         "candidates": ["robert.baratheon", "cersei.lannister"]}, headers=h)
        assert made.status_code == 200, made.text
        plan = made.json()
        assert plan["status"] == "pending_approval" and plan["action_class"] == "active_safe"
        assert "nmap -Pn -n -p 88 --script krb5-enum-users" in plan["steps"][0]["command"]
        c.post(f"/api/plans/{plan['id']}/approve", headers=h)
        done = settle(c, plan["id"])
        assert done["status"] == "done", done.get("note")
        got = done["steps"][0]["result"]
        assert got == {"users": 2, "hashes": 1, "accounts": ["robert.baratheon"], "asked": 2,
                       "known_users": ["robert.baratheon", "cersei.lannister"]}
        evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
        # the log keeps the count and the names of the accounts roasted (as it always did), never the
        # list of names the KDC was asked about or said it knows
        assert '"asked": 2' in evidence and "known_users" not in evidence and "cersei" not in evidence
        for bad in ({"candidates": []}, {"candidates": ["not a name"]}, {"user_source": "rid_brute", "candidates": ["a"]}):
            body = {"domain_controller_ip": DC, "domain": REALM, "user_source": "kerberos", **bad}
            assert c.post("/api/enum", json=body, headers=h).status_code == 422, bad
        asked = call(c, mcp_session(c), "recon_asrep", {"domain_controller": DC, "domain": REALM,
                                                         "user_source": "kerberos",
                                                         "candidates": ["robert.baratheon"]})
        assert asked.get("plan_id") and asked.get("status") == "pending_approval", asked
        bad = call(c, mcp_session(c), "recon_asrep", {"domain_controller": DC, "domain": REALM,
                                                       "user_source": "kerberos", "candidates": []})
        assert "error" in bad and FakeRunner
