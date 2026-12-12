"""Which tools can log in with a Kerberos ticket the depot holds (pass-the-ticket).

The engine reveals a ticket item as one keyword, `ccache_b64`, and puts the cache where the tool
reads it (KRB5CCNAME) only from that field. A request model that has `use_ccache` and no field for
`ccache_b64` says it takes a ticket and cannot: the engine refuses the plan when it is created.
Until 2026-12-10 eleven tools were like that, delegation among them, which is why no step of the
noPac chain could be run with the ticket it starts from.

This test holds the list. A tool comes off it only by gaining the field (and the runner handing the
ticket to the job), never by editing the list alone: the set must be exactly the one below.
"""

from __future__ import annotations

import base64
import importlib
import inspect
import pkgutil

import pytest

import turboharness.tools as tools
from turboharness.playbooks.engine import load_acting_tools

# a credential cache as the engine reveals one: its first bytes are 05 04
CCACHE = base64.b64encode(b"\x05\x04not-a-real-cache").decode("ascii")

# request models that advertise a ticket login (use_ccache) and cannot take the ticket.
# Empty since 2026-12-10: the eleven that were here (delegation among them) inherit
# tools/ticketlogin.TicketLogin. A tool that goes back to refusing a ticket lands here.
STILL_CANNOT: set[str] = set()
# and the ones that can: the field (tools/ticketlogin.py), and the runner endpoint passes
# `ticket=request.ccache_b64`
CAN = {"adaccount.AccountRequest", "delegation.DelegationRequest", "fileread.FileReadRequest",
       "remote_exec.RemoteExecRequest", "secretsdump.SecretsDumpRequest",
       "certipy.CertipyAdWriteRequest", "certipy.CertipyFindRequest", "certipy.CertipyReqRequest",
       "dacl.DaclRequest", "kerberoast.KerberoastRequest", "ldap_enum.LdapEnumRequest",
       "lsass.LsassRequest", "mssql.MssqlRequest", "nxc_reads.NxcReadRequest",
       "shadowcred.ShadowCredRequest", "sharphound.SharphoundRequest", "esc5.Esc5Request",
       "snaffle.SnaffleRequest"}


def _requests() -> dict[str, type]:
    found = {}
    for mod in pkgutil.iter_modules(tools.__path__):
        module = importlib.import_module(f"turboharness.tools.{mod.name}")
        for name, cls in inspect.getmembers(module, inspect.isclass):
            if name.endswith("Request") and hasattr(cls, "model_fields") and "use_ccache" in cls.model_fields:
                found[f"{mod.name}.{name}"] = cls
    return found


def test_every_tool_that_says_it_takes_a_ticket_is_on_one_of_the_two_lists():
    assert set(_requests()) == CAN | STILL_CANNOT


@pytest.mark.parametrize("name", sorted(CAN))
def test_the_ticket_reaches_the_request_and_is_the_login(name):
    cls = _requests()[name]
    assert "ccache_b64" in cls.model_fields, f"{name} cannot carry the ticket"


@pytest.mark.parametrize("name", sorted(STILL_CANNOT))
def test_a_ticket_is_still_refused_here_and_that_is_recorded(name):
    """Each of these refuses the ticket with a plain validation error, which the engine turns into a
    refusal at plan creation (nothing has run). When one gains the field, move it to CAN and give it
    the runner's `ticket=` as well."""
    cls = _requests()[name]
    assert "ccache_b64" not in cls.model_fields, (
        f"{name} can carry a ticket now: move it to CAN in this file and check the runner endpoint")
    # ...and the model forbids unknown fields, so the keyword the engine passes has nowhere to go:
    # the refusal is a validation error inside build_request, turned by the engine into a refusal at
    # plan creation, before anything exists or runs
    assert cls.model_config.get("extra") == "forbid"


def test_delegation_no_longer_dies_on_a_revealed_ticket():
    load_acting_tools()
    from turboharness.tools import delegation
    spec = delegation.DelegationSpec(operation=delegation.Operation.enum, domain="corp.example",
                                     username="Administrator", dc_ip="10.0.0.1", credential_id="x")
    request = spec.to_request(ccache_b64=CCACHE)
    assert request.use_ccache and "-k" in delegation.build_argv(request)


# -- the runner: two jobs of different kinds, the ticket placed for the tool ------------------------------
class _Proc:
    returncode = 0

    def __init__(self, text: str):
        self._out = text.encode("utf-8")

    async def communicate(self):
        return self._out, b""


def _runner(settings, monkeypatch, seen: dict):
    import turboharness.runner as runner_module
    from turboharness.runner import create_runner_app

    async def fake_exec(*argv, **kwargs):
        from pathlib import Path
        seen.setdefault("calls", []).append(list(argv))
        seen["placed"] = Path(kwargs["env"]["KRB5CCNAME"]).read_bytes()   # the workspace is shredded after
        return _Proc("nothing to parse\n")

    monkeypatch.setattr(runner_module.asyncio, "create_subprocess_exec", fake_exec)
    locked = {"locked": True, "selected": "10.213.77.0/24", "interface": "eth1", "problem": "", "generation": 1}

    async def gate():
        return locked

    async def table():
        return [{"dst": "10.213.77.0/24", "dev": "eth1"}]

    return create_runner_app(settings, gate=gate, routes=table)


def test_the_runner_places_the_ticket_for_a_netexec_job(settings, monkeypatch):
    import base64
    from fastapi.testclient import TestClient
    seen: dict = {}
    with TestClient(_runner(settings, monkeypatch, seen)) as c:
        posted = c.post("/kerberoast", json={"domain": "corp.example", "username": "Administrator",
                                             "domain_controller": "10.213.77.20", "use_ccache": True,
                                             "ccache_b64": CCACHE})
        assert posted.status_code == 200, posted.text
        for _ in range(200):
            state = c.get(f"/jobs/{posted.json()['id']}").json()
            if state["status"] != "running":
                break
    (argv,) = seen["calls"]
    assert argv[0] == "nxc" and "--use-kcache" in argv and "-p" not in argv and "-H" not in argv
    assert seen["placed"] == base64.b64decode(CCACHE)


def test_the_runner_places_the_ticket_for_a_certipy_job(settings, monkeypatch):
    from fastapi.testclient import TestClient
    seen: dict = {}
    with TestClient(_runner(settings, monkeypatch, seen)) as c:
        posted = c.post("/certipy", json={"domain": "corp.example", "username": "Administrator",
                                               "dc_ip": "10.213.77.20", "use_ccache": True, "ccache_b64": CCACHE})
        assert posted.status_code == 200, posted.text
        for _ in range(200):
            state = c.get(f"/jobs/{posted.json()['id']}").json()
            if state["status"] != "running":
                break
    (argv,) = seen["calls"]
    assert argv[0] == "certipy" and {"-k", "-no-pass"} <= set(argv) and "-p" not in argv
    assert seen["placed"][:2] == b"\x05\x04"


def test_a_plan_is_created_and_run_with_a_ticket_as_the_login(settings, runner):
    """Through the whole stack, for a tool that refused tickets until today: the depot item is the
    login, the plan's command shows the ticket flag and no secret, and the runner gets the ticket."""
    from turboharness.api import app as _app  # noqa: F401
    from test_api import PASSPHRASE, call, client, mcp_session, sign_in
    from test_mission import settle

    with client(settings, runner) as c:
        sign_in(c)
        c.harness.loot.unlock(PASSPHRASE)
        headers = {"X-Operator-Token": c.token}
        tgt = c.harness.loot.add_manual("ticket", CCACHE, account="Administrator", realm="corp.example")
        made = c.post("/api/kerberoast", json={"domain": "corp.example", "username": "Administrator",
                                               "domain_controller_ip": "10.213.77.10",
                                               "credential_id": tgt["id"]}, headers=headers)
        assert made.status_code == 200, made.text
        plan = made.json()
        assert "--use-kcache" in plan["steps"][0]["command"] and "********" not in plan["steps"][0]["command"]
        c.post(f"/api/plans/{plan['id']}/approve", headers=headers)
        settle(c, plan["id"])
        done = c.get(f"/api/plans/{plan['id']}").json()
        assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
        (seen,) = runner.kerberoasts[-1:] if getattr(runner, "kerberoasts", None) else (None,)
        state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
        assert "not-a-real-cache" not in state and "not-a-real-cache" not in str(done)
        asked = call(c, mcp_session(c), "ldap_enum", {"module": "maq", "domain": "corp.example",
                                                      "username": "Administrator", "dc_ip": "10.213.77.10",
                                                      "credential_id": tgt["id"]})
        assert asked.get("plan_id") and asked.get("status") == "pending_approval", asked
