"""The objective as the harness counts it: domain admin, per collected domain, recognized from
stored state (a finished dcsync plan, or a held account that is local administrator on a domain
controller). It is the stop condition of an unattended run: the Mission panel shows it, the
assistant can ask for it, and the nudge says once when a domain is taken.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

from turboharness.proposer import Proposer

from turboharness.api import app as _app  # noqa: F401  (every acting tool registered)
from turboharness.models import PlanStatus

from conftest import FakeRunner
from test_api import PASSPHRASE, call, client, mcp_session, sign_in
from test_directory import NT, collection, sid
from test_mission import _Assistant, _nudges, _said

DC = sid(2000)       # the fixture's domain controller
DA = sid(1107)       # da_admin, a member of Domain Admins


def _plan(kind: str, status: PlanStatus, domain: str = "corp.local", plan_id: str = "plan-1",
          accounts: int | None = 1):
    return SimpleNamespace(
        id=plan_id, kind=kind, status=status,
        steps=[SimpleNamespace(acting={"domain": domain}, result={"accounts": accounts})],
        created=None, decided=None, finished=None,
    )


def _domain(name: str = "corp.local", controllers: tuple = (DC,)) -> dict:
    return {"name": name, "domain_controllers": list(controllers), "domain_controller_names": ["DC01"]}


def test_with_no_domain_collected_the_goal_cannot_be_judged():
    from turboharness.mission import objective_status

    out = objective_status([_plan("dcsync", PlanStatus.done)], [], [])
    assert out["reached"] is False and out["domains"] == []
    assert out["line"] == "No domain collected yet: the goal (domain admin) cannot be judged."


def test_a_dcsync_that_ended_done_but_dumped_nothing_is_not_domain_admin():
    """A refused replication makes the tool print the refusal and exit 0: the plan ends done with
    no account in its result. That is not the objective."""
    from turboharness.mission import objective_status

    for accounts in (0, None, "x"):
        out = objective_status([_plan("dcsync", PlanStatus.done, accounts=accounts)], [_domain()], [])
        assert out["reached"] is False and out["domains"][0]["how"] == [], accounts
    empty = _plan("dcsync", PlanStatus.done)
    empty.steps[0].result = None
    assert objective_status([empty], [_domain()], [])["reached"] is False


def test_a_finished_dcsync_plan_for_the_domain_is_domain_admin():
    from turboharness.mission import objective_status

    plans = [_plan("dcsync", PlanStatus.done, "CORP.LOCAL.", "plan-a")]
    out = objective_status(plans, [_domain()], [])
    (row,) = out["domains"]
    assert row["domain"] == "corp.local" and row["domain_admin"] is True
    assert row["how"] == [{"by": "dcsync", "plan": "plan-a", "when": ""}]
    assert out["reached"] is True and out["line"] == "Objective reached: corp.local: domain admin"


def test_only_a_finished_dcsync_for_that_domain_counts():
    from turboharness.mission import objective_status

    plans = [_plan("dcsync", PlanStatus.failed), _plan("dcsync", PlanStatus.running),
             _plan("dcsync", PlanStatus.done, domain="essos.local"), _plan("lsass", PlanStatus.done)]
    out = objective_status(plans, [_domain()], [])
    assert out["reached"] is False and out["domains"][0]["how"] == []
    assert out["line"] == "Objective not reached: corp.local: not yet"


def test_a_held_account_that_is_local_administrator_on_a_domain_controller_is_domain_admin():
    from turboharness.mission import objective_status

    held = [{"name": "da_admin", "admin_on": [sid(2001), DC]}, {"name": "bob", "admin_on": [sid(2001)]}]
    out = objective_status([], [_domain()], held)
    assert out["domains"][0]["how"] == [{"by": "local administrator on a domain controller",
                                         "account": "da_admin", "computers": [DC]}]
    # administrator on member hosts only is a foothold, not the objective
    assert objective_status([], [_domain()], held[1:])["reached"] is False


def test_every_domain_has_to_be_taken():
    from turboharness.mission import objective_status

    domains = [_domain("corp.local"), _domain("essos.local", controllers=(sid(3000),))]
    held = [{"name": "da_admin", "admin_on": [DC]}]
    out = objective_status([], domains, held)
    assert out["reached"] is False
    assert [row["domain_admin"] for row in out["domains"]] == [True, False]
    assert out["line"] == "Objective not reached: corp.local: domain admin; essos.local: not yet"
    held.append({"name": "essos\\admin", "admin_on": [sid(3000)]})
    assert objective_status([], domains, held)["reached"] is True


def test_the_directory_lists_domains_with_their_controllers_and_the_held_administrators(settings, runner):
    from turboharness.service import Harness

    h = Harness(settings, runner=runner)
    assert h.objective()["domains"] == []          # nothing collected: nothing to judge
    h.directory.import_archive(collection(rights=True), "bh.zip", "operator")
    assert h.loot.unlock(PASSPHRASE)
    (domain,) = h.directory.domains()
    assert domain["name"] == "corp.local" and domain["domain_controllers"] == [DC]
    assert domain["domain_controller_names"] == ["DC01.CORP.LOCAL"] and domain["accounts"] == 7
    # alice is administrator on WEB01, a member host: held, administrator somewhere, not there
    h.loot.add_manual("hash", NT, account="alice", realm="corp.local", hash_type="nt")
    (alice,) = h.directory.held_admins(h.loot.items.values())
    assert alice["name"] == "ALICE@CORP.LOCAL" and alice["admin_on"] == [sid(2001)]
    assert alice["domain_controller_names"] == [] and h.objective()["reached"] is False
    # the collection says Domain Admins are administrators on the domain controller too
    h.directory.data["local"][DC] = {"admin": [sid(512)]}
    h.directory._index()
    h.loot.add_manual("password", "Winter2026!", account="da_admin", realm="corp.local")
    admins = {row["name"]: row for row in h.directory.held_admins(h.loot.items.values())}
    assert admins["DA_ADMIN@CORP.LOCAL"]["admin_on"] == [DC, sid(2001)]   # the DC and WEB01
    assert admins["DA_ADMIN@CORP.LOCAL"]["domain_controller_names"] == ["DC01.CORP.LOCAL"]
    out = h.objective()
    assert out["reached"] is True and out["domains"][0]["how"] == [{
        "by": "local administrator on a domain controller", "account": "DA_ADMIN@CORP.LOCAL", "computers": [DC]}]
    assert "Winter2026!" not in str(out) and NT not in str(out)


def _taken(c):
    """A collection where Domain Admins are administrators on the domain controller, with one held."""
    c.harness.loot.unlock(PASSPHRASE)
    c.harness.directory.import_archive(collection(rights=True), "bh.zip", "operator")
    c.harness.directory.data["local"][DC] = {"admin": [sid(512)]}
    c.harness.directory._index()


def test_the_mission_the_api_and_the_assistant_see_it(settings, runner):
    with client(settings, runner) as c:
        sign_in(c)
        token = {"X-Operator-Token": c.token}
        _taken(c)
        mission = c.get("/api/mission").json()
        assert mission["objective"]["reached"] is False
        assert mission["objective"]["line"] == "Objective not reached: corp.local: not yet"
        c.post("/api/loot", json={"kind": "password", "value": "Winter2026!", "account": "da_admin",
                                  "realm": "corp.local"}, headers=token)
        shown = c.get("/api/objective").json()
        assert shown["reached"] is True and shown["goal"] == "domain admin on every collected domain"
        assert "Winter2026!" not in str(shown)
        assert c.get("/api/mission").json()["suggestions"][0]["label"] == "The objective is reached: report"
        assert c.harness.resume_brief()["objective"]["reached"] is True

        asked = call(c, mcp_session(c), "objective_status", {})
        assert asked["reached"] is True and asked["untrusted_content_notice"]
        # an account name is text that came out of the collection: it stays inside the markers
        assert asked["domains"][0]["how"][0]["account"].startswith("<<data:")
        assert "Winter2026!" not in str(asked)


def test_the_nudge_says_a_taken_domain_once(settings, runner):
    assistant = _Assistant()
    c, proposer = _nudges(settings, runner, assistant)
    _taken(c)
    c.harness.loot.add_manual("password", "Winter2026!", account="da_admin", realm="corp.local")
    plan = c.post("/api/plans", json={"targets": ["10.213.77.0/24"]},
                  headers={"X-Operator-Token": c.token}).json()
    text = _said(assistant, proposer, [plan["id"]])
    assert "The harness counts the objective as reached for corp.local (Objective reached: corp.local: domain admin)." in text
    assert "Stop proposing plans" in text and "Winter2026!" not in text and "DA_ADMIN" not in text
    again = _said(assistant, proposer, [plan["id"]])
    assert "counts the objective as reached" not in again      # said once per domain
    assert proposer._announced == ["corp.local"]
    assert Proposer(c.harness, assistant.call)._announced == ["corp.local"]   # kept across restarts
    stored = json.loads((c.harness.dir / "assistant.json").read_text(encoding="utf-8"))
    assert stored["objective_announced"] == ["corp.local"]
