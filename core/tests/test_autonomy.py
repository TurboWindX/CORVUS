import asyncio
import time
from datetime import datetime, timedelta, timezone

import pytest

from turboharness.autonomy import AutonomyError, MandateRequest
from turboharness.models import PlanStatus
from turboharness.policy.scope import ActionClass
from turboharness.service import Harness
from turboharness.tools.nmap import Profile

from conftest import FakeRunner
from test_api import call, client, mcp_session, rpc, sign_in
from test_playbook import settle


def make_lab(settings) -> None:
    path = settings.engagement_dir / "scope.yaml"
    path.write_text(path.read_text(encoding="utf-8").replace("kind: client", "kind: lab"), encoding="utf-8")


def req(**over) -> MandateRequest:
    base = dict(
        name="Night sweep",
        targets=["10.213.77.0/24"],
        playbooks=["network_scan"],
        max_profile="normal",
        hours=2,
        max_plans=2,
        roe_reference="SoW section 4.2",
    )
    return MandateRequest(**{**base, **over})


def test_default_is_operator_approves_everything(settings, runner):
    h = Harness(settings, runner=runner)
    assert h.autonomy.level == 1 and h.autonomy.kind.value == "client"
    plan = h.playbooks.create_plan("network_scan", ["10.213.77.0/24"])
    assert plan.status is PlanStatus.pending_approval
    assert "L1" in plan.autonomy and "Waiting for the operator" in plan.autonomy
    with pytest.raises(AutonomyError, match="raise it to L2"):
        h.autonomy.create(req(), "operator")
    # passive is the only class L1 runs alone; L0 runs nothing
    passive = plan.model_copy(update={"action_class": ActionClass.passive})
    assert h.autonomy.decide(passive)[0] == "autonomy:L1"
    h.autonomy.set_level(0, "operator")
    assert h.autonomy.decide(passive)[0] is None


def test_mandate_approves_only_inside_its_bounds(settings, runner):
    async def go():
        h = Harness(settings, runner=runner)
        h.autonomy.set_level(2, "operator")
        mandate = h.autonomy.create(req(targets=["10.213.77.0/25"]), "operator")

        inside = h.playbooks.create_plan("network_scan", ["10.213.77.0/26"], Profile.normal)
        assert inside.decided_by == f"mandate:{mandate.id}" and mandate.id in inside.autonomy
        await settle(h, inside.id)
        ran = [r.mode.value for r in runner.requests if r.mode.value != "host_discovery"]
        assert inside.status is PlanStatus.done and ran == ["port_scan", "service_detection"]
        sent = len(runner.requests)

        # each of these waits for the operator, with the reason
        wider = h.playbooks.create_plan("network_scan", ["10.213.77.0/24"], Profile.normal)
        faster = h.playbooks.create_plan("network_scan", ["10.213.77.0/26"], Profile.fast)
        by_operator = h.playbooks.create_plan("network_scan", ["10.213.77.0/26"], requested_by="operator")
        assert [p.status for p in (wider, faster, by_operator)] == [PlanStatus.pending_approval] * 3
        assert "outside its targets" in wider.autonomy and "faster than allowed" in faster.autonomy
        assert by_operator.autonomy == ""  # the operator's own plan is theirs to approve
        assert len(runner.requests) == sent  # none of the three sent anything

        # the budget is a hard stop
        second = h.playbooks.create_plan("network_scan", ["10.213.77.10"], Profile.careful)
        await settle(h, second.id)
        third = h.playbooks.create_plan("network_scan", ["10.213.77.10"], Profile.careful)
        assert second.status is PlanStatus.done and third.status is PlanStatus.pending_approval
        assert mandate.plans_used == 2 and h.autonomy.state(mandate) == "used_up"
        assert "no active mandate" in third.autonomy

        kinds = [(r["kind"], r["operator"]) for r in h.evidence.read()]
        assert ("plan_approved", f"mandate:{mandate.id}") in kinds
        assert kinds.count(("mandate_used", f"mandate:{mandate.id}")) == 2
        assert h.evidence.verify() == (True, None)

        # lowering the level switches mandates off without deleting them
        h.autonomy.create(req(name="Second"), "operator")
        h.autonomy.set_level(1, "operator")
        later = h.playbooks.create_plan("network_scan", ["10.213.77.10"])
        assert later.status is PlanStatus.pending_approval and "L1" in later.autonomy

        # state survives a restart
        again = Harness(settings, runner=runner)
        assert again.autonomy.level == 1 and again.store.mandates[mandate.id].plans_used == 2

    asyncio.run(go())


def test_mandate_expires_and_can_be_revoked(settings, runner):
    async def go():
        h = Harness(settings, runner=runner)
        now = [datetime.now(timezone.utc)]
        h.autonomy.clock = lambda: now[0]
        h.autonomy.set_level(2, "operator")
        mandate = h.autonomy.create(req(), "operator")
        assert h.autonomy.view(mandate)["state"] == "active"

        now[0] += timedelta(hours=2, seconds=1)
        assert h.autonomy.state(mandate) == "expired"
        plan = h.playbooks.create_plan("network_scan", ["10.213.77.10"])
        assert plan.status is PlanStatus.pending_approval
        expired = plan.model_copy(update={"decided_by": f"mandate:{mandate.id}"})
        assert "expired" in h.autonomy.still_valid(expired)

        fresh = h.autonomy.create(req(), "operator")
        h.autonomy.revoke(fresh.id, "operator")
        assert h.autonomy.state(fresh) == "revoked"
        assert h.playbooks.create_plan("network_scan", ["10.213.77.10"]).status is PlanStatus.pending_approval
        assert runner.requests == []

    asyncio.run(go())


def test_revoking_a_mandate_stops_its_running_plan(settings):
    class Revoking(FakeRunner):
        async def run_nmap(self, request, progress=None):
            out = await super().run_nmap(request)
            if len(self.requests) == 1:
                self.harness.autonomy.revoke(self.mandate, "operator")
            return out

    async def go():
        runner = Revoking()
        h = runner.harness = Harness(settings, runner=runner)
        h.autonomy.set_level(2, "operator")
        runner.mandate = h.autonomy.create(req(), "operator").id
        plan = h.playbooks.create_plan("network_scan", ["10.213.77.0/24"])
        await settle(h, plan.id)
        assert plan.status is PlanStatus.cancelled and "revoked" in plan.note
        assert len(runner.requests) == 1  # the sweep stopped after the part it was on; nothing else started

    asyncio.run(go())


def test_kill_switch_withdraws_every_mandate(settings, runner):
    async def go():
        h = Harness(settings, runner=runner)
        h.autonomy.set_level(2, "operator")
        mandate = h.autonomy.create(req(), "operator")
        await h.kill("operator")
        assert h.autonomy.state(mandate) == "revoked" and mandate.revoked_reason == "kill switch"
        h.playbooks.release("operator")
        # releasing the switch does not bring unattended work back
        assert h.playbooks.create_plan("network_scan", ["10.213.77.10"]).status is PlanStatus.pending_approval

    asyncio.run(go())


def test_what_a_mandate_may_contain(settings, runner):
    h = Harness(settings, runner=runner)
    h.autonomy.set_level(2, "operator")
    refused = {
        "L2 allows mandates up to active_safe": dict(ceiling="intrusive"),
        "never covered": dict(ceiling="destructive"),
        "unknown playbook": dict(playbooks=["network_scan", "pwn_everything"]),
        "above this mandate's ceiling": dict(ceiling="passive"),
        "not in scope": dict(targets=["10.213.77.0/24", "192.168.50.0/24"]),
        "is excluded": dict(targets=["10.213.77.1"]),
        "addresses or ranges": dict(targets=["login.microsoftonline.com"]),
        "at most 24 hours": dict(hours=30),
        "rules-of-engagement": dict(roe_reference=" "),
    }
    for message, change in refused.items():
        with pytest.raises(AutonomyError, match=message):
            h.autonomy.create(req(**change), "operator")
    assert h.store.mandates == {}

    # a client engagement cannot go to L3 yet; a lab can
    with pytest.raises(AutonomyError, match="locked on client"):
        h.autonomy.set_level(3, "operator")
    with pytest.raises(AutonomyError):
        h.autonomy.set_level(7, "operator")
    make_lab(settings)
    time.sleep(0.01)
    assert h.autonomy.kind.value == "lab"
    h.autonomy.set_level(3, "operator")
    mandate = h.autonomy.create(req(ceiling="intrusive", hours=100, roe_reference=""), "operator")
    assert mandate.ceiling is ActionClass.intrusive


def test_api_and_assistant_surface(settings, runner):
    with client(settings, runner) as c:
        sign_in(c)
        op = {"X-Operator-Token": c.token}
        body = req().model_dump(mode="json")

        # nothing here works without the operator session
        assert c.post("/api/autonomy/level", json={"level": 2}).status_code == 401
        assert c.post("/api/mandates", json=body).status_code == 401
        assert c.post("/api/mandates", json=body, headers=op).status_code == 409  # still L1
        assert c.post("/api/autonomy/level", json={"level": 3}, headers=op).status_code == 409
        assert c.post("/api/autonomy/level", json={"level": 2}, headers=op).json()["level"] == 2
        mandate = c.post("/api/mandates", json=body, headers=op).json()
        assert mandate["state"] == "active" and mandate["plans_left"] == 2
        assert c.post(f"/api/mandates/{mandate['id']}/revoke").status_code == 401
        assert c.get("/api/engagement").json()["autonomy_level"] == 2

        session = mcp_session(c)
        tools, _ = rpc(c, "tools/list", session=session, id_=2)
        names = {t["name"] for t in tools["result"]["tools"]}
        assert {"autonomy_status", "host_details"} <= names
        assert not any(w in n for n in names for w in ("mandate", "level", "revoke", "sign"))

        seen = call(c, session, "autonomy_status", {})
        assert seen["level"] == "L2 Supervised" and seen["active_mandates"][0]["mandate_id"] == mandate["id"]

        plan = call(c, session, "scan_plan", {"targets": ["10.213.77.0/24"], "profile": "normal"})
        assert plan["approved_by"] == f"mandate:{mandate['id']}" and plan["operator_action"] is None
        for _ in range(200):
            if c.get(f"/api/plans/{plan['plan_id']}").json()["status"] == "done":
                break
            time.sleep(0.02)
        assert c.get(f"/api/plans/{plan['plan_id']}").json()["status"] == "done"

        # everything known about a host, for the GUI and for the assistant
        detail = c.get("/api/hosts/10.213.77.10").json()
        assert detail["host"]["ports"]["80/tcp"]["product"] == "nginx"
        assert [o["check"] for o in detail["host"]["observations"]] == ["host_discovery", "port_scan", "service_detection"]
        assert {x["check"] for x in detail["checks"]} == {"host_discovery", "port_scan", "service_detection"}
        assert any('portid="80"' in raw["excerpt"] for raw in detail["raw"])
        assert detail["gaps"][0]["kind"] == "ports_partly_scanned"
        assert c.get("/api/hosts/10.213.77.200").status_code == 404
        assert c.get("/api/hosts/nonsense").status_code == 404
        told = call(c, session, "host_details", {"address": "10.213.77.10"})
        assert told["host"]["ports"]["80/tcp"]["product"].startswith("<<data:") and "raw" not in told
        assert told["host"]["address"] == "10.213.77.10"

        revoked = c.post(f"/api/mandates/{mandate['id']}/revoke", headers=op).json()
        assert revoked["state"] == "revoked"
        assert call(c, session, "autonomy_status", {})["active_mandates"] == []
        waiting = call(c, session, "scan_plan", {"targets": ["10.213.77.10"]})
        assert waiting["status"] == "pending_approval" and "no active mandate" in waiting["autonomy"]


def test_a_non_plan_gated_action_rides_the_same_mandate(settings, runner):
    """The relay subsystem gates through autonomy WITHOUT being a Plan. A GatedAction duck-type
    with no nmap profile must be decided, tracked and revoked by a covering mandate exactly as a
    plan is -- so the decision logic stays single-sourced, not duplicated for relay."""
    from types import SimpleNamespace

    h = Harness(settings, runner=runner)
    make_lab(settings)
    time.sleep(0.01)
    h.autonomy.set_level(3, "operator")
    mandate = h.autonomy.create(
        req(playbooks=["kerberoast"], ceiling="intrusive", hours=100, roe_reference=""), "operator"
    )

    # relay-shaped: intrusive, in-scope victim, and NO `profile` attribute at all
    action = SimpleNamespace(
        id="relay-1", action_class=ActionClass.intrusive, playbook="kerberoast",
        targets=["10.213.77.10/32"], decided_by=None,
    )
    assert not hasattr(action, "profile")  # the pace ceiling is skipped for it, not faked
    approver, why = h.autonomy.decide(action)
    assert approver == f"mandate:{mandate.id}", why

    # tracked and revocable like a plan
    action.decided_by = approver
    h.autonomy.used(approver, action)
    assert "relay-1" in mandate.plans
    assert h.autonomy.still_valid(action) is None
    h.autonomy.revoke(mandate.id, "operator")
    assert "revoked" in (h.autonomy.still_valid(action) or "")

    # scope still binds: a victim outside an active covering mandate's targets waits for the
    # operator even though the intrusive class is covered
    h.autonomy.create(
        req(playbooks=["kerberoast"], ceiling="intrusive", hours=100, roe_reference=""), "operator"
    )
    off = SimpleNamespace(id="relay-2", action_class=ActionClass.intrusive, playbook="kerberoast",
                          targets=["10.9.9.9/32"], decided_by=None)
    assert h.autonomy.decide(off)[0] is None


def test_family_umbrella_in_mandates(settings, runner):
    """A bare family name ("fam") is a mandate umbrella over namespaced "fam:<scenario>" playbooks:
    it validates against the loaded family and covers every member, so one entry covers them all.
    A narrow "fam:<scenario>" entry covers only that member; a family with no members is rejected.
    Tested with a synthetic family so the case is self-contained; the relay subsystem's own tests
    exercise the real relay:<scenario> ids."""
    h = Harness(settings, runner=runner)
    make_lab(settings)
    time.sleep(0.01)
    h.autonomy.set_level(3, "operator")
    # a synthetic namespaced family, cloned from an existing intrusive def
    base = h.autonomy.playbooks["kerberoast"]
    h.autonomy.playbooks["fam:one"] = base
    h.autonomy.playbooks["fam:two"] = base

    # umbrella: one "fam" entry, created OK, covers every fam:* member
    umbrella = h.autonomy.create(
        req(playbooks=["fam"], ceiling="intrusive", hours=100, roe_reference=""), "operator"
    )
    for member in ("fam:one", "fam:two"):
        approver, why = h.autonomy.decide_for(ActionClass.intrusive, member, ["10.213.77.10/32"])
        assert approver == f"mandate:{umbrella.id}", f"{member}: {why}"
    h.autonomy.revoke(umbrella.id, "operator")

    # narrow: only the named member, not its siblings
    narrow = h.autonomy.create(
        req(playbooks=["fam:one"], ceiling="intrusive", hours=100, roe_reference=""), "operator"
    )
    assert h.autonomy.decide_for(ActionClass.intrusive, "fam:one", ["10.213.77.10/32"])[0] == f"mandate:{narrow.id}"
    assert h.autonomy.decide_for(ActionClass.intrusive, "fam:two", ["10.213.77.10/32"])[0] is None

    # a bogus family (no members under it) is still rejected at create time
    with pytest.raises(AutonomyError, match="unknown playbook"):
        h.autonomy.create(req(playbooks=["notafamily"], ceiling="intrusive", hours=100, roe_reference=""), "operator")


def test_unattended_mandate_is_unbounded_and_stopped_only_by_the_operator(settings, runner):
    """L3 'Authorize unattended run': one standing mandate from scope, no plan cap, no expiry,
    ended only by the operator (kill switch or revoke)."""

    async def go():
        h = Harness(settings, runner=runner)
        make_lab(settings)  # L3 is available on lab/ctf, not client
        h.autonomy.set_level(3, "operator")

        m = h.autonomy.create_unattended("operator")
        assert m.unlimited and m.expires is None and h.autonomy.state(m) == "active"
        assert "10.213.77.0/24" in m.targets
        assert {"network_scan", "dcsync", "lsass"} <= set(m.playbooks)  # everything up to intrusive
        assert m.ceiling is ActionClass.intrusive and m.max_profile is Profile.fast

        # an in-scope plan rides it with no operator prompt
        plan = h.playbooks.create_plan("network_scan", ["10.213.77.0/24"], Profile.fast)
        assert plan.decided_by == f"mandate:{m.id}" and m.id in plan.autonomy

        # no budget: it never goes used_up however many plans ride it
        m.plans_used = 10_000
        assert h.autonomy.state(m) == "active"
        assert h.autonomy.view(m)["plans_left"] is None

        # the operator's button is the only stop: revoke ends it, later plans wait again
        h.autonomy.revoke(m.id, "operator")
        assert h.autonomy.state(m) == "revoked"
        after = h.playbooks.create_plan("network_scan", ["10.213.77.10"], Profile.fast)
        assert after.status is PlanStatus.pending_approval and "no active mandate" in after.autonomy

    asyncio.run(go())


def test_unattended_needs_l2_or_higher(settings, runner):
    h = Harness(settings, runner=runner)
    make_lab(settings)
    with pytest.raises(AutonomyError, match="raise it to L2 or L3"):
        h.autonomy.create_unattended("operator")


def test_an_unattended_run_on_a_client_engagement_rests_on_the_roe_reference(settings, runner):
    """The purpose of the work describes it and permits nothing. Every other mandate on a client
    engagement names the rules-of-engagement clause, so the one-click unattended mandate needs the
    reference the engagement file records. With only a purpose recorded, it is refused."""
    async def go(allowed: bool) -> None:
        h = Harness(settings, runner=runner)
        h.autonomy.set_level(2, "operator")  # L2 is as high as a client engagement goes
        try:
            mandate = h.autonomy.create_unattended("operator")
        except AutonomyError as exc:
            assert not allowed, str(exc)
            assert "authorization.reference" in str(exc)
            return
        assert allowed
        assert mandate.roe_reference == "RoE 2026-014"
        assert mandate.ceiling is ActionClass.active_safe  # L2: no intrusive playbook rides it
        assert not any(pid in ("dcsync", "lsass", "secretsdump", "ticketer") for pid in mandate.playbooks)

    file = settings.engagement_dir / "scope.yaml"
    plain = file.read_text(encoding="utf-8")
    file.write_text(plain + "\nauthorization:\n  purpose: Security audit of the Active Directory of Example Corp\n",
                    encoding="utf-8")
    asyncio.run(go(False))  # a purpose alone permits nothing
    file.write_text(plain + "\nauthorization:\n  purpose: Security audit\n  reference: RoE 2026-014\n",
                    encoding="utf-8")
    asyncio.run(go(True))
