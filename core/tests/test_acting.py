"""The acting layer's structural guarantees, each enforced centrally in _run_acting rather than by
each tool doing the right thing:

  * nothing that is recorded about a plan contains the revealed secret -- the command, and the
    fields the tool itself adds -- and a masker that cannot be trusted is caught as early as the
    creation of the plan;
  * the registry of tools is the engine's, complete whatever built the engine, and every playbook
    definition has the tool that runs it (checked at start-up);
  * however a plan fails, it ends: never "running" for good.
"""

from __future__ import annotations

import asyncio
import subprocess
import sys
from types import SimpleNamespace

import pytest

from turboharness.playbooks import acting
from turboharness.playbooks.engine import PlaybookDef, PlaybookEngine, StepDef
from turboharness.policy.scope import ActionClass, Partition, Piece, Tier, Verdict
from turboharness.service import Harness

from test_api import PASSPHRASE, client, sign_in
from test_collection import _add_credential
from test_mission import settle


class _Decision:
    def __init__(self, verdict: Verdict) -> None:
        self.verdict, self.rule, self.reason = verdict, "rule", "why"


class _Engine:
    """A scope engine whose every evaluate() returns one fixed verdict (the 'now' verdict)."""

    def __init__(self, now: Verdict) -> None:
        self._now = now

    def evaluate(self, target: str, action: ActionClass) -> _Decision:
        return _Decision(self._now)


def _plan_approved_at(verdict: Verdict):
    target = "10.213.77.10/32"
    piece = Piece(network=target, tier=Tier.in_scope, verdict=verdict, rule="rule")
    part = Partition(target=target, action=ActionClass.intrusive, pieces=[piece])
    return SimpleNamespace(targets=[target], action_class=ActionClass.intrusive, scope=[part])


def test_scope_recheck_lets_an_approved_ask_run_and_aborts_on_degradation():
    # The bug: an in-scope intrusive target is `ask`; the operator approved it; the run-time
    # recheck must NOT re-block it by re-requiring `allow`. It aborts only if scope got worse.
    def worsened(approved: Verdict, now: Verdict) -> str | None:
        plan = _plan_approved_at(approved)
        return PlaybookEngine._scope_worsened(_Engine(now), plan.scope, plan.action_class, plan.targets)

    # approved at ask, still ask -> proceeds (this is the kerberoast/intrusive case)
    assert worsened(Verdict.ask, Verdict.ask) is None
    # approved at ask, scope relaxed to allow -> proceeds
    assert worsened(Verdict.ask, Verdict.allow) is None
    # approved at allow, still allow -> proceeds (the safe configs)
    assert worsened(Verdict.allow, Verdict.allow) is None
    # approved at ask, scope narrowed to deny -> aborts
    assert worsened(Verdict.ask, Verdict.deny) is not None
    # approved at allow, now demands an ask the approval never gave -> aborts (reject-on-deny misses this)
    assert worsened(Verdict.allow, Verdict.ask) is not None
    # approved at allow, now deny -> aborts
    assert worsened(Verdict.allow, Verdict.deny) is not None


def test_scope_recheck_requires_allow_for_a_target_with_no_approved_piece():
    # Defensive: a target not present in the approved scope falls back to the strict default.
    plan = SimpleNamespace(targets=["10.9.9.9/32"], action_class=ActionClass.intrusive, scope=[])
    assert PlaybookEngine._scope_worsened(_Engine(Verdict.ask), plan.scope, plan.action_class, plan.targets) is not None
    assert PlaybookEngine._scope_worsened(_Engine(Verdict.allow), plan.scope, plan.action_class, plan.targets) is None


def _collection_body(loot_id: str) -> dict:
    return {"domain_controller_ip": "10.213.77.10", "domain": "corp.example",
            "username": "svc_bh", "credential_id": loot_id, "methods": ["DCOnly"]}


def test_a_tool_that_does_not_mask_its_secret_is_refused_before_any_plan_exists(settings, runner, monkeypatch):
    """When a plan is created its command is rendered from a request that holds a stand-in, never a
    secret. That makes the stand-in a canary: a masker that prints the secret prints the stand-in,
    and the plan is refused before there is anything to approve -- not at the run-time guard."""
    c = client(settings, runner)
    sign_in(c)
    headers = {"X-Operator-Token": c.token}
    loot_id = _add_credential(c, value="LeakMe-123!")
    monkeypatch.setattr(acting.get("collect"), "masked_command",
                        lambda request: f"bloodhound-ce-python -p {request.password}")
    refused = c.post("/api/collections", json=_collection_body(loot_id), headers=headers)
    assert refused.status_code == 422 and "does not mask the secret" in refused.json()["detail"]
    assert "id" not in refused.json() and runner.collections == []
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    assert "(from depot)" not in state and "LeakMe-123!" not in state


def test_run_acting_refuses_to_record_a_leaked_secret(settings, runner, monkeypatch):
    """The run-time guard, for what the creation check cannot see: a masker that is right for the
    stand-in and wrong for the real secret, and a tool that puts the secret in the fields it adds to
    the step_started record. The plan fails before anything is recorded or run."""
    c = client(settings, runner)
    sign_in(c)
    headers = {"X-Operator-Token": c.token}
    loot_id = _add_credential(c, value="LeakMe-123!")
    desc = acting.get("collect")
    monkeypatch.setattr(desc, "masked_command", lambda request: (
        "bloodhound-ce-python -p ********" if request.password == "(from depot)"
        else f"bloodhound-ce-python -p {request.password}"))
    monkeypatch.setattr(desc, "started_extra", lambda spec, request: {"argv": [request.password]})

    plan = c.post("/api/collections", json=_collection_body(loot_id), headers=headers).json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=headers)
    settle(c, plan["id"])

    done = c.get(f"/api/plans/{plan['id']}").json()
    assert done["status"] == "failed"
    assert "still contains the revealed secret" in done["steps"][0]["error"]
    # The guard fires before step_started and before the runner is called: nothing leaked, nothing ran.
    assert runner.collections == []
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    assert "LeakMe-123!" not in evidence and "LeakMe-123!" not in state


# -- the registry, the start-up check, and how a plan is allowed to end --------------------------------

ALL_KINDS = {"collect", "enum", "certipy_find", "certipy_esc", "certipy_adwrite", "kerberoast", "spray",
             "gpp", "spider", "dcsync", "ldap_enum", "remote_exec", "delegation", "shadowcred", "dacl",
             "lsass", "dpapi", "secretsdump", "ticketer", "trust_abuse", "nopac", "zerologon", "crack", "resolve", "read_files", "snaffle",
             "addcomputer", "coerce", "cert_auth", "mssql", "gettgt", "nxc_reads", "ad_account", "esc5", "dns_records", "gpo_abuse",
             "pullfile", "web", "plugin"}


def test_the_registry_is_complete_whichever_entrypoint_builds_the_engine():
    """The engine imports every acting tool module itself. The registry used to be filled by
    whatever the entrypoint happened to import (the API, the MCP endpoint): an engine built any other
    way was missing 18 of the 21 kinds, and their plans failed at run time, after approval."""
    script = ("import turboharness.playbooks.engine; from turboharness.playbooks import acting; "
              "assert 'turboharness.api' not in __import__('sys').modules; print(','.join(acting.kinds()))")
    out = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=True)
    assert set(out.stdout.strip().split(",")) == ALL_KINDS


def test_every_playbook_definition_has_the_tool_that_runs_it():
    from turboharness.playbooks.engine import check_acting_tools, load_acting_tools, load_playbooks

    load_acting_tools()
    check_acting_tools(load_playbooks())  # the definitions that ship: every one is runnable
    ghost = PlaybookDef(id="ghost", title="t", action_class=ActionClass.intrusive,
                        steps=[StepDef(id="s", title="t", tool="x")])
    with pytest.raises(RuntimeError, match="ghost"):
        check_acting_tools({"ghost": ghost})
    # definitions that are not acting plans need no descriptor: the scan, the relay subsystem
    check_acting_tools({"network_scan": ghost.model_copy(update={"id": "network_scan"}),
                        "relay:x": ghost.model_copy(update={"id": "relay:x"})})


def test_a_bug_inside_a_tool_ends_the_plan_instead_of_leaving_it_running(settings, runner, monkeypatch):
    """A parser meeting a shape it did not expect raised a TypeError after the tool had already run.
    The engine listed the error types it caught, TypeError was not among them, and the plan stayed
    'running' for good while the core polled it."""
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    headers = {"X-Operator-Token": c.token}
    loot_id = c.post("/api/loot", json={"kind": "hash", "value": "aabbccddaabbccddaabbccddaabbccdd",
                                        "account": "krbtgt", "realm": "corp.example", "hash_type": "nt"},
                     headers=headers).json()["id"]
    parsed = "a string"  # what a parser handed back where a dict was expected

    def broken_ingest(engine, plan, step, raw):
        return parsed["hashes"]

    monkeypatch.setattr(acting.get("ticketer"), "ingest", broken_ingest)
    plan = c.post("/api/ticketer", json={"kind": "golden", "domain": "corp.example",
                                         "domain_sid": "S-1-5-21-1-2-3", "username": "Administrator",
                                         "credential_id": loot_id, "dc_ip": "10.213.77.20"},
                  headers=headers).json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=headers)
    settle(c, plan["id"])
    done = c.get(f"/api/plans/{plan['id']}").json()
    assert done["status"] == "failed" and "TypeError" in done["steps"][0]["error"]


def test_the_preview_uses_a_stand_in_of_the_depot_item_s_own_kind(settings, runner):
    """A plan is checked with a secret of the kind the depot item is, not with the password the
    preview used to assume. So the tool's own request model gives the verdict -- it accepts the
    keyword or it does not -- and a tool that cannot take that kind is refused with the reason."""
    c = client(settings, runner)
    sign_in(c)
    headers = {"X-Operator-Token": c.token}

    def loot(kind, value, **more):
        return c.post("/api/loot", json={"kind": kind, "value": value, **more}, headers=headers).json()["id"]

    hash_id = loot("hash", "aabbccddaabbccddaabbccddaabbccdd", account="krbtgt", realm="corp.example",
                   hash_type="nt")
    ticket_id = loot("ticket", "RkFLRS1USUNLRVQtQ0NBQ0hF")
    ticketer = dict(kind="golden", domain="corp.example", domain_sid="S-1-5-21-1-2-3",
                    username="Administrator", dc_ip="10.213.77.20")
    spray = dict(domain_controller_ip="10.213.77.10", domain="corp.example", users=["alice"])

    forged = c.post("/api/ticketer", json={**ticketer, "credential_id": hash_id}, headers=headers)
    assert forged.status_code == 200 and "********" in forged.json()["steps"][0]["command"]
    sprayed = c.post("/api/spray", json={**spray, "credential_id": hash_id}, headers=headers)
    assert sprayed.status_code == 200  # a spray can be run with a hash (pass the hash)

    refused = c.post("/api/spray", json={**spray, "credential_id": ticket_id}, headers=headers)
    assert refused.status_code == 422 and "spray cannot use depot item" in refused.json()["detail"]
    assert "(a ticket)" in refused.json()["detail"]
    unknown = c.post("/api/ticketer", json={**ticketer, "credential_id": "no-such-item"}, headers=headers)
    assert unknown.status_code == 422 and "unknown depot item: no-such-item" in unknown.json()["detail"]


def test_collect_and_enum_are_registered_acting_kinds():
    # Both built-ins register on import; the engine dispatches by kind through the open registry.
    assert "collect" in acting.kinds()
    assert "enum" in acting.kinds()
    collect = acting.get("collect")
    assert collect.reveal is True and collect.needs_directory is True and collect.tool == "sharphound"
    enum = acting.get("enum")
    assert enum.reveal is False and enum.needs_directory is False and enum.tool == "netexec"
    certipy_find = acting.get("certipy_find")
    assert certipy_find.reveal is True and certipy_find.needs_directory is False and certipy_find.tool == "certipy"


def test_certipy_find_runs_through_the_acting_lifecycle(settings, runner):
    """certipy_find is a reveal=True acting config on step.acting: a revealed credential in, a
    list of vulnerable templates out, the secret in neither the plan nor the evidence log."""

    async def scenario():
        harness = Harness(settings, runner=runner)
        harness.loot.unlock(PASSPHRASE)
        loot = harness.loot.add_manual("password", "S3cret-Pass!", account="svc_adcs", realm="corp.example")
        plan = harness.playbooks.create_certipy(
            dc_ip="10.213.77.10", domain="corp.example", username="svc_adcs",
            credential_id=loot["id"], requested_by="operator",
        )
        harness.playbooks.approve(plan.id, "operator")
        task = harness.playbooks._tasks.get(plan.id)
        if task is not None:
            await task
        return harness, plan

    harness, plan = asyncio.run(scenario())
    stored = harness.store.plans[plan.id]
    assert stored.status.value == "done"
    assert stored.action_class.value == "auth_traverse" and stored.targets == ["10.213.77.10/32"]
    result = stored.steps[0].result
    assert result["vulnerable"] == 2
    assert {t["name"] for t in result["templates"]} == {"UserAuth", "CORP-CA"}
    assert {e for t in result["templates"] for e in t["escs"]} == {"ESC1", "ESC8"}

    # the runner got the real secret from the depot
    assert runner.certipies and runner.certipies[0].password == "S3cret-Pass!"
    # which appears in neither the stored plan nor the evidence log; the command is masked
    evidence = (harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (harness.dir / "state.json").read_text(encoding="utf-8")
    assert "S3cret-Pass!" not in evidence and "S3cret-Pass!" not in state
    assert "********" in stored.steps[0].command and "S3cret-Pass!" not in stored.steps[0].command


def test_a_plan_with_nothing_to_log_in_with_is_refused_rather_than_approved_to_fail(settings, runner):
    """A login is one depot item: a credential, or a Kerberos ticket. A request that names neither
    (an empty credential id and no ticket) used to be created, approved, and fail at run time."""
    c = client(settings, runner)
    sign_in(c)
    headers = {"X-Operator-Token": c.token}
    refused = c.post("/api/remote_exec", json={"host": "10.213.77.20", "username": "Administrator",
                                              "domain": "corp.example", "method": "wmiexec",
                                              "command": "whoami", "credential_id": ""}, headers=headers)
    assert refused.status_code == 422 and "exactly one of: credential_id" in refused.json()["detail"]
