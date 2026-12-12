"""Kerberos delegation (delegation) end to end: enum is metadata only; a getST ccache reaches the
depot as a ticket and NOTHING else; an RBCD write is auto-reverted and a FAILED revert is surfaced
loudly (plan note + manual command), never a clean success; and no key material leaks to the log."""

from __future__ import annotations

from pathlib import Path

import pytest

# importing the acting module registers the delegation descriptor
from turboharness.playbooks.acting_delegation import create_delegation
from turboharness.api import app as _app  # noqa: F401

from conftest import FakeRunner
from test_api import PASSPHRASE, client, sign_in
from test_mission import settle


def _h(c):
    return {"X-Operator-Token": c.token}


def _login(c) -> str:
    return c.post("/api/loot", json={"kind": "password", "value": "LowPriv-P@ss!", "account": "jdoe",
                                     "realm": "corp.example"}, headers=_h(c)).json()["id"]


def _run(c, **kw) -> dict:
    plan = create_delegation(c.harness.playbooks, dc_ip="10.213.77.10", domain="corp.example",
                             username="jdoe", credential_id=_login(c), requested_by="operator", **kw)
    c.post(f"/api/plans/{plan.id}/approve", headers=_h(c))
    settle(c, plan.id)
    return c.get(f"/api/plans/{plan.id}").json()


def test_enum_is_metadata_only(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, operation="enum")
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    res = done["steps"][0]["result"]
    assert res["operation"] == "enum" and res["count"] == 1
    assert res["delegations"][0]["account"] == "WS01$"


def test_rbcd_writes_and_auto_reverts(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, operation="rbcd", delegate_from="attacker$", delegate_to="WS01$")
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    res = done["steps"][0]["result"]
    assert res["operation"] == "rbcd" and res["reverted"] and not res["revert_failed"]
    assert res["change_kind"] == "rbcd" and res["change_object"] == "WS01$"


def test_rbcd_failed_revert_is_surfaced_loudly(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    runner._set_deleg_revert(False)  # the remove fails -> the delegation stays in place
    done = _run(c, operation="rbcd", delegate_from="attacker$", delegate_to="WS01$")
    assert done["status"] == "done"  # the write landed; failing the job would hide it
    res = done["steps"][0]["result"]
    assert res["revert_failed"] and not res["reverted"] and res["manual_revert"]
    assert "WARNING" in (done.get("note") or "") and "by hand" in done["note"]
    art = list(Path(c.harness.dir).rglob("delegation.txt"))
    assert art and "STILL OPEN" in art[0].read_text(encoding="utf-8")


def test_a_kept_rbcd_write_says_it_is_open_and_rbcd_remove_closes_it(settings, runner):
    """The chain for a right to write a computer: the write stays (keep), the ticket is asked for as
    the trusted account, and rbcd_remove takes the write back off."""
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    kept = _run(c, operation="rbcd", delegate_from="attacker$", delegate_to="WS01$", keep=True)
    assert kept["status"] == "done", kept.get("note") or kept["steps"][0]["result"]
    res = kept["steps"][0]["result"]
    assert res["left_open"] and res["wrote"] and not res["revert_failed"]
    assert "left open on purpose" in kept["note"] and "WS01$ trusts attacker$" in kept["note"]
    assert "-action write" in kept["steps"][0]["command"]
    art = list(Path(c.harness.dir).rglob("delegation.txt"))
    assert art and "left open on purpose" in art[0].read_text(encoding="utf-8")

    # the ticket is asked for as the account the victim now trusts (the same login in this test)
    ticket = _run(c, operation="constrained", impersonate="administrator",
                  spn="cifs/ws01.corp.example")
    assert ticket["status"] == "done" and ticket["steps"][0]["result"]["ticket_stored"]
    assert "attacker" not in ticket["steps"][0]["command"].split()[1]   # the login, not delegate_from

    closed = _run(c, operation="rbcd_remove", delegate_from="attacker$", delegate_to="WS01$")
    assert closed["status"] == "done", closed.get("note") or closed["steps"][0]["result"]
    assert closed["steps"][0]["result"]["removed"] and closed["steps"][0]["result"]["reverted"]
    assert "-action remove" in closed["steps"][0]["command"]
    assert c.harness.loot.reveal([_login(c)], "t")     # the chain ran on one login each


def test_keep_is_refused_where_it_means_nothing(settings, runner):
    from turboharness.tools import delegation as dg
    c = client(settings, runner)
    sign_in(c)
    with pytest.raises(ValueError):
        dg.DelegationRequest(operation=dg.Operation.rbcd_remove, delegate_from="A$", delegate_to="V$",
                             keep=True, password="x", domain="corp.example", username="u", dc_ip="10.0.0.1")
    with pytest.raises(ValueError):
        dg.DelegationRequest(operation=dg.Operation.constrained, impersonate="administrator",
                             spn="cifs/ws01.corp.example", keep=True, password="x",
                             domain="corp.example", username="u", dc_ip="10.0.0.1")
    made = dg.DelegationRequest(operation=dg.Operation.rbcd_remove, delegate_from="A$", delegate_to="V$",
                                password="x", domain="corp.example", username="u", dc_ip="10.0.0.1")
    assert dg.build_argv(made)[3:7] == ["-delegate-from", "A$", "-action", "remove"]
    body = {"operation": "rbcd", "dc_ip": "10.213.77.10", "domain": "corp.example", "username": "jdoe",
            "credential_id": _login(c), "delegate_from": "a$", "delegate_to": "w$", "keep": True}
    made = c.post("/api/delegation", json=body, headers=_h(c))
    assert made.status_code == 200 and made.json()["steps"][0]["acting"]["keep"] is True
    body["operation"] = "constrained"
    body.update(impersonate="administrator", spn="cifs/ws01.corp.example")
    assert c.post("/api/delegation", json=body, headers=_h(c)).status_code == 422


def test_getst_stores_ticket_in_depot(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, operation="constrained", impersonate="administrator", spn="cifs/dc01.corp.example")
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    res = done["steps"][0]["result"]
    assert res["success"] and res["impersonated"] == "administrator" and res["ticket_stored"]
    tickets = [i for i in c.harness.loot.items.values() if i.kind.value == "ticket"]
    assert tickets and c.harness.loot.reveal([tickets[0].id], "t")[0]["value"] == FakeRunner.FAKE_CCACHE_B64


def test_delegation_leaks_no_ticket_or_login(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, operation="s4u2self", impersonate="administrator", spn="cifs/dc01.corp.example")
    assert done["status"] == "done"
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    for secret in (FakeRunner.FAKE_CCACHE_B64, "LowPriv-P@ss!"):
        assert secret not in evidence and secret not in state
    art = list(Path(c.harness.dir).rglob("delegation.txt"))
    assert art and FakeRunner.FAKE_CCACHE_B64 not in art[0].read_text(encoding="utf-8")


# -- addspn / dnstool: writes with left-open tracking ------------------------------------------

def test_addspn_writes_then_reverts_and_records_what_it_touched(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, operation="addspn", delegate_to="WS01$", spn="http/web01.corp.example")
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    res = done["steps"][0]["result"]
    assert res["operation"] == "addspn" and res["applied"]
    assert res["reverted"] and not res["revert_failed"]
    assert res["change_kind"] == "spn" and res["change_object"] == "WS01$"
    assert res["change_value"] == "http/web01.corp.example"
    art = list(Path(c.harness.dir).rglob("delegation.txt"))
    assert art and "reverted: yes" in art[0].read_text(encoding="utf-8")


def test_a_kept_dns_record_is_reported_open_with_its_revert(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    done = _run(c, operation="dnstool", record_fqdn="web01.corp.example",
                record_ip="10.213.77.11", keep=True)
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    res = done["steps"][0]["result"]
    assert res["left_open"] and res["reverted"] and not res["revert_failed"]
    assert res["change_kind"] == "dns" and "ldapdelete" in res["manual_revert"]
    assert "left open on purpose" in (done.get("note") or "")


def test_a_failed_dns_revert_is_surfaced_loudly(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    runner._set_deleg_revert(False)
    done = _run(c, operation="dnstool", record_fqdn="web01.corp.example", record_ip="10.213.77.11")
    assert done["status"] == "done"
    res = done["steps"][0]["result"]
    assert res["revert_failed"] and not res["reverted"] and res["manual_revert"]
    assert "WARNING" in (done.get("note") or "")
