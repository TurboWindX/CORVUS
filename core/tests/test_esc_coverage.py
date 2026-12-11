"""ESC coverage, end to end. One assertion per ESC that it traverses the whole stack:

  enumeration (certipy find parser) ; and for every EXPLOITABLE ESC the full pipe
  API -> plan -> acting engine -> FakeRunner -> parse -> depot/ChangeRecord -> done.

The ESCs certipy 5.1.0 cannot exploit (ESC5/8/11/12/14 as `certipy` primitives) are asserted to be
DELIBERATELY absent from the exploit surface, so "not covered" is a tested boundary, not an oversight.
This module is the single place that proves the whole ESC1..ESC17 matrix is wired."""

from __future__ import annotations

import pytest

from turboharness.tools import certipy as cp

# importing the API registers both ADCS acting descriptors
from turboharness.api import app as _app  # noqa: F401

from conftest import FakeRunner
from test_api import PASSPHRASE, client, sign_in
from test_mission import settle

V = cp.AdWriteVariant


def _h(c):
    return {"X-Operator-Token": c.token}


def _login(c, account="jdoe") -> str:
    return c.post("/api/loot", json={"kind": "password", "value": "LowPriv-P@ss!", "account": account,
                                     "realm": "corp.example"}, headers=_h(c)).json()["id"]


def _run(c, path, body):
    created = c.post(path, json=body, headers=_h(c))
    assert created.status_code == 200, created.text
    plan = created.json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    return c.get(f"/api/plans/{plan['id']}").json()


# -- enumeration: find reports every ESC1..ESC17 ------------------------------------------------

def test_find_enumeration_surfaces_esc1_through_esc17():
    lines = ["Certificate Templates", "  0", "    Template Name                       : EveryEsc",
             "    [!] Vulnerabilities"]
    for n in range(1, 18):
        lines.append(f"      ESC{n}                              : vuln {n}")
    found = cp.parse_findings("\n".join(lines) + "\n")
    assert found and found[0].escs == [f"ESC{n}" for n in range(1, 18)]  # none dropped, none invented


# -- mint tier (adcs_exploit): every read-abuse / agent ESC, end to end --------------------------

# (esc label, extra body fields) -- each drives a different certipy req option set through one pipe
_MINT_CASES = [
    ("esc1", {"upn": "administrator@corp.example", "sid": "S-1-5-21-1-2-3-500"}),
    ("esc2", {}),                                                                 # template only
    ("esc6", {"upn": "administrator@corp.example", "sid": "S-1-5-21-1-2-3-500"}), # CA-wide SAN
    ("esc13", {}),                                                                # issuance policy template
    ("esc15", {"application_policies": ["Client Authentication"]}),
    ("esc17", {"subject": "CN=Administrator", "application_policies": ["Client Authentication"]}),
    ("esc3", {"agent_template": "EnrollmentAgent", "on_behalf_of": "CORP\\administrator"}),
]


@pytest.mark.parametrize("label,extra", _MINT_CASES, ids=[c[0] for c in _MINT_CASES])
def test_mint_tier_esc_end_to_end(settings, runner, label, extra):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    body = {"dc_ip": "10.213.77.10", "domain": "corp.example", "username": "jdoe",
            "credential_id": _login(c), "ca": "CORP-CA", "template": "UserAuth", **extra}
    done = _run(c, "/api/adcs_exploit", body)
    assert done["status"] == "done", f"{label}: {done.get('note') or done['steps'][0].get('error')}"
    res = done["steps"][0]["result"]
    assert res["minted"] and res["authenticated"], f"{label} did not mint+auth"
    # the recovered NT hash reached the depot -- the end of the pipe
    assert [i for i in c.harness.loot.items.values() if i.kind.value == "hash" and i.hash_type == "nt"], label


# the certipy flag each mint ESC must put on the wire (so a permissive fake cannot hide a miswiring)
_MINT_FLAG = {
    "esc1": ("-upn", True), "esc2": ("-upn", False), "esc6": ("-upn", True),
    "esc13": ("-upn", False), "esc15": ("-application-policies", True),
    "esc17": ("-subject", True), "esc3": ("-on-behalf-of", True),
}


@pytest.mark.parametrize("label,extra", _MINT_CASES, ids=[c[0] for c in _MINT_CASES])
def test_mint_tier_argv_puts_the_right_flag_on_the_wire(label, extra):
    req = cp.CertipyReqRequest(domain="corp.example", username="jdoe", dc_ip="10.0.0.1", ca="CORP-CA",
                               template="UserAuth", password="x", **extra)
    # ESC3's defining flag is on the on-behalf-of (step 2) argv; the rest on a plain req
    argv = (cp.build_req_argv(req, out_base="/w/m", obo_pfx="/w/a.pfx") if req.is_esc3()
            else cp.build_req_argv(req, out_base="/w/m"))
    flag, present = _MINT_FLAG[label]
    assert (flag in argv) is present, f"{label}: expected {flag} present={present} in {argv}"


# -- AD-write tier (adcs_adwrite): every write ESC, end to end, with revert -----------------------

_ADWRITE_CASES = [
    ("esc4", {"variant": "esc4", "template": "WebServer", "upn": "administrator@corp.example",
              "sid": "S-1-5-21-1-2-3-500"}),
    ("esc7-enable", {"variant": "esc7", "esc7_right": "enable_template", "esc7_template": "VulnTpl",
                     "upn": "administrator@corp.example"}),
    ("esc7-issue", {"variant": "esc7", "esc7_right": "issue_request", "template": "SubCA",
                    "upn": "administrator@corp.example"}),
    ("esc9", {"variant": "esc9", "username": "attacker$", "template": "User",
              "target_account": "attacker$", "victim_upn": "administrator"}),
    ("esc10", {"variant": "esc10", "username": "attacker$", "template": "User",
               "target_account": "attacker$", "victim_upn": "administrator"}),
    ("esc16", {"variant": "esc16", "username": "attacker$", "template": "User",
               "target_account": "attacker$", "victim_upn": "administrator"}),
]


@pytest.mark.parametrize("label,extra", _ADWRITE_CASES, ids=[c[0] for c in _ADWRITE_CASES])
def test_adwrite_tier_esc_end_to_end(settings, runner, label, extra):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    body = {"dc_ip": "10.213.77.10", "domain": "corp.example",
            "username": extra.get("username", "jdoe"), "credential_id": _login(c, extra.get("username", "jdoe")),
            "ca": "CORP-CA", **{k: v for k, v in extra.items() if k != "username"}}
    done = _run(c, "/api/adcs_adwrite", body)
    assert done["status"] == "done", f"{label}: {done.get('note') or done['steps'][0].get('error')}"
    res = done["steps"][0]["result"]
    assert res["minted"] and res["authenticated"], f"{label} did not mint+auth"
    assert res["reverted"] and not res["revert_failed"], f"{label} did not auto-revert"
    assert [i for i in c.harness.loot.items.values() if i.kind.value == "hash" and i.hash_type == "nt"], label


# -- the boundary: the non-certipy-exploitable ESCs are intentionally NOT an exploit surface -------

def test_adwrite_variants_are_exactly_the_write_escs():
    assert {v.value for v in cp.AdWriteVariant} == {"esc4", "esc7", "esc9", "esc10", "esc16"}


@pytest.mark.parametrize("bad", ["esc5", "esc8", "esc11", "esc12", "esc14", "esc1"])
def test_non_adwrite_escs_are_rejected_not_silently_accepted(settings, runner, bad):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    body = {"variant": bad, "dc_ip": "10.213.77.10", "domain": "corp.example", "username": "jdoe",
            "credential_id": _login(c), "ca": "CORP-CA", "template": "T"}
    # an unknown/ non-write variant must be refused by the API, never quietly run as something else
    assert c.post("/api/adcs_adwrite", json=body, headers=_h(c)).status_code == 422
