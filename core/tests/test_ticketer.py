"""Unit tests for the ticketer tool module (impacket ticketer.py: golden/silver ticket forging).
Verified against Impacket v0.13.1: -spn => silver / omitted => golden; -nthash|-aesKey sign; the
ccache is <target with '/'->'.'>.ccache; the save line is "Saving/Updating ticket in <f>.ccache"."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

import turboharness.runner as runner_module
from turboharness.policy.scope import ActionClass
from turboharness.runner import create_runner_app
from turboharness.tools import ticketer

KRBTGT_NT = "a" * 32
SVC_AES = "b" * 64


def _golden(**over):
    base = dict(kind="golden", domain="corp.example", domain_sid="S-1-5-21-1-2-3",
                username="Administrator", nthash=KRBTGT_NT)
    base.update(over)
    return ticketer.TicketerRequest(**base)


def _silver(**over):
    base = dict(kind="silver", domain="corp.example", domain_sid="S-1-5-21-1-2-3",
                username="Administrator", spn="cifs/dc01.corp.example", nthash=KRBTGT_NT)
    base.update(over)
    return ticketer.TicketerRequest(**base)


def test_golden_argv():
    argv = ticketer.build_argv(_golden())
    assert argv == ["-nthash", KRBTGT_NT, "-domain-sid", "S-1-5-21-1-2-3",
                    "-domain", "corp.example", "Administrator"]
    assert "-spn" not in argv


def test_silver_argv_has_spn():
    argv = ticketer.build_argv(_silver())
    assert "-spn" in argv and argv[argv.index("-spn") + 1] == "cifs/dc01.corp.example"
    assert argv[-1] == "Administrator"


def test_aeskey_argv():
    argv = ticketer.build_argv(_golden(nthash=None, aes_key=SVC_AES))
    assert argv[:2] == ["-aesKey", SVC_AES]
    assert "-nthash" not in argv


def test_mask_stars_the_signing_key():
    masked = ticketer.build_argv(_golden(), mask=True)
    assert KRBTGT_NT not in masked and ticketer._STARS in masked
    assert ticketer.render_command(_golden()).count(KRBTGT_NT) == 0
    assert ticketer._STARS in ticketer.render_command(_silver())


def test_guard_rejects_injection():
    # a crafted domain_sid can't carry shell metacharacters past the guard
    with pytest.raises(ValidationError):
        _golden(domain_sid="S-1-5-21-1-2-3; rm -rf /")


def test_silver_without_spn_rejected():
    with pytest.raises(ValidationError):
        ticketer.TicketerRequest(kind="silver", domain="corp.example", domain_sid="S-1-5-21-1-2-3",
                                 username="Administrator", nthash=KRBTGT_NT)


def test_golden_with_spn_rejected():
    with pytest.raises(ValidationError):
        _golden(spn="cifs/dc01.corp.example")


def test_requires_exactly_one_key():
    with pytest.raises(ValidationError):   # none
        ticketer.TicketerRequest(kind="golden", domain="corp.example",
                                 domain_sid="S-1-5-21-1-2-3", username="Administrator")
    with pytest.raises(ValidationError):   # both
        _golden(aes_key=SVC_AES)


def test_ccache_path_naming():
    assert ticketer.ccache_path(_golden()) == "Administrator.ccache"
    # a svc/host principal has its '/' rewritten to '.' (source line 989)
    assert ticketer.ccache_path(_golden(username="svc/host")) == "svc.host.ccache"


def test_parse_saved_line():
    out = ticketer.parse_ticketer("[*] Saving/Updating ticket in Administrator.ccache\n")
    assert out == {"saved": True, "ccache": "Administrator.ccache", "error": None}


def test_parse_without_bullet():
    out = ticketer.parse_ticketer("Saving/Updating ticket in svc.host.ccache")
    assert out["saved"] and out["ccache"] == "svc.host.ccache"


def test_parse_failure():
    out = ticketer.parse_ticketer("[-] Kerberos SessionError: KDC_ERR_ETYPE_NOSUPP\n")
    assert out["saved"] is False and out["ccache"] is None
    assert "KDC_ERR_ETYPE_NOSUPP" in out["error"]


def test_action_class_intrusive():
    assert _golden().action_class() is ActionClass.intrusive
    assert ticketer.TicketerSpec(kind="golden", domain="corp.example",
                                 domain_sid="S-1-5-21-1-2-3", username="Administrator",
                                 credential_id="loot-1").action_class() is ActionClass.intrusive


def test_spec_roundtrip():
    spec = ticketer.TicketerSpec(kind="silver", domain="corp.example", domain_sid="S-1-5-21-1-2-3",
                                 username="Administrator", spn="cifs/dc01.corp.example",
                                 credential_id="loot-1")
    req = spec.to_request(nthash=KRBTGT_NT)
    assert req.kind is ticketer.Kind.silver and req.spn == "cifs/dc01.corp.example"
    assert ticketer.build_argv(req)[-1] == "Administrator"


# -- the runner job (the end-to-end tests use a fake runner and never run it) ------------------

CCACHE = bytes(range(256)) * 4  # stands in for the forged credential cache ticketer writes


class _FakeProc:
    def __init__(self, stdout_text: str):
        self.returncode = 0
        self._out = stdout_text.encode("utf-8")

    async def communicate(self):
        return self._out, b""


def test_runner_returns_the_forged_ccache(settings, monkeypatch):
    """The runner job ships back the ccache ticketer wrote. It reads the parser's own keys: the job
    once read a key the parser never returns, so every SUCCESSFUL forge failed after the forge had
    already run, and no fake-runner test could see it."""
    async def fake_exec(*argv, **kwargs):
        Path(kwargs["cwd"], "Administrator.ccache").write_bytes(CCACHE)
        return _FakeProc("Saving/Updating ticket in Administrator.ccache\n")

    monkeypatch.setattr(runner_module.asyncio, "create_subprocess_exec", fake_exec)
    locked = {"locked": True, "selected": "10.213.77.0/24", "interface": "eth1", "problem": "", "generation": 1}

    async def gate():
        return locked

    async def table():
        return [{"dst": "10.213.77.0/24", "dev": "eth1"}]

    with TestClient(create_runner_app(settings, gate=gate, routes=table)) as c:
        job = c.post("/ticketer", json={"kind": "golden", "domain": "corp.example",
                                        "domain_sid": "S-1-5-21-1-2-3", "username": "Administrator",
                                        "nthash": KRBTGT_NT, "dc_ip": "10.213.77.20"})
        assert job.status_code == 200, job.text
        for _ in range(200):
            state = c.get(f"/jobs/{job.json()['id']}").json()
            if state["status"] != "running":
                break
        assert state["status"] == "done", state.get("stderr")
        assert base64.b64decode(state["ticketer"]["ccache_b64"]) == CCACHE
        assert state["ticketer"]["ccache_name"] == "Administrator.ccache"
        assert KRBTGT_NT not in " ".join(state["argv"])  # the job stores the masked command


# -- trust tickets and the PAC additions ------------------------------------------------------------
def _trust(**over):
    base = dict(kind="trust", domain="north.sevenkingdoms.local", domain_sid="S-1-5-21-638448100-4005671799-261795860",
                username="trustfakeuser", spn="krbtgt/sevenkingdoms.local", nthash=KRBTGT_NT)
    base.update(over)
    return ticketer.TicketerRequest(**base)


def test_trust_argv_is_the_trust_key_the_other_realm_and_the_extra_sid():
    req = _trust(extra_sid="S-1-5-21-1409754491-4246775990-3914137275-519")
    assert ticketer.build_argv(req) == [
        "-nthash", KRBTGT_NT, "-extra-sid", "S-1-5-21-1409754491-4246775990-3914137275-519",
        "-spn", "krbtgt/sevenkingdoms.local",
        "-domain-sid", "S-1-5-21-638448100-4005671799-261795860",
        "-domain", "north.sevenkingdoms.local", "trustfakeuser"]
    assert ticketer.render_command(req).startswith("ticketer.py -nthash ******** -extra-sid")
    assert ticketer.ccache_path(req) == "trustfakeuser.ccache"


def test_a_golden_ticket_can_carry_another_domains_group():
    argv = ticketer.build_argv(_golden(extra_sid="S-1-5-21-1409754491-4246775990-3914137275-1132",
                                       groups=["512", "513"], user_id=500))
    assert argv == ["-nthash", KRBTGT_NT, "-extra-sid", "S-1-5-21-1409754491-4246775990-3914137275-1132",
                    "-groups", "512,513", "-user-id", "500", "-domain-sid", "S-1-5-21-1-2-3",
                    "-domain", "corp.example", "Administrator"]


def test_what_the_trust_kind_refuses():
    for over in ({"spn": None}, {"spn": "cifs/parent.example"}, {"spn": "krbtgt/parent"},
                 {"extra_sid": "S-1-5-32-544"}, {"extra_sid": "519"}, {"groups": ["Domain Admins"]},
                 {"groups": ["a"]}, {"user_id": -1}):
        with pytest.raises(ValidationError):
            _trust(**over)
    with pytest.raises(ValidationError):       # krbtgt/<domain> is a trust ticket, by name
        _silver(spn="krbtgt/parent.example")
    with pytest.raises(ValidationError):       # a silver ticket carries no PAC additions
        _silver(extra_sid="S-1-5-21-1-2-3-519")
    with pytest.raises(ValidationError):      # the plan's own check, before anything is revealed
        ticketer.TicketerSpec(kind="trust", domain="north.sevenkingdoms.local",
                              domain_sid="S-1-5-21-638448100-4005671799-261795860",
                              username="trustfakeuser", spn="cifs/x.example", credential_id="x")
