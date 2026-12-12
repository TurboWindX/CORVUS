"""Unit tests for the ticketer tool module (impacket ticketer.py: golden/silver/trust forging and
the request-based diamond/sapphire kinds). Verified against Impacket v0.13.1: -spn => silver /
omitted => golden; -nthash|-aesKey sign; -request clones a real ticket for a valid -user login;
-impersonate is sapphire; the ccache is <target with '/'->'.'>.ccache; the save line is
"Saving/Updating ticket in <f>.ccache"."""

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


# -- diamond and sapphire: request-based tickets ---------------------------------------------------

AES = "c" * 64
LOGIN_PW = "Correct-Horse-Battery-Staple"


def _diamond(**over):
    base = dict(kind="diamond", domain="corp.example", domain_sid="S-1-5-21-1-2-3",
                username="Administrator", nthash=KRBTGT_NT, auth_user="CORP/alice",
                password=LOGIN_PW, dc_ip="10.213.77.20")
    base.update(over)
    return ticketer.TicketerRequest(**base)


def _sapphire(**over):
    base = dict(kind="sapphire", domain="corp.example", domain_sid="S-1-5-21-1-2-3",
                username="baduser", nthash=KRBTGT_NT, aes_key=AES, auth_user="CORP/alice",
                password=LOGIN_PW, impersonate="Administrator", user_id=500,
                dc_ip="10.213.77.20")
    base.update(over)
    return ticketer.TicketerRequest(**base)


def test_diamond_argv_requests_a_real_ticket_then_signs_it():
    argv = ticketer.build_argv(_diamond())
    assert argv == [
        "-nthash", KRBTGT_NT, "-request", "-user", "CORP/alice", "-password", LOGIN_PW,
        "-domain-sid", "S-1-5-21-1-2-3", "-domain", "corp.example", "-dc-ip", "10.213.77.20",
        "Administrator"]
    assert "-hashes" not in argv and "-spn" not in argv


def test_diamond_login_can_be_an_nt_hash():
    argv = ticketer.build_argv(_diamond(password=None, user_nthash="d" * 32))
    assert argv[argv.index("-hashes") + 1] == ":" + "d" * 32
    assert "-password" not in argv


def test_diamond_pac_additions_and_a_service_spn():
    argv = ticketer.build_argv(_diamond(groups=["512", "513"], user_id=500,
                                        extra_sid="S-1-5-21-9-9-9-519",
                                        spn="cifs/dc01.corp.example"))
    assert argv[argv.index("-extra-sid") + 1] == "S-1-5-21-9-9-9-519"
    assert argv[argv.index("-groups") + 1] == "512,513"
    assert argv[argv.index("-user-id") + 1] == "500"
    assert argv[argv.index("-spn") + 1] == "cifs/dc01.corp.example"


def test_sapphire_argv_has_both_keys_the_password_and_the_impersonated_account():
    argv = ticketer.build_argv(_sapphire())
    assert argv == [
        "-nthash", KRBTGT_NT, "-aesKey", AES, "-request", "-user", "CORP/alice",
        "-password", LOGIN_PW, "-impersonate", "Administrator", "-user-id", "500",
        "-domain-sid", "S-1-5-21-1-2-3", "-domain", "corp.example", "-dc-ip", "10.213.77.20",
        "baduser"]


def test_the_online_kinds_mask_every_secret():
    for request, secrets in ((_diamond(), (KRBTGT_NT, LOGIN_PW)),
                             (_sapphire(), (KRBTGT_NT, AES, LOGIN_PW))):
        masked = ticketer.build_argv(request, mask=True)
        command = ticketer.render_command(request)
        for secret in secrets:
            assert secret not in masked and secret not in command
        assert ticketer._STARS in masked


def test_what_the_online_kinds_refuse():
    for over in (
        {"dc_ip": None},                       # the KDC has to be named
        {"auth_user": None},                   # a valid account requests the real ticket
        {"password": None, "user_nthash": None},   # a diamond needs one login secret
        {"user_nthash": "d" * 32},             # ... not both
        {"impersonate": "Administrator"},      # that is sapphire
        {"password": "bad\x00password"},
        {"auth_user": "-danger"},              # argparse would read a leading dash as a flag
    ):
        with pytest.raises(ValidationError):
            _diamond(**over)
    for over in (
        {"aes_key": None},                     # impacket demands both keys
        {"nthash": None},
        {"password": None},                    # sapphire takes the password, not a hash
        {"password": None, "user_nthash": "d" * 32},
        {"impersonate": None},
        {"user_id": None},
        {"spn": "cifs/dc01.corp.example"},
        {"groups": ["512"]},
        {"extra_sid": "S-1-5-21-9-9-9-519"},
    ):
        with pytest.raises(ValidationError):
            _sapphire(**over)
    with pytest.raises(ValidationError):      # the offline kinds take no requester login
        _golden(auth_user="CORP/alice", password=LOGIN_PW)


def test_spec_names_the_items_and_from_depot_maps_their_roles():
    spec = ticketer.TicketerSpec(
        kind="sapphire", domain="corp.example", domain_sid="S-1-5-21-1-2-3",
        username="baduser", key_ids=["key-nt", "key-aes"], login_id="login-pw",
        auth_user="CORP/alice", impersonate="Administrator", user_id=500,
        dc_ip="10.213.77.20")
    assert spec.loot_ids == ["key-nt", "key-aes", "login-pw"]
    req = ticketer.from_depot(spec, [
        {"id": "key-nt", "kind": "hash", "hash_type": "nt", "value": KRBTGT_NT},
        {"id": "key-aes", "kind": "key", "value": AES},
        {"id": "login-pw", "kind": "password", "value": LOGIN_PW},
    ])
    assert (req.nthash, req.aes_key, req.password) == (KRBTGT_NT, AES, LOGIN_PW)
    assert req.impersonate == "Administrator" and req.user_id == 500
    assert req.kind is ticketer.Kind.sapphire


def test_from_depot_refuses_a_login_of_the_wrong_kind():
    spec = ticketer.TicketerSpec(
        kind="diamond", domain="corp.example", domain_sid="S-1-5-21-1-2-3",
        username="Administrator", key_ids=["key-nt"], login_id="login-aes",
        auth_user="CORP/alice", dc_ip="10.213.77.20")
    with pytest.raises(ValueError, match="requester's login"):
        ticketer.from_depot(spec, [
            {"id": "key-nt", "kind": "hash", "hash_type": "nt", "value": KRBTGT_NT},
            {"id": "login-aes", "kind": "key", "value": AES},
        ])


def test_what_the_online_specs_refuse():
    base = dict(kind="diamond", domain="corp.example", domain_sid="S-1-5-21-1-2-3",
                username="Administrator", key_ids=["k"], login_id="l", auth_user="CORP/alice",
                dc_ip="10.213.77.20")
    with pytest.raises(ValidationError):       # the offline form's single item is not for these
        ticketer.TicketerSpec(**{**base, "credential_id": "k"})
    with pytest.raises(ValidationError):       # both roles are named
        ticketer.TicketerSpec(**{k: v for k, v in base.items() if k != "login_id"})
    with pytest.raises(ValidationError):       # a role cannot name the same item twice
        ticketer.TicketerSpec(**{**base, "key_ids": ["l"], "login_id": "l"})
    with pytest.raises(ValidationError):       # sapphire: exactly two keys
        ticketer.TicketerSpec(**{**base, "kind": "sapphire", "impersonate": "Administrator",
                                 "user_id": 500})
    with pytest.raises(ValidationError):       # offline still needs its one credential_id
        ticketer.TicketerSpec(kind="golden", domain="corp.example", domain_sid="S-1-5-21-1-2-3",
                              username="Administrator")
