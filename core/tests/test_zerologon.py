"""Unit tests for the zerologon tool module (NetExec zerologon, detection only)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from turboharness.tools import zerologon
from turboharness.policy.scope import ActionClass


def test_check_argv_null_session():
    req = zerologon.ZerologonRequest(host="10.0.0.10")
    assert zerologon.build_argv(req) == ["nxc", "smb", "10.0.0.10", "-u", "", "-p", "", "-M", "zerologon"]


def test_check_argv_with_login():
    req = zerologon.ZerologonRequest(host="10.0.0.10", username="jdoe", password="P@ss", domain="corp.example")
    assert zerologon.build_argv(req) == [
        "nxc", "smb", "10.0.0.10", "-u", "jdoe", "-p", "P@ss", "-d", "corp.example", "-M", "zerologon",
    ]


def test_mask_stars_the_connection_password():
    req = zerologon.ZerologonRequest(host="10.0.0.10", username="jdoe", password="SuperSecret1")
    rendered = zerologon.render_command(req)
    assert "SuperSecret1" not in rendered
    assert "********" in rendered


def test_reset_is_refused():
    with pytest.raises(ValueError, match="CHECK only"):
        zerologon.ZerologonRequest(host="10.0.0.10", reset=True)


def test_reset_refused_even_with_login():
    with pytest.raises(ValueError, match="out of scope"):
        zerologon.ZerologonRequest(host="10.0.0.10", username="jdoe", password="P@ss", reset=True)


def test_password_without_username_rejected():
    with pytest.raises(ValueError, match="needs a username"):
        zerologon.ZerologonRequest(host="10.0.0.10", password="P@ss")


def test_host_must_be_ip():
    with pytest.raises(ValueError, match="must be an IP"):
        zerologon.ZerologonRequest(host="dc01.corp.example")


def test_guard_rejects_unsafe_domain_passthrough():
    # a control char in the password is caught by the field validator before argv is built
    with pytest.raises(ValueError, match="control characters"):
        zerologon.ZerologonRequest(host="10.0.0.10", username="jdoe", password="bad\x00pw")


def test_action_class_is_intrusive():
    req = zerologon.ZerologonRequest(host="10.0.0.10")
    assert req.action_class() is ActionClass.intrusive
    assert zerologon.ACTION_CLASS is ActionClass.intrusive


def test_parse_vulnerable():
    out = (
        "SMB         10.0.0.10    445    DC01    [*] Windows 10 x64\n"
        "SMB         10.0.0.10    445    DC01    VULNERABLE\n"
        "SMB         10.0.0.10    445    DC01    Next step: https://github.com/dirkjanm/CVE-2020-1472\n"
    )
    res = zerologon.parse_zerologon(out)
    assert res["vulnerable"] is True
    assert "zero" in res["detail"].lower()


def test_parse_patched():
    out = (
        "SMB         10.0.0.10    445    DC01    [*] Windows 10 x64\n"
        "SMB         10.0.0.10    445    DC01    Attack failed. Target is probably patched.\n"
    )
    res = zerologon.parse_zerologon(out)
    assert res["vulnerable"] is False
    assert "patched" in res["detail"].lower()


def test_parse_not_a_dc():
    out = "SMB  10.0.0.50  445  WS01  Error while connecting to host: DCERPCException, which means this is probably not a DC!\n"
    res = zerologon.parse_zerologon(out)
    assert res["vulnerable"] is False
    assert "not a dc" in res["detail"].lower()


def test_spec_roundtrip():
    """The spec names a depot item and holds no password; the request carries the one it is given."""
    spec = zerologon.ZerologonSpec(host="10.0.0.10", username="jdoe", domain="corp.example",
                                   credential_id="loot-1")
    assert "password" not in spec.model_dump()
    with pytest.raises(ValidationError):
        zerologon.ZerologonSpec(host="10.0.0.10", username="jdoe", password="P@ss")
    req = spec.to_request(password="P@ss")
    assert req.host == "10.0.0.10" and req.username == "jdoe" and req.password == "P@ss"
    assert zerologon.build_argv(req)[-1] == "zerologon"
    # no credential named: the null session, and nothing to reveal
    bare = zerologon.ZerologonSpec(host="10.0.0.10").to_request()
    assert bare.password is None and bare.username == ""
    assert zerologon.build_argv(bare)[3:7] == ["-u", "", "-p", ""]
