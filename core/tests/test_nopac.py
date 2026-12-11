"""Unit tests for the nopac tool module (NetExec -M nopac, a noPac vulnerability CHECK).

The module is check-only, so these cover the argv, secret masking, the injection guard, one-secret
validation, and the parser against the real output shapes (vulnerable + not-vulnerable + no-verdict),
including the NetExec 4-column line prefix.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from turboharness.policy.scope import ActionClass
from turboharness.tools import nopac


def _req(**over):
    base = dict(domain="corp.example", username="jdoe", dc_ip="10.0.0.10", password="P@ss")
    base.update(over)
    return nopac.NopacRequest(**base)


def test_action_class_intrusive():
    assert nopac.ACTION_CLASS is ActionClass.intrusive
    assert _req().action_class() is ActionClass.intrusive


def test_argv_password():
    argv = nopac.build_argv(_req())
    assert argv == ["nxc", "smb", "10.0.0.10", "-u", "jdoe", "-d", "corp.example",
                    "-p", "P@ss", "-M", "nopac"]


def test_argv_nt_hash_pads_lm():
    argv = nopac.build_argv(_req(password=None, nt_hash="a" * 32))
    assert "-H" in argv
    assert argv[argv.index("-H") + 1] == f"{nopac._BLANK_LM}:{'a' * 32}"
    assert argv[-2:] == ["-M", "nopac"]


def test_argv_aes_key():
    argv = nopac.build_argv(_req(password=None, aes_key="b" * 64))
    assert "--aesKey" in argv and argv[argv.index("--aesKey") + 1] == "b" * 64


def test_mask_stars_the_secret():
    masked = nopac.build_argv(_req(), mask=True)
    assert "P@ss" not in masked and "********" in masked
    assert "********" in nopac.render_command(_req())
    assert "P@ss" not in nopac.render_command(_req())


def test_mask_stars_hash_and_aes():
    assert "********" in nopac.build_argv(_req(password=None, nt_hash="a" * 32), mask=True)
    assert "********" in nopac.build_argv(_req(password=None, aes_key="b" * 64), mask=True)


def test_one_secret_required():
    with pytest.raises(ValidationError):
        _req(password=None)  # zero secrets
    with pytest.raises(ValidationError):
        _req(nt_hash="a" * 32)  # password + nt_hash = two


def test_lm_only_with_nt():
    with pytest.raises(ValidationError):
        _req(password=None, lm_hash="a" * 32)  # lm without nt


def test_dc_ip_must_be_ip():
    with pytest.raises(ValidationError):
        _req(dc_ip="dc01.corp.example")


def test_guard_rejects_injection_in_username():
    with pytest.raises(ValidationError):
        _req(username="jdoe; rm -rf /")


def test_bad_hash_rejected():
    with pytest.raises(ValidationError):
        _req(password=None, nt_hash="nothex" * 5)


def test_spec_roundtrips_without_secret():
    spec = nopac.NopacSpec(domain="corp.example", username="jdoe", dc_ip="10.0.0.10",
                           credential_id="loot-123")
    assert "credential_id" in spec.model_dump() and "password" not in spec.model_dump()
    req = spec.to_request(password="P@ss")
    assert req.password == "P@ss" and req.dc_ip == "10.0.0.10"


# ---- parser, against the real module output (with NetExec's `SMB host port name` prefix) ----

_VULN_OUT = """\
SMB         10.0.0.10   445    DC01    [*] Windows 10 / Server 2019 Build 17763 x64
SMB         10.0.0.10   445    DC01    [+] corp.example\\jdoe:P@ss
SMB         10.0.0.10   445    DC01    TGT with PAC size 1549
SMB         10.0.0.10   445    DC01    TGT without PAC size 1337
SMB         10.0.0.10   445    DC01    \n\
SMB         10.0.0.10   445    DC01    VULNERABLE
SMB         10.0.0.10   445    DC01    Next step: https://github.com/Ridter/noPac
"""

_NOTVULN_OUT = """\
SMB         10.0.0.10   445    DC01    [+] corp.example\\jdoe:P@ss
SMB         10.0.0.10   445    DC01    TGT with PAC size 1500
SMB         10.0.0.10   445    DC01    TGT without PAC size 1500
"""

_NOVERDICT_OUT = """\
SMB         10.0.0.10   445    DC01    [-] error connecting to Kerberos
"""


def test_parse_vulnerable():
    res = nopac.parse_nopac(_VULN_OUT)
    assert res["vulnerable"] is True
    assert res["tgt_with_pac"] == 1549 and res["tgt_without_pac"] == 1337
    assert res["ticket_saved"] is False
    assert "vulnerable" in res["detail"].lower()


def test_parse_not_vulnerable():
    res = nopac.parse_nopac(_NOTVULN_OUT)
    assert res["vulnerable"] is False
    assert res["tgt_with_pac"] == 1500 and res["tgt_without_pac"] == 1500
    assert "not vulnerable" in res["detail"].lower()


def test_parse_no_verdict():
    res = nopac.parse_nopac(_NOVERDICT_OUT)
    assert res["vulnerable"] is False
    assert res["tgt_with_pac"] is None and res["tgt_without_pac"] is None
    assert "no verdict" in res["detail"].lower()
