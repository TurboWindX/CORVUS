"""Replay real closed-port loopback failure fixtures against the harness's parsers and runner checks.

Each JSON fixture in `core/tests/fixtures/failures/` was captured by
`core/scripts/capture_failure_fixtures.py` running the harness's own `tools/*` command vectors
against `127.0.0.1` (closed ports, nothing leaves the container) inside `turboharness-runner`.

Two parsers cannot distinguish a closed port (exit 0 + `[-] ... Connection refused` on stdout)
from an empty result: `certipy.parse_findings` and `delegation.parse_find`. They read rows, and a
run that could not ask has none; it is the runner that tells the two apart (`runner._tool_failure`
quotes the failure bullet the tool printed), and `test_runner_hygiene.py` replays these captured
outputs through the runner for it.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from turboharness.runner import _nxc_mentioned_the_target
from turboharness.tools import (
    addcomputer,
    certipy,
    dacl,
    delegation,
    fileread,
    gettgt,
    ldap_enum,
    lsass,
    mssql,
    nopac,
    nxc_reads,
    remote_exec,
    secretsdump,
)
from turboharness.tools import zerologon

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "failures"

NXC_FIXTURES = [
    "lsass_closed",
    "secretsdump_nxc_closed",
    "nopac_closed",
    "zerologon_closed",
    "nxc_reads_webdav_closed",
    "ldap_enum_maq_closed",
    "nxc_reads_pre2k_closed",
    "mssql_logins_closed",
]

NON_NXC_FIXTURES = [
    "secretsdump_impacket_closed",
    "addcomputer_closed",
    "delegation_enum_closed",
    "dacl_grant_closed",
    "remote_exec_wmiexec_closed",
    "gettgt_closed",
    "fileread_smbclient_closed",
    "certipy_find_closed",
    "sharphound_closed",
]


def _load(name: str) -> dict:
    path = FIXTURES_DIR / f"{name}.json"
    return json.loads(path.read_text(encoding="utf-8"))


def test_all_fixture_files_are_clean_and_accounted_for():
    files = sorted(p.stem for p in FIXTURES_DIR.glob("*.json"))
    expected = sorted(NXC_FIXTURES + NON_NXC_FIXTURES)
    assert files == expected
    for name in files:
        fx = _load(name)
        assert fx["timed_out"] is False, f"{name} timed out during capture"
        assert "FakePass-000!" not in fx["stdout"]
        assert "FakePass-000!" not in fx["stderr"]
        assert "FakePass-000!" not in fx["masked_command"]


@pytest.mark.parametrize("name", NXC_FIXTURES)
def test_nxc_closed_port_is_caught_by_runner_silence_guard(name: str):
    """NetExec exits 0 with first-run setup lines only on a closed port. The runner's
    `_nxc_mentioned_the_target` gate must reject every one of them as an unreachable target."""
    fx = _load(name)
    assert fx["exit_code"] == 0
    assert _nxc_mentioned_the_target(fx["stdout"]) is False


def test_nxc_parsers_do_not_invent_findings_on_setup_only_output():
    """Even if fed NetExec's setup-only stdout directly, none of the parsers fabricate findings."""
    assert lsass.parse_lsass(_load("lsass_closed")["stdout"]) == []

    req_sd = secretsdump.SecretsDumpRequest(
        host="127.0.0.1", username="testuser", domain="corp.example", password="x", backend="nxc",
    )
    sd = secretsdump.parse_output(_load("secretsdump_nxc_closed")["stdout"], req_sd)
    assert sd["records"] == []

    np = nopac.parse_nopac(_load("nopac_closed")["stdout"])
    assert np["vulnerable"] is False
    assert "no verdict" in np["detail"].lower()

    zl = zerologon.parse_zerologon(_load("zerologon_closed")["stdout"])
    assert zl["vulnerable"] is False
    assert "no conclusive result" in zl["detail"].lower()

    wd = nxc_reads.parse_nxc_read(nxc_reads.ReadModule.webdav, _load("nxc_reads_webdav_closed")["stdout"])
    assert wd["metadata"]["enabled"] is False
    assert wd["secrets"] == []

    p2k = nxc_reads.parse_nxc_read(nxc_reads.ReadModule.pre2k, _load("nxc_reads_pre2k_closed")["stdout"])
    assert p2k["metadata"]["count"] == 0
    assert p2k["secrets"] == []

    maq = ldap_enum.parse_ldap_enum(ldap_enum.LdapModule.maq, _load("ldap_enum_maq_closed")["stdout"])
    assert maq["metadata"]["machine_account_quota"] is None
    assert maq["secrets"] == []

    sql = mssql.parse_logins(_load("mssql_logins_closed")["stdout"])
    assert sql["logins"] == []
    assert sql["count"] == 0


def test_secretsdump_impacket_closed_port_reports_error():
    fx = _load("secretsdump_impacket_closed")
    req = secretsdump.SecretsDumpRequest(
        host="127.0.0.1", username="testuser", domain="corp.example", password="x", backend="impacket",
    )
    res = secretsdump.parse_output(fx["stdout"], req)
    assert res["records"] == []
    assert res["errors"]
    assert "Connection refused" in res["errors"][0]


def test_addcomputer_closed_port_reports_failure_and_reason():
    fx = _load("addcomputer_closed")
    res = addcomputer.parse_add(fx["stdout"])
    assert res["added"] is False
    assert res["error"] and "Connection refused" in res["error"]


def test_dacl_grant_closed_port_reports_not_ok():
    fx = _load("dacl_grant_closed")
    res = dacl.parse_dacl_modify(fx["stdout"])
    assert res["ok"] is False


def test_remote_exec_wmiexec_closed_port_reports_failure_and_reason():
    fx = _load("remote_exec_wmiexec_closed")
    req = remote_exec.RemoteExecRequest(
        method="wmiexec", host="127.0.0.1", domain="corp.example", username="testuser",
        password="x", command="whoami",
    )
    res = remote_exec.parse_exec(fx["stdout"], req)
    assert fx["exit_code"] != 0
    assert res["succeeded"] is False
    assert res["stdout"] == ""
    assert res["errors"]
    assert "Connection refused" in res["errors"][0]


def test_gettgt_closed_port_reports_failure_and_reason():
    fx = _load("gettgt_closed")
    res = gettgt.parse_gettgt(fx["stdout"])
    assert res["saved"] is False
    assert res["error"] and "Connection refused" in res["error"]


def test_fileread_smbclient_closed_port_reports_failure_and_reason():
    fx = _load("fileread_smbclient_closed")
    sf = fileread.ShareFile(share="SYSVOL", path="test.txt")
    res = fileread.parse_cat(fx["stdout"], sf)
    assert res["status"] != "read"
    assert res["note"] and "Connection refused" in res["note"]


def test_sharphound_closed_port_exits_nonzero_with_dns_error():
    fx = _load("sharphound_closed")
    assert fx["exit_code"] != 0
    assert "LifetimeTimeout" in fx["stderr"] or "timed out" in fx["stderr"].lower()


def test_delegation_enum_closed_port_is_a_failure_not_an_empty_domain():
    """The parser reads rows and there are none; the runner is what tells "the tool could not ask"
    from "the domain has none": it quotes the failure bullet the tool printed (and exited 0 on)."""
    from turboharness.runner import _tool_failure

    fx = _load("delegation_enum_closed")
    assert fx["exit_code"] == 0 and "Connection refused" in fx["stdout"]
    assert delegation.parse_find(fx["stdout"]) == []
    assert _tool_failure(fx["stdout"]) == "[Errno 111] Connection refused"
    # a clean, empty domain prints its table header and no failure bullet: nothing is quoted
    assert _tool_failure("Delegations\n") == ""


def test_certipy_find_closed_port_is_a_failure_not_a_clean_ca():
    from turboharness.runner import _tool_failure

    fx = _load("certipy_find_closed")
    assert fx["exit_code"] == 0 and "Connection refused" in fx["stdout"]
    assert certipy.parse_findings(fx["stdout"]) == []
    why = _tool_failure(fx["stdout"], starting="Got error")
    assert why.startswith("Got error: socket connection error") and "Connection refused" in why
    assert _tool_failure("[-] Got error: x\n[-] Use -debug to print a stacktrace\n").startswith("Got error")
    assert _tool_failure("Certipy v5.1.0\n") == ""
