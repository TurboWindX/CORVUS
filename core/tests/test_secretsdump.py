"""tools/secretsdump.py: the argument vectors of both backends, the guards, and the parser.

The output fixtures follow the formats of the tools as read in their source (impacket's
examples/secretsdump.py: its three "Dumping ..." headers and what each dump prints; NetExec's
protocols/smb.py sam() and lsa(); its logger's four columns). The failure text is what the installed
secretsdump.py printed against a closed port. No fixture comes from a live domain: none was
available. That comparison is the first job on a lab.
"""

from __future__ import annotations

import base64
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

import turboharness.runner as runner_module
from test_runner_hygiene import NXC_FIRST_RUN
from turboharness.policy.scope import ActionClass
from turboharness.runner import create_runner_app
from turboharness.tools import secretsdump as sd
from turboharness.tools import tickets

HOST = "10.213.77.20"  # inside the test engagement's scope
NT = "a" * 32
LM = "c" * 32
AES = "b" * 64
PW = "P@ss!"
PY_ = "/opt/impacket/bin/python"
SCRIPT = "/opt/impacket/bin/secretsdump.py"
TICKET = tickets.STAND_IN  # a credential cache's first bytes and a marker: never a ticket


def _req(**kw):
    base = dict(host=HOST, username="jdoe", domain="corp.example", password=PW)
    base.update(kw)
    return sd.SecretsDumpRequest(**base)


# -- argument vectors --------------------------------------------------------------------------

@pytest.mark.parametrize("given, flags", [
    (dict(), ["-p", PW]),
    (dict(password=None, nt_hash=NT), ["-H", f"{sd._BLANK_LM}:{NT}"]),
    (dict(password=None, nt_hash=NT, lm_hash=LM), ["-H", f"{LM}:{NT}"]),
    (dict(password=None, aes_key=AES), ["--aesKey", AES]),
])
def test_nxc_argv_carries_the_secret_in_the_flag_its_kind_needs(given, flags):
    argv = sd.build_argv(_req(**given))
    assert argv[:5] == ["nxc", "smb", HOST, "-u", "jdoe"]
    assert argv[5:7] == flags
    assert argv[7:] == ["-d", "corp.example", "--sam", "regdump", "--lsa", "regdump"]


def test_nxc_argv_takes_the_method_of_each_dump_and_local_auth():
    argv = sd.build_argv(_req(password=None, nt_hash=NT, method="secdump"))
    assert argv[-4:] == ["--sam", "secdump", "--lsa", "secdump"]
    local = sd.build_argv(_req(domain=None, local_auth=True, username="jdoe@ws01"))
    assert local[5:10] == ["-p", PW, "--local-auth", "--sam", "regdump"] and local[3:5] == ["-u", "jdoe"]
    assert "-d" not in local


@pytest.mark.parametrize("given, flags", [
    (dict(), []),
    (dict(password=None, nt_hash=NT), ["-hashes", f"{sd._BLANK_LM}:{NT}"]),
    (dict(password=None, nt_hash=NT, lm_hash=LM), ["-hashes", f"{LM}:{NT}"]),
])
def test_impacket_argv_pins_the_address_and_keeps_the_password_in_the_positional(given, flags):
    """secretsdump.py has no -p: a password can only go into its target positional. -target-ip
    names the machine, so the policy target and the machine dumped are the same address."""
    argv = sd.build_argv(_req(backend="impacket", **given))
    assert argv[:4] == [PY_, SCRIPT, "-target-ip", HOST]
    assert argv[4:4 + len(flags)] == flags
    login = f"corp.example/jdoe:{PW}@{HOST}" if not flags else f"corp.example/jdoe@{HOST}"
    assert argv[-1] == login


def test_an_aes_key_is_a_kerberos_login_and_names_the_kdc_by_address():
    """secretsdump.py with -aesKey and no -k tries NTLM with an empty hash. It is a Kerberos login:
    -k -no-pass, the KDC by address, and the host by its DNS name in the positional with -target-ip
    carrying the address. Without the two it is refused at creation rather than run to fail."""
    for drop, said in (("dc_ip", "dc_ip"), ("hostname", "hostname")):
        given = dict(password=None, aes_key=AES, dc_ip="10.213.77.10", hostname="ws01.corp.example")
        del given[drop]
        with pytest.raises(ValidationError, match=said):
            _req(backend="impacket", **given)
    argv = sd.build_argv(_req(backend="impacket", password=None, aes_key=AES, dc_ip="10.213.77.10",
                              hostname="ws01.corp.example"))
    assert argv == [PY_, SCRIPT, "-target-ip", HOST, "-aesKey", AES, "-k", "-no-pass",
                    "-dc-ip", "10.213.77.10", "corp.example/jdoe@ws01.corp.example"]


def test_a_ticket_logs_in_the_same_way_and_never_rides_the_command_line():
    """Pass-the-ticket (tools/tickets.py): -k -no-pass with the cache where KRB5CCNAME points, the
    KDC by address, the host by name. With the nxc backend it is refused: NetExec wants the target
    as its DNS name for Kerberos."""
    given = dict(password=None, use_ccache=True, ccache_b64=TICKET, dc_ip="10.213.77.10", hostname="ws01.corp.example")
    argv = sd.build_argv(_req(backend="impacket", **given))
    assert argv == [PY_, SCRIPT, "-target-ip", HOST, "-k", "-no-pass", "-dc-ip", "10.213.77.10",
                    "corp.example/jdoe@ws01.corp.example"]
    assert TICKET not in " ".join(argv) and TICKET not in sd.render_command(_req(backend="impacket", **given))
    with pytest.raises(ValidationError, match="ticket logs in with backend=impacket"):
        _req(**given)
    with pytest.raises(ValidationError, match="use_ccache and ccache_b64 go together"):
        _req(backend="impacket", password=None, use_ccache=True, dc_ip="10.213.77.10", hostname="ws01.corp.example")
    with pytest.raises(ValidationError, match="not a Kerberos credential cache"):
        _req(backend="impacket", password=None, use_ccache=True, ccache_b64="RkFLRS1USUNLRVQ=",
             dc_ip="10.213.77.10", hostname="ws01.corp.example")
    # the plan keeps the depot item's id only; the engine hands the cache over at run time
    spec = sd.SecretsDumpSpec(host=HOST, username="jdoe", domain="corp.example", backend="impacket",
                              ticket_id="loot-9", dc_ip="10.213.77.10", hostname="WS01.corp.example.")
    request = spec.to_request(ccache_b64=TICKET)
    assert request.use_ccache and request.ccache_b64 == TICKET and request.hostname == "ws01.corp.example"
    assert request.kerberos() and TICKET not in str(spec.model_dump())
    with pytest.raises(ValidationError, match="exactly one login"):
        sd.SecretsDumpSpec(host=HOST, username="jdoe", domain="corp.example", backend="impacket",
                           ticket_id="loot-9", credential_id="loot-8", dc_ip="10.213.77.10", hostname="ws01.corp.example")
    with pytest.raises(ValidationError, match="a Kerberos ticket needs dc_ip"):
        sd.SecretsDumpSpec(host=HOST, username="jdoe", domain="corp.example", backend="impacket", ticket_id="loot-9")
    with pytest.raises(ValidationError, match="exactly one login"):
        sd.SecretsDumpSpec(host=HOST, username="jdoe", domain="corp.example")


def test_the_login_is_masked_in_every_rendered_command():
    for backend, given in (("nxc", dict(password=PW)), ("nxc", dict(password=None, nt_hash=NT)),
                           ("impacket", dict(password=PW)),
                           ("impacket", dict(password=None, aes_key=AES, dc_ip="10.213.77.10",
                                             hostname="ws01.corp.example"))):
        command = sd.render_command(_req(backend=backend, **given))
        for secret in (PW, NT, AES):
            assert secret not in command
        assert "********" in command
    assert sd.render_command(_req(backend="impacket")).endswith(f"corp.example/jdoe:********@{HOST}")


def test_a_secret_with_shell_metacharacters_stays_one_argv_element():
    """No shell anywhere: the secret is passed to exec as it is. The guard exempts it, as it exempts
    the masked form and the positional that carries it."""
    for odd in ("P@ss w0rd;$()&|", "-StartingWithDash", "a'b\"c"):
        argv = sd.build_argv(_req(password=odd))
        assert argv[argv.index("-p") + 1] == odd
        argv = sd.build_argv(_req(backend="impacket", password=odd))
        assert argv[-1] == f"corp.example/jdoe:{odd}@{HOST}"


def test_structural_arguments_cannot_carry_anything_else():
    with pytest.raises(ValidationError):
        _req(username="jdoe -x")          # a space: refused by the login's own validator
    with pytest.raises(ValidationError):
        _req(domain="corp.example;rm -rf /")


# -- the request's own rules -------------------------------------------------------------------

def test_exactly_one_secret():
    for given in (dict(password=None), dict(password=None, nt_hash=NT, aes_key=AES)):
        with pytest.raises(ValidationError, match="exactly one"):
            _req(**given)


def test_domain_or_local_auth_never_both_never_neither():
    for given in (dict(domain=None, local_auth=False), dict(local_auth=True)):
        with pytest.raises(ValidationError, match="not both"):
            _req(**given)


def test_the_impacket_backend_needs_a_domain():
    """With no domain secretsdump.py authenticates with an empty one; NetExec's --local-auth takes
    the host's own name instead."""
    with pytest.raises(ValidationError, match="needs a domain"):
        _req(backend="impacket", domain=None, local_auth=True)
    assert sd.build_argv(_req(domain=None, local_auth=True))[7:9] == ["--local-auth", "--sam"]


def test_host_must_be_an_address_and_lm_needs_nt():
    with pytest.raises(ValidationError, match="IP address"):
        _req(host="ws01.corp.example")
    with pytest.raises(ValidationError, match="only pairs with nt_hash"):
        _req(lm_hash=LM)  # a login by password, with an LM hash and no NT hash to pair it with


def test_intrusive_and_spec_round_trip():
    assert _req().action_class() is ActionClass.intrusive
    spec = sd.SecretsDumpSpec(host=HOST, username="jdoe", domain="corp.example", credential_id="loot-1",
                              backend="impacket")
    assert "password" not in spec.model_dump()
    request = spec.to_request(password=PW)
    assert request.backend is sd.Backend.impacket and request.password == PW
    with pytest.raises(ValidationError):
        sd.SecretsDumpSpec(host=HOST, username="jdoe", domain="corp.example", password=PW)


# -- the parser --------------------------------------------------------------------------------

SAM_ADMIN_NT = "209c6174da490caeb422f3fa5a7ae634"
SAM_MACHINE_NT = "7f1e0f2a3b4c5d6e7f8091a2b3c4d5e6"
MACHINE_KEY = "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
USER_KEY = "0xfedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
NLKM = "0x0011223344556677001122334455667700112233445566770011223344556677"
DCC2 = "$DCC2$10240#689520079#6895b08e3a9c81f6d1c2b3a4d5e6f708"
MACHINE_AES = "4a1c7a1a7d2e8b3f6c9d0e1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d"

# What impacket's library prints (impacket/examples/secretsdump.py): a header per dump, then the
# records; "[*] <name>" inside the LSA secrets names the secret that follows.
IMPACKET_OUTPUT = f"""Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

[*] Dumping local SAM hashes (uid:rid:lmhash:nthash)
Administrator:500:aad3b435b51404eeaad3b435b51404ee:{SAM_ADMIN_NT}:::
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
WS01$:1001:aad3b435b51404eeaad3b435b51404ee:{SAM_MACHINE_NT}:::
[*] Dumping LSA Secrets
[*] $MACHINE.ACC
WS01$:aes256-cts-hmac-sha1-96:{MACHINE_AES}
[*] DPAPI_SYSTEM
dpapi_machinekey:{MACHINE_KEY}
dpapi_userkey:{USER_KEY}
[*] NL$KM
NL$KM:{NLKM}
[*] DefaultPassword
WS01\\backupsvc:Svc-AutoLogon-99
[*] Dumping cached domain logon information (domain/username:hash)
CORP.EXAMPLE/jdoe:{DCC2}
[*] Cleaning up...
"""

# The same host through NetExec: its own lines carry four columns; the dumps print without them.
NXC_OUTPUT = f"""SMB         10.0.0.5        445    WS01             [*] Windows 10 Build 17763 (name:WS01) (domain:CORP.EXAMPLE)
SMB         10.0.0.5        445    WS01             [+] corp.example\\jdoe:Summer2026! (Pwn3d!)
[*] Dumping local SAM hashes (uid:rid:lmhash:nthash)
Administrator:500:aad3b435b51404eeaad3b435b51404ee:{SAM_ADMIN_NT}:::
WS01$:1001:aad3b435b51404eeaad3b435b51404ee:{SAM_MACHINE_NT}:::
[*] Dumping LSA Secrets
[*] DPAPI_SYSTEM
dpapi_machinekey:{MACHINE_KEY}
[*] Dumping cached domain logon information (domain/username:hash)
CORP.EXAMPLE/jdoe:{DCC2}
SMB         10.0.0.5        445    WS01             Dumped 2 SAM hashes to /ws/nxc/logs/sam/WS01_10.0.0.5_20261208_120000
"""

# Printed by the installed secretsdump.py against a closed port (exit code 0).
REFUSED = ("Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies \n\n"
           "[-] RemoteOperations failed: [Errno Connection error (127.0.0.1:445)] [Errno 111] Connection refused\n"
           "[*] Cleaning up... \n")


def _by(records, kind, account):
    return [r for r in records if r["kind"] == kind and r["account"] == account]


def test_impacket_output_yields_each_dump_with_its_kind_type_tags_and_rid():
    out = sd.parse_output(IMPACKET_OUTPUT, _req(backend="impacket"))
    assert out["errors"] == [] and out["sections"] == ["sam", "lsa", "cached"]
    assert out["backend"] == "impacket" and out["host"] == HOST
    records = out["records"]
    admin = _by(records, "hash", "Administrator")[0]
    assert (admin["hash_type"], admin["value"], admin["meta"]) == ("nt", SAM_ADMIN_NT, {"rid": "500", "dump": "sam"})
    machine = _by(records, "hash", "WS01$")[0]
    assert machine["tags"] == ["machine"] and machine["meta"]["rid"] == "1001"
    assert _by(records, "hash", "Guest")[0]["tags"] == ["blank"]          # the empty NT hash
    assert _by(records, "key", "WS01$")[0]["hash_type"] == "aes256-cts-hmac-sha1-96"
    keys = {r["label"]: (r["value"], r["hash_type"]) for r in records if r["kind"] == "key" and r["label"] in {"dpapi_machinekey", "dpapi_userkey", "NL$KM"}}
    assert keys == {"dpapi_machinekey": (MACHINE_KEY, "dpapi"), "dpapi_userkey": (USER_KEY, "dpapi"),
                    "NL$KM": (NLKM, "")}  # the depot's parser types the two DPAPI keys, and names NL$KM by its label
    secret = _by(records, "password", "backupsvc")[0]
    assert secret["value"] == "Svc-AutoLogon-99" and secret["label"] == "LSA secret DefaultPassword"
    cached = _by(records, "hash", "jdoe")[0]
    assert cached["hash_type"] == "dcc2" and cached["realm"] == "CORP.EXAMPLE" and cached["value"] == DCC2
    assert out["counts"] == {"hash/nt": 3, "key/aes256-cts-hmac-sha1-96": 1, "key/dpapi": 2, "key": 1,
                             "password": 1, "hash/dcc2": 1}
    assert out["accounts"] == sorted(["Administrator", "Guest", "WS01$", "backupsvc", "jdoe"])


def test_nxc_output_reads_through_the_columns_and_leaves_the_login_out():
    """NetExec prints the login it was given on its login line. That is what the job came with, not
    something the dump found. And the dump's own lines, seen by the parser for unprefixed lines,
    used to yield a password record with the columns for an account name."""
    out = sd.parse_output(NXC_OUTPUT, _req(password="Summer2026!"))
    assert out["errors"] == [] and out["sections"] == ["sam", "lsa", "cached"]
    records = out["records"]
    assert {r["kind"] for r in records} == {"hash", "key"}
    assert not any("SMB" in r["account"] for r in records)
    assert not any(r["value"] == "Summer2026!" for r in records)
    assert not any(r["works_on"] for r in records)
    assert _by(records, "hash", "Administrator")[0]["meta"]["rid"] == "500"
    assert _by(records, "key", "")[0]["value"] == MACHINE_KEY
    assert _by(records, "hash", "jdoe")[0]["hash_type"] == "dcc2"
    assert out["accounts"] == ["Administrator", "WS01$", "jdoe"]


def test_the_login_is_left_out_whatever_its_case_and_the_dump_is_deduplicated():
    text = NXC_OUTPUT + f"SMB         10.0.0.5        445    WS01             Administrator:500:aad3b435b51404eeaad3b435b51404ee:{SAM_ADMIN_NT}:::\n"
    out = sd.parse_output(text, _req(password="SuMmEr2026!"))
    assert len(_by(out["records"], "hash", "Administrator")) == 1


def test_a_domain_controller_dump_is_told_apart():
    text = IMPACKET_OUTPUT + ("[*] Dumping NTDS database : \\\\DC01\\C$\\Windows\\NTDS\\ntds.dit\n"
                              "[*] Rid : 502\n"
                              "CORP.EXAMPLE\\krbtgt:502:aad3b435b51404eeaad3b435b51404ee:ffeeddccbbaa99887766554433221100:::\n")
    out = sd.parse_output(text, _req(backend="impacket"))
    assert out["sections"] == ["sam", "lsa", "cached", "ntds"]
    krbtgt = _by(out["records"], "hash", "krbtgt")[0]
    assert krbtgt["realm"] == "CORP.EXAMPLE" and krbtgt["meta"]["dump"] == "ntds"


def test_the_tools_own_errors_are_read_and_the_login_is_starred_out_of_them():
    out = sd.parse_output(REFUSED, _req(backend="impacket"))
    assert out["records"] == [] and out["sections"] == []
    assert out["errors"] == ["RemoteOperations failed: [Errno Connection error (127.0.0.1:445)] "
                             "[Errno 111] Connection refused"]
    refused = sd.parse_output(f"SMB  10.0.0.5  445  WS01  [-] corp.example\\jdoe:{PW} STATUS_LOGON_FAILURE\n", _req())
    assert refused["records"] == [] and PW not in str(refused["errors"])
    assert "********" in refused["errors"][0]
    # something failed after something else was recovered: both are reported
    partial = sd.parse_output(IMPACKET_OUTPUT + "[-] Something went wrong with the DRSUAPI approach. Try again with -use-vss\n", _req(backend="impacket"))
    assert partial["records"] and len(partial["errors"]) == 1


TICKET_REFUSED = """Impacket v0.13.1 - Copyright Fortra, LLC, and its affiliate(s). All rights reserved.

[-] Policy SPN target name validation might be restricting full DRSUAPI dump. Try -just-dc-user
[*] Cleaning up...
"""


def test_a_ticket_login_that_did_not_get_in_is_not_blamed_on_a_policy():
    """secretsdump.py prints that line for EVERY failure of a ticket login (read off the tool in
    the runner image: an empty cache, a cache that is not one, a domain controller that does not
    answer) and exits 0. A dump that recovered nothing is reported as that, with what to check."""
    request = _req(backend="impacket", password=None, use_ccache=True, ccache_b64=TICKET,
                   dc_ip="10.213.77.10", hostname="ws01.corp.example")
    out = sd.parse_output(TICKET_REFUSED, request)
    assert out["records"] == [] and len(out["errors"]) == 1
    assert out["errors"][0].startswith("the Kerberos ticket did not get this login in")
    assert "dc_ip 10.213.77.10" in out["errors"][0] and "ws01.corp.example" in out["errors"][0]
    assert "Policy SPN" not in out["errors"][0] and TICKET not in str(out)
    # the same line with a password login is the tool's own reason and is kept as it is
    kept = sd.parse_output(TICKET_REFUSED, _req(backend="impacket"))["errors"]
    assert kept == ["Policy SPN target name validation might be restricting full DRSUAPI dump. Try -just-dc-user"]


def test_nothing_printed_is_no_records_and_no_errors():
    out = sd.parse_output("  \n", _req())
    assert out["records"] == [] and out["errors"] == [] and out["sections"] == []


def test_color_is_ignored():
    colored = "\x1b[1;92m" + f"[*] Dumping local SAM hashes (uid:rid:lmhash:nthash)" + "\x1b[0m\n" + \
        f"\x1b[1;92mAdministrator:500:aad3b435b51404eeaad3b435b51404ee:{SAM_ADMIN_NT}:::\x1b[0m\n"
    assert _by(sd.parse_output(colored, _req())["records"], "hash", "Administrator")


# -- through the real runner app ----------------------------------------------------------------

NXC_STATE = "nxc/workspaces/default/smb.db"  # where NetExec keeps what it recovers (inside the job's workspace)


class _Proc:
    def __init__(self, stdout: str):
        self.returncode = 0
        self._out = stdout.encode("utf-8")

    async def communicate(self):
        return self._out, b""


def _runner(settings, monkeypatch, answer):
    spawns: list[dict] = []

    async def fake_exec(*argv, **kwargs):
        spawns.append({"argv": list(argv), **kwargs})
        return _Proc(answer(list(argv), Path(kwargs["cwd"])))

    monkeypatch.setattr(runner_module.asyncio, "create_subprocess_exec", fake_exec)

    async def gate():
        return {"locked": True, "selected": "10.213.77.0/24", "interface": "eth1", "problem": "", "generation": 1}

    async def table():
        return [{"dst": "10.213.77.0/24", "dev": "eth1"}]

    return TestClient(create_runner_app(settings, gate=gate, routes=table)), spawns


def _finish(c, path, body):
    with c:
        created = c.post(path, json=body)
        assert created.status_code == 200, created.text
        for _ in range(200):
            state = c.get(f"/jobs/{created.json()['id']}").json()
            if state["status"] != "running":
                return state
    raise AssertionError("the job did not end")


def _confined(spawns):
    (spawn,) = spawns
    workdir = Path(spawn["cwd"])
    assert not workdir.exists()  # shredded, with the dumps NetExec wrote under its state directory
    assert Path(spawn["env"]["NXC_PATH"]) == workdir / "nxc"


def test_a_secretsdump_job_yields_records_from_inside_its_workspace(settings, monkeypatch):
    def answer(argv, workdir):
        (workdir / NXC_STATE).parent.mkdir(parents=True)
        (workdir / NXC_STATE).write_bytes(b"NetExec's workspace database, full of hashes")
        return NXC_OUTPUT

    c, spawns = _runner(settings, monkeypatch, answer)
    request = _req(password="Summer2026!")
    state = _finish(c, "/secretsdump", request.model_dump(mode="json"))
    assert state["status"] == "done", state.get("stderr")
    result = state["secretsdump"]
    assert result["counts"] == {"hash/nt": 2, "hash/dcc2": 1, "key/dpapi": 1} and result["warnings"] == []
    assert "Summer2026!" not in str(state)  # not in the masked argv, not among the records
    assert "Administrator.ccache" not in str(state) and SAM_ADMIN_NT in str(state)  # the records ride the job
    _confined(spawns)


@pytest.mark.parametrize("path, body", [
    ("/secretsdump", _req(password="Summer2026!").model_dump(mode="json")),
    ("/lsass", dict(host=HOST, username="jdoe", domain="corp.example", password="Summer2026!", method="lsassy")),
])
def test_a_host_that_does_not_answer_is_a_failed_job_not_a_run_that_found_nothing(settings, monkeypatch, path, body):
    """NetExec exits 0 and says nothing about the target when it cannot connect (observed on the
    installed nxc 1.5.1; it says so only with --debug). It still prints its first-run setup lines,
    on every job. Every nxc-backed tool used to read all that as a dump with zero results and
    report a clean success."""
    c, spawns = _runner(settings, monkeypatch, lambda argv, workdir: NXC_FIRST_RUN)
    state = _finish(c, path, body)
    assert state["status"] == "failed" and "the host did not answer" in state["stderr"], state
    _confined(spawns)


def test_the_setup_lines_do_not_hide_a_refusal(settings, monkeypatch):
    """A login that was refused is the tool's own reason to give, once the setup lines are seen
    for what they are."""
    c, spawns = _runner(settings, monkeypatch, lambda argv, workdir: NXC_FIRST_RUN + (
        f"SMB  {HOST}  445  WS01  [-] corp.example\\jdoe:{PW} STATUS_LOGON_FAILURE\n"))
    state = _finish(c, "/secretsdump", _req().model_dump(mode="json"))
    assert state["status"] == "failed" and "STATUS_LOGON_FAILURE" in state["stderr"], state
    assert "did not answer" not in state["stderr"] and PW not in str(state)
    _confined(spawns)


def test_the_impacket_backends_refusal_fails_the_job_with_the_tools_reason(settings, monkeypatch):
    c, spawns = _runner(settings, monkeypatch, lambda argv, workdir: REFUSED)
    state = _finish(c, "/secretsdump", _req(backend="impacket").model_dump(mode="json"))
    assert state["status"] == "failed"
    assert "Connection refused" in state["stderr"] and "RemoteOperations failed" in state["stderr"]
    assert PW not in str(state)          # neither in the masked argv nor in the reason
    assert not state["secretsdump"]       # a failed job hands back no records
    _confined(spawns)


def test_a_partial_failure_keeps_what_was_recovered(settings, monkeypatch):
    c, _ = _runner(settings, monkeypatch, lambda argv, workdir: IMPACKET_OUTPUT + "[-] DRSUAPI approach failed\n")
    state = _finish(c, "/secretsdump", _req(backend="impacket").model_dump(mode="json"))
    assert state["status"] == "done", state.get("stderr")
    assert state["secretsdump"]["warnings"] == ["DRSUAPI approach failed"]
    assert _by(state["secretsdump"]["records"], "hash", "Administrator")


def test_output_nothing_in_it_is_recognised_is_not_a_success(settings, monkeypatch):
    c, _ = _runner(settings, monkeypatch, lambda argv, workdir: "[*] Some shape no parser knows\n")
    state = _finish(c, "/secretsdump", _req().model_dump(mode="json"))
    assert state["status"] == "failed" and "no record the parsers read" in state["stderr"]


def test_secretsdump_needs_an_address(settings):
    """A hostname cannot be checked against the scope policy, so the runner refuses it: the model
    already does, before the gate."""
    with TestClient(create_runner_app(settings)) as c:
        refused = c.post("/secretsdump", json={**_req().model_dump(mode="json"), "host": "ws01.corp.example"})
        denied = c.post("/secretsdump", json={**_req().model_dump(mode="json"), "host": "10.9.9.9"})
    assert refused.status_code == 422 and "IP address" in refused.text
    assert denied.status_code == 403  # an address outside the engagement's scope


def test_the_records_are_what_the_depot_takes():
    """The runner hands on the depot's own record type; nothing is re-typed on the way."""
    record = sd.parse_output(NXC_OUTPUT, _req(password="Summer2026!"))["records"][0]
    assert set(record) == {"kind", "value", "account", "realm", "hash_type", "label", "context", "found_on",
                           "works_on", "tags", "meta", "valid", "line"}
    assert base64.b64encode(SAM_ADMIN_NT.encode()).decode()  # (the value travels as it is, never encoded twice)


def test_records_beyond_the_cap_are_counted_not_dropped_in_silence(settings, monkeypatch):
    """A large domain's NTDS dump can run past the cap. What is not kept has to be said."""
    assert sd.MAX_ROWS > 1000
    one_line = f" Administrator:500:aad3b435b51404eeaad3b435b51404ee:{SAM_ADMIN_NT}:::\n"
    many = "[*] Dumping local SAM hashes (uid:rid:lmhash:nthash)\n" + "".join(
        f"user{number}:{500 + number}:aad3b435b51404eeaad3b435b51404ee:{number:032x}:::\n"
        for number in range(sd.MAX_ROWS + 5))
    out = sd.parse_output(many, _req())
    assert len(out["records"]) == sd.MAX_ROWS and out["truncated"] == 5
    assert sd.parse_output(one_line, _req())["truncated"] == 0
