"""Tool-layer tests for remote_exec: the credentialed remote-command-execution primitive.

Every argv shape is asserted against the flags live-verified in the runner image (impacket 0.13.1
psexec/smbexec/wmiexec/atexec/dcomexec --help; nxc smb/wmi/winrm --help). The load-bearing property
is the security one: the operator command, however full of shell metacharacters, reaches the tool
as exactly ONE argv element (or one stdin line for smbexec) and is never split or spliced.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from turboharness.tools import remote_exec as rx
from turboharness.tools import tickets
from turboharness.policy.scope import ActionClass

M = rx.Method
S = rx.Shell

NT = "a" * 32
AES = "b" * 64


TICKET = tickets.STAND_IN  # a credential cache's first bytes and a marker: never a ticket


def _req(**kw):
    base = dict(method=M.wmiexec, host="10.0.0.5", username="jdoe", domain="corp.example",
                command="whoami /all", password="P@ss")
    base.update(kw)
    return rx.RemoteExecRequest(**base)


# -- action class ---------------------------------------------------------------------------------

def test_action_class_is_intrusive():
    assert rx.ACTION_CLASS is ActionClass.intrusive
    assert _req().action_class() is ActionClass.intrusive


# -- argv per method ------------------------------------------------------------------------------

def test_wmiexec_password_positional_command_behind_terminator():
    argv = rx.build_argv(_req(method=M.wmiexec))
    assert argv[0] == rx.IMPACKET_PY
    assert argv[1].endswith("/wmiexec.py")
    assert argv[2] == "corp.example/jdoe:P@ss@10.0.0.5"   # password rides in the target
    assert argv[-2:] == ["--", "whoami /all"]             # command one element, behind `--`
    assert rx.stdin_payload(_req(method=M.wmiexec)) is None


def test_psexec_nthash_uses_hashes_flag():
    argv = rx.build_argv(_req(method=M.psexec, password=None, nt_hash=NT))
    assert argv[1].endswith("/psexec.py")
    assert argv[2] == "corp.example/jdoe@10.0.0.5"        # no password in target
    assert "-hashes" in argv and f"{rx._BLANK_LM}:{NT}" in argv
    assert argv[-2:] == ["--", "whoami /all"]


def test_atexec_positional():
    argv = rx.build_argv(_req(method=M.atexec))
    assert argv[1].endswith("/atexec.py")
    assert argv[-2:] == ["--", "whoami /all"]


def test_dcomexec_powershell_adds_shell_type():
    argv = rx.build_argv(_req(method=M.dcomexec, shell=S.powershell))
    assert "-shell-type" in argv and argv[argv.index("-shell-type") + 1] == "powershell"
    assert argv[-2:] == ["--", "whoami /all"]


def test_smbexec_has_no_command_in_argv_only_stdin():
    req = _req(method=M.smbexec)
    argv = rx.build_argv(req)
    assert argv[1].endswith("/smbexec.py")
    assert "--" not in argv and "whoami /all" not in argv   # smbexec has no command positional
    assert rx.stdin_payload(req) == "whoami /all\n"         # delivered over stdin, one line


def test_smbexec_powershell_shell_type():
    argv = rx.build_argv(_req(method=M.smbexec, shell=S.powershell))
    assert argv[argv.index("-shell-type") + 1] == "powershell"


def test_nxc_smb_password():
    argv = rx.build_argv(_req(method=M.nxc_smb))
    assert argv[:3] == ["nxc", "smb", "10.0.0.5"]
    assert argv[argv.index("-u") + 1] == "jdoe"
    assert argv[argv.index("-d") + 1] == "corp.example"
    assert argv[argv.index("-p") + 1] == "P@ss"
    assert argv[argv.index("-x") + 1] == "whoami /all"      # cmd via -x, one element


def test_nxc_winrm_powershell_nthash_uses_dash_big_x():
    argv = rx.build_argv(_req(method=M.nxc_winrm, shell=S.powershell, password=None, nt_hash=NT))
    assert argv[:2] == ["nxc", "winrm"]
    assert "-H" in argv and argv[argv.index("-H") + 1] == f"{rx._BLANK_LM}:{NT}"
    assert "-X" in argv and argv[argv.index("-X") + 1] == "whoami /all"
    assert "-x" not in argv


def test_a_kerberos_login_is_not_offered_with_nxc():
    """NetExec names a Kerberos target by its DNS name and finds the KDC through DNS; the runner
    resolves no name. Such a login used to be built (--use-kcache, --aesKey -k) and could only fail."""
    with pytest.raises(ValidationError, match="Kerberos login with nxc needs the target as its DNS name"):
        _req(method=M.nxc_wmi, password=None, use_ccache=True, ccache_b64=TICKET, dc_ip="10.0.0.1", hostname="ws01.corp.example")
    with pytest.raises(ValidationError, match="Kerberos login with nxc"):
        _req(method=M.nxc_smb, password=None, aes_key=AES, dc_ip="10.0.0.1", hostname="ws01.corp.example")


def test_an_aes_key_login_names_the_kdc_and_the_host_by_address():
    """An AES key logs in through the KDC. In a runner that resolves no name that takes -dc-ip (the
    KDC's address), the host's name in the identity (what the ticket names) and -target-ip (where
    to connect). Without the two, the login is refused at creation rather than run to fail."""
    with pytest.raises(ValidationError, match="a Kerberos login needs dc_ip"):
        _req(method=M.wmiexec, password=None, aes_key=AES)
    with pytest.raises(ValidationError, match="a Kerberos login needs hostname"):
        _req(method=M.wmiexec, password=None, aes_key=AES, dc_ip="10.0.0.1")
    argv = rx.build_argv(_req(method=M.wmiexec, password=None, aes_key=AES, dc_ip="10.0.0.1", hostname="WS01.corp.example."))
    assert argv[2] == "corp.example/jdoe@ws01.corp.example"
    assert argv[argv.index("-aesKey") + 1] == AES and "-k" in argv and "-no-pass" in argv
    assert argv[argv.index("-target-ip") + 1] == "10.0.0.5" and argv[argv.index("-dc-ip") + 1] == "10.0.0.1"


def test_local_auth_nxc_sets_flag_and_drops_domain():
    argv = rx.build_argv(_req(method=M.nxc_smb, domain=None, local_auth=True))
    assert "--local-auth" in argv and "-d" not in argv


def test_local_auth_impacket_target_has_no_domain():
    argv = rx.build_argv(_req(method=M.wmiexec, domain=None, local_auth=True))
    assert argv[2] == "jdoe:P@ss@10.0.0.5"


def test_nxc_exec_method_appended():
    argv = rx.build_argv(_req(method=M.nxc_smb, nxc_exec_method="atexec"))
    assert argv[argv.index("--exec-method") + 1] == "atexec"


# -- masking --------------------------------------------------------------------------------------

def test_mask_hides_password_in_target():
    req = _req(method=M.wmiexec)
    masked = " ".join(rx.build_argv(req, mask=True))
    assert "P@ss" not in masked and rx._STARS in masked
    assert "whoami /all" in masked          # the command is not a secret; still shown
    assert "P@ss" not in rx.render_command(req)


def test_mask_hides_hash_and_aeskey():
    assert NT not in " ".join(rx.build_argv(_req(method=M.nxc_smb, password=None, nt_hash=NT), mask=True))
    assert AES not in " ".join(rx.build_argv(
        _req(method=M.wmiexec, password=None, aes_key=AES, dc_ip="10.0.0.1", hostname="ws01.corp.example"), mask=True))


def test_render_command_notes_stdin_for_smbexec():
    rendered = rx.render_command(_req(method=M.smbexec))
    assert "stdin:" in rendered and "whoami /all" in rendered


# -- the security property: command stays ONE element, metacharacters and all ---------------------

EVIL = 'whoami /all & net user "a b" | findstr $(x) ; `id` > \\\\host\\s\\o'


@pytest.mark.parametrize("method", [M.psexec, M.wmiexec, M.atexec, M.dcomexec])
def test_impacket_evil_command_is_a_single_positional_element(method):
    argv = rx.build_argv(_req(method=method, command=EVIL))
    assert argv.count(EVIL) == 1                       # present exactly once
    assert argv[-1] == EVIL and argv[-2] == "--"       # lone element, behind the terminator
    # it is never split across elements: no other element is a fragment of it
    assert [a for a in argv if a != EVIL and a in EVIL and len(a) > 3] == []


@pytest.mark.parametrize("method", [M.nxc_smb, M.nxc_wmi, M.nxc_winrm])
def test_nxc_evil_command_is_the_single_flag_value(method):
    argv = rx.build_argv(_req(method=method, command=EVIL))
    assert argv.count(EVIL) == 1
    assert argv[argv.index("-x") + 1] == EVIL          # one element, the value of -x


def test_smbexec_evil_command_is_one_stdin_line_not_argv():
    req = _req(method=M.smbexec, command=EVIL)
    assert EVIL not in rx.build_argv(req)
    assert rx.stdin_payload(req) == EVIL + "\n"         # single line, not split


def test_evil_command_does_not_trip_the_structural_guard():
    # spaces/metacharacters in the command must NOT raise -- it is exempt from _SAFE_ARG
    rx.build_argv(_req(method=M.wmiexec, command=EVIL))
    rx.build_argv(_req(method=M.nxc_smb, command=EVIL))


# -- the structural guard DOES reject a smuggled flag / injected structural field -----------------

def test_host_starting_with_dash_rejected():
    with pytest.raises(ValidationError):
        _req(host="-target-ip")


def test_username_starting_with_dash_rejected():
    with pytest.raises(ValidationError):
        _req(username="-u")


def test_domain_starting_with_dash_rejected():
    with pytest.raises(ValidationError):
        _req(domain="-d")


def test_host_with_shell_metacharacters_rejected():
    with pytest.raises(ValidationError):
        _req(host="10.0.0.5; rm -rf /")


def test_unknown_method_rejected():
    with pytest.raises(ValidationError):
        _req(method="ssh_exec")


def test_machine_account_username_with_dollar_is_allowed_through_guard():
    # a '$' is not in _SAFE_ARG, but the username is an exempt, separately-validated carrier
    argv = rx.build_argv(_req(method=M.nxc_smb, username="WS01$"))
    assert "WS01$" in argv


# -- login / option consistency -------------------------------------------------------------------

def test_exactly_one_secret_required():
    with pytest.raises(ValidationError):
        _req(password="x", nt_hash=NT)           # two
    with pytest.raises(ValidationError):
        _req(password=None)                      # zero


def test_lm_hash_requires_nt_hash():
    with pytest.raises(ValidationError):
        _req(password=None, lm_hash=NT)


def test_powershell_rejected_on_psexec_and_atexec():
    for m in (M.psexec, M.atexec):
        with pytest.raises(ValidationError):
            _req(method=m, shell=S.powershell)


def test_nxc_exec_method_only_on_nxc_smb():
    with pytest.raises(ValidationError):
        _req(method=M.nxc_wmi, nxc_exec_method="atexec")
    with pytest.raises(ValidationError):
        _req(method=M.wmiexec, nxc_exec_method="atexec")


def test_local_auth_and_domain_mutually_exclusive():
    with pytest.raises(ValidationError):
        _req(local_auth=True)   # domain still set by _req default


# -- spec <-> request -----------------------------------------------------------------------------

def test_spec_names_one_login_a_credential_or_a_ticket():
    with pytest.raises(ValidationError, match="exactly one login"):
        rx.RemoteExecSpec(method=M.wmiexec, host="10.0.0.5", username="jdoe",
                          command="whoami", credential_id="loot1", ticket_id="loot2")
    with pytest.raises(ValidationError, match="exactly one login"):
        rx.RemoteExecSpec(method=M.wmiexec, host="10.0.0.5", username="jdoe", command="whoami")


def test_spec_to_request_with_revealed_secret():
    spec = rx.RemoteExecSpec(method=M.nxc_smb, host="10.0.0.5", username="jdoe",
                             domain="corp.example", command="whoami", credential_id="loot1")
    req = spec.to_request(nt_hash=NT)
    assert req.nt_hash == NT and req.method is M.nxc_smb
    assert "-H" in rx.build_argv(req)


def test_spec_to_request_logs_in_with_the_ticket_the_engine_revealed():
    """A ticket plan stores the depot item's id only. The engine reveals the cache at run time and
    hands it to to_request: the request then logs in with it, and with no password."""
    spec = rx.RemoteExecSpec(method=M.smbexec, host="10.0.0.5", username="jdoe",
                             domain="corp.example", command="whoami", ticket_id="loot2",
                             dc_ip="10.0.0.1", hostname="ws01.corp.example")
    req = spec.to_request(ccache_b64=TICKET)
    assert req.use_ccache and req.ccache_b64 == TICKET and req.password is None
    argv = rx.build_argv(req)
    assert argv[2] == "corp.example/jdoe@ws01.corp.example" and TICKET not in " ".join(argv)
    assert argv[argv.index("-target-ip") + 1] == "10.0.0.5" and argv[argv.index("-dc-ip") + 1] == "10.0.0.1"
    # a ticket is for the examples that can be reached by address
    with pytest.raises(ValidationError, match="a Kerberos ticket logs in with psexec, smbexec, wmiexec"):
        rx.RemoteExecSpec(method=M.atexec, host="10.0.0.5", username="jdoe", command="whoami",
                          ticket_id="loot2", dc_ip="10.0.0.1", hostname="ws01.corp.example")
    with pytest.raises(ValidationError, match="a Kerberos ticket needs dc_ip"):
        rx.RemoteExecSpec(method=M.psexec, host="10.0.0.5", username="jdoe", command="whoami", ticket_id="loot2")


# -- parser: pull the command's stdout out of each tool's output ----------------------------------

def test_parse_impacket_strips_banner_keeps_output():
    text = "Impacket v0.13.1 - Copyright Fortra, LLC\nnt authority\\system\n"
    res = rx.parse_exec(text, _req(method=M.wmiexec))
    assert res["stdout"] == "nt authority\\system"
    assert res["succeeded"] and res["method"] == "wmiexec" and res["host"] == "10.0.0.5"


def test_parse_nxc_keeps_highlight_lines_and_reads_pwned():
    text = (
        "SMB         10.0.0.5  445    DC01             [*] Windows 10 x64 (name:DC01)\n"
        "SMB         10.0.0.5  445    DC01             [+] corp.example\\jdoe:P@ss (Pwn3d!)\n"
        "SMB         10.0.0.5  445    DC01             nt authority\\system\n"
    )
    res = rx.parse_exec(text, _req(method=M.nxc_smb))
    assert res["stdout"] == "nt authority\\system"
    assert res["pwned"] is True and res["succeeded"]


def test_parse_nxc_multiline_output_keeps_continuation():
    text = (
        "SMB         10.0.0.5  445    DC01             [+] corp.example\\jdoe:P@ss (Pwn3d!)\n"
        "SMB         10.0.0.5  445    DC01             line one\n"
        "line two\n"
    )
    res = rx.parse_exec(text, _req(method=M.nxc_smb))
    assert res["stdout"] == "line one\nline two"


def test_parse_nxc_auth_failure_is_not_success():
    text = "SMB         10.0.0.5  445    DC01             [-] corp.example\\jdoe:bad STATUS_LOGON_FAILURE\n"
    res = rx.parse_exec(text, _req(method=M.nxc_smb))
    assert res["stdout"] == "" and res["succeeded"] is False and res["pwned"] is False


def test_parse_strips_ansi_color():
    text = "SMB  10.0.0.5  445  DC01  \x1b[1;33mnt authority\\system\x1b[0m\n"
    res = rx.parse_exec(text, _req(method=M.nxc_smb))
    assert res["stdout"] == "nt authority\\system"


# -- impacket's status lines are on stdout, and a refused login is not a command that ran ------------

def test_parse_impacket_tells_the_tools_log_from_the_command_and_fails_on_its_errors():
    """Observed from the installed atexec.py against a closed port: its status lines and then the
    error -- all on stdout, with exit code 0. Read as output, as this parser did, it was a command
    that ran, and succeeded."""
    text = ("Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies\n"
            "[!] This will work ONLY on Windows >= Vista\n"
            "[-] [Errno Connection error (127.0.0.1:445)] [Errno 111] Connection refused\n")
    res = rx.parse_exec(text, _req(method=M.atexec))
    assert res["stdout"] == "" and res["succeeded"] is False
    assert res["errors"] == ["[Errno Connection error (127.0.0.1:445)] [Errno 111] Connection refused"]


def test_parse_impacket_keeps_the_command_output_and_drops_the_status_lines():
    text = ("Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies\n"
            "[*] Attempting to execute command on target host\n"
            "corp\\jdoe\n"
            "[*] Deleting task \\abCdeF\n")
    res = rx.parse_exec(text, _req(method=M.atexec))
    assert res["stdout"] == "corp\\jdoe" and res["succeeded"] and res["errors"] == []


@pytest.mark.parametrize("given", [{"password": "bad-password"}, {"password": None, "nt_hash": NT}])
def test_the_login_never_rides_in_a_tool_error_line(given):
    """nxc prints the login it was given on the line that says it was refused."""
    secret = given.get("password") or given["nt_hash"]
    text = f"SMB  10.0.0.5  445  DC01  [-] corp.example\\jdoe:{secret} STATUS_LOGON_FAILURE\n"
    res = rx.parse_exec(text, _req(method=M.nxc_smb, **given))
    assert res["errors"] == [f"corp.example\\jdoe:{rx._STARS} STATUS_LOGON_FAILURE"]
    assert res["succeeded"] is False
