"""The GPP tool module: argv + masking, and the two parsers against the real NetExec module
output format (gpp_password: 'Found credentials in' / 'Password:' / '<attr>:' per block;
gpp_autologin: 'Usernames:' / 'Domains:' / 'Passwords:' as Python list reprs)."""

from __future__ import annotations

from turboharness.tools import gpp


def test_argv_and_command_mask_the_secret():
    req = gpp.GppRequest(domain="corp.example", username="alice", dc_ip="10.0.0.1", password="pw!")
    argv = gpp.build_argv(req, gpp.Module.password)
    assert argv == ["nxc", "smb", "10.0.0.1", "-u", "alice", "-d", "corp.example", "-p", "pw!", "-M", "gpp_password"]
    rendered = gpp.render_command(req)  # both modules by default, one line each, secret masked
    assert "pw!" not in rendered and rendered.count("********") == 2
    assert "-M gpp_password" in rendered and "-M gpp_autologin" in rendered
    assert gpp.GppRequest(domain="corp.example", username="a", dc_ip="10.0.0.1",
                          nt_hash="a" * 32).action_class() is gpp.ACTION_CLASS


def test_dc_must_be_an_ip():
    try:
        gpp.GppRequest(domain="corp.example", username="a", dc_ip="dc.corp.example", password="x")
    except ValueError as exc:
        assert "IP" in str(exc)
    else:
        raise AssertionError("a hostname dc_ip should be rejected")


def test_parse_gpp_password_pairs_each_password_with_its_account():
    out = (
        "SMB 10.0.0.1 445 DC Searching SYSVOL share for potential XML files containing passwords\n"
        "SMB 10.0.0.1 445 DC Found \\\\dc\\SYSVOL\\corp\\...\\Groups.xml\n"
        "SMB 10.0.0.1 445 DC [+] Found credentials in \\\\dc\\SYSVOL\\...\\Groups.xml\n"
        "SMB 10.0.0.1 445 DC Password: Local@dminPass1\n"
        "SMB 10.0.0.1 445 DC changed: 2024-01-01 12:00:00\n"
        "SMB 10.0.0.1 445 DC userName: LocalAdmin\n"
        "SMB 10.0.0.1 445 DC [+] Found credentials in \\\\dc\\SYSVOL\\...\\Services.xml\n"
        "SMB 10.0.0.1 445 DC Password: Svc!Secret2\n"
        "SMB 10.0.0.1 445 DC accountName: svc_backup\n"
    )
    assert gpp.parse_gpp_password(out) == [
        {"account": "LocalAdmin", "password": "Local@dminPass1"},
        {"account": "svc_backup", "password": "Svc!Secret2"},
    ]


def test_parse_gpp_password_keeps_a_password_even_with_no_account():
    out = (
        "SMB 10.0.0.1 445 DC [+] Found credentials in \\\\dc\\SYSVOL\\...\\Drives.xml\n"
        "SMB 10.0.0.1 445 DC Password: OrphanP@ss\n"
        "SMB 10.0.0.1 445 DC cpassword: (skipped by the module)\n"
    )
    assert gpp.parse_gpp_password(out) == [{"account": "", "password": "OrphanP@ss"}]


def test_parse_gpp_autologin_reads_the_list_reprs():
    out = (
        "SMB 10.0.0.1 445 DC Searching SYSVOL share for Registry.xml\n"
        "SMB 10.0.0.1 445 DC [+] Found credentials in \\\\dc\\SYSVOL\\...\\Registry.xml\n"
        "SMB 10.0.0.1 445 DC Usernames: ['autologinuser']\n"
        "SMB 10.0.0.1 445 DC Domains: ['CORP']\n"
        "SMB 10.0.0.1 445 DC Passwords: ['Auto!Login9']\n"
    )
    assert gpp.parse_gpp_autologin(out) == [
        {"account": "autologinuser", "password": "Auto!Login9", "realm": "corp"},
    ]


def test_parsers_ignore_junk_and_bad_accounts():
    assert gpp.parse_gpp_password("nothing to see here\n[+] Found credentials in x\n") == []
    # a crafted account that is not a sAMAccountName is dropped, the password still kept
    weird = "[+] Found credentials in x\nPassword: keepme\nuserName: bad name with spaces\n"
    assert gpp.parse_gpp_password(weird) == [{"account": "", "password": "keepme"}]
    # a non-list repr is parsed safely to nothing, not evaluated
    assert gpp.parse_gpp_autologin("Passwords: __import__('os')\n") == []
