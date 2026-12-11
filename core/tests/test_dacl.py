"""Tool-layer tests for the DACL / ACL-abuse family (turboharness.tools.dacl).

Covers, per operation: the setup argv AND its inverse revert argv, the masking (every secret is
starred, the raw secret never appears), the injection guard (junk is refused), the one-secret and
per-operation field validators, and the parsers against the exact netexec/impacket success lines
verified live in the runner image (impacket v0.13.1 + netexec). The acting/runner wiring is NOT
exercised here -- that is integrated separately.
"""

from __future__ import annotations

import pytest

from turboharness.tools import dacl as d
from turboharness.policy.scope import ActionClass

OP = d.DaclOperation
R = d.DaclRight

DOM = "corp.example"
DC = "10.213.77.10"
PW = "LowPriv-P@ss!"
NT = "a" * 32
AES = "b" * 64
NEWPW = "Rotated-N3w!"
PRIOR_NT = "c" * 32
GUID = "bf9679a8-0de6-11d0-a285-00aa003049e2"  # a real property schemaIDGUID (sAMAccountName)


def _req(op, **kw):
    base = dict(operation=op, domain=DOM, username="attacker", dc_ip=DC, target="victim", password=PW)
    base.update(kw)
    return d.DaclRequest(**base)


# -- action class ------------------------------------------------------------------------------

def test_every_operation_is_intrusive():
    for op in OP:
        kw = {}
        if op in (OP.grant_rights, OP.remove_rights):
            kw = {"right": R.full_control}
        elif op is OP.restore_ownership:
            kw = {"original_owner": "S-1-5-21-1-2-3-500"}
        elif op is OP.force_change_password:
            kw = {"new_password": NEWPW}
        elif op in (OP.add_group_member, OP.remove_group_member):
            kw = {"group": "Domain Admins"}
        assert _req(op, **kw).action_class() is ActionClass.intrusive


# -- grant_rights (dacledit): write vs remove is the exact inverse ------------------------------

def test_grant_rights_setup_and_revert_are_write_then_remove():
    req = _req(OP.grant_rights, right=R.dcsync, principal="attacker")
    setup = d.build_setup_argv(req)
    revert = d.build_revert_argv(req)
    assert setup[0] == "dacledit.py" and revert[0] == "dacledit.py"
    assert "-action" in setup and setup[setup.index("-action") + 1] == "write"
    assert revert[revert.index("-action") + 1] == "remove"
    # same ACE identity on both: principal, target, rights
    for argv in (setup, revert):
        assert argv[argv.index("-principal") + 1] == "attacker"
        assert argv[argv.index("-target") + 1] == "victim"
        assert argv[argv.index("-rights") + 1] == "DCSync"


def test_grant_rights_custom_carries_guid_and_mask():
    req = _req(OP.grant_rights, right=R.custom, rights_guid=GUID, mask="write")
    setup = d.build_setup_argv(req)
    assert setup[setup.index("-rights") + 1] == "Custom"
    assert setup[setup.index("-rights-guid") + 1] == GUID
    assert setup[setup.index("-mask") + 1] == "write"


def test_grant_rights_password_rides_the_positional_identity_and_is_masked():
    req = _req(OP.grant_rights, right=R.full_control)
    clear = d.build_setup_argv(req, mask=False)
    masked = d.build_setup_argv(req, mask=True)
    assert f"{DOM}/attacker:{PW}" in clear
    assert f"{DOM}/attacker:{d.STARS}" in masked
    assert PW not in " ".join(masked)


def test_grant_rights_hashes_login_is_masked():
    req = _req(OP.grant_rights, right=R.full_control, password=None, nt_hash=NT)
    masked = d.build_setup_argv(req, mask=True)
    assert masked[masked.index("-hashes") + 1] == d.STARS
    assert NT not in " ".join(masked)
    assert d.build_setup_argv(req, mask=False)[d.build_setup_argv(req).index("-hashes") + 1] == f"{d._BLANK_LM}:{NT}"


# -- grant_ownership (owneredit): read original, write, restore prior owner ---------------------

def test_grant_ownership_read_setup_revert():
    req = _req(OP.grant_ownership, new_owner="attacker")
    read = d.build_owner_read_argv(req)
    setup = d.build_setup_argv(req)
    assert read[read.index("-action") + 1] == "read"
    assert setup[setup.index("-action") + 1] == "write"
    assert setup[setup.index("-new-owner") + 1] == "attacker"
    # revert writes the ORIGINAL owner back, by SID
    revert = d.build_revert_argv(req, original_owner_sid="S-1-5-21-1-2-3-512")
    assert revert[revert.index("-action") + 1] == "write"
    assert revert[revert.index("-new-owner-sid") + 1] == "S-1-5-21-1-2-3-512"


def test_grant_ownership_revert_needs_original_sid():
    req = _req(OP.grant_ownership)
    with pytest.raises(ValueError):
        d.build_revert_argv(req)  # no original_owner_sid


def test_owner_read_only_for_ownership():
    with pytest.raises(ValueError):
        d.build_owner_read_argv(_req(OP.grant_rights, right=R.full_control))


# -- force_change_password (changepasswd): reset, revert only with a known prior hash -----------

def test_force_change_password_setup_resets_as_altuser_and_masks_both_secrets():
    req = _req(OP.force_change_password, new_password=NEWPW)
    masked = d.build_setup_argv(req, mask=True)
    assert masked[0] == "changepasswd.py"
    assert f"{DOM}/victim@{DC}" in masked
    assert "-reset" in masked
    assert masked[masked.index("-altuser") + 1] == "attacker"
    assert masked[masked.index("-altpass") + 1] == d.STARS      # login secret masked
    assert masked[masked.index("-newpass") + 1] == d.STARS      # NEW secret masked
    clear = " ".join(d.build_setup_argv(req, mask=False))
    assert PW in clear and NEWPW in clear


def test_force_change_password_revert_restores_prior_hash_when_known():
    req = _req(OP.force_change_password, new_password=NEWPW, original_nt_hash=PRIOR_NT)
    assert req.revertible()
    revert = d.build_revert_argv(req, mask=False)
    assert revert is not None
    assert revert[revert.index("-newhashes") + 1] == f"{d._BLANK_LM}:{PRIOR_NT}"


def test_force_change_password_not_revertible_without_prior_hash():
    req = _req(OP.force_change_password, new_password=NEWPW)
    assert not req.revertible()
    assert d.build_revert_argv(req) is None
    assert "NOT auto-revertible" in d.manual_revert_command(req)


def test_force_change_password_needs_exactly_one_new_secret():
    with pytest.raises(ValueError):
        _req(OP.force_change_password)  # no new secret
    with pytest.raises(ValueError):
        _req(OP.force_change_password, new_password=NEWPW, new_nt_hash=NT)  # two


# -- add_group_member (nxc modify-group): add vs REMOVE=True ------------------------------------

def test_add_group_member_setup_adds_revert_removes():
    req = _req(OP.add_group_member, group="Domain Admins")
    setup = d.build_setup_argv(req)
    revert = d.build_revert_argv(req)
    assert setup[:2] == ["nxc", "ldap"] and setup[2] == DC
    assert "modify-group" in setup
    assert "USER=victim" in setup and "GROUP=Domain Admins" in setup
    assert "REMOVE=True" not in setup
    assert "REMOVE=True" in revert           # the inverse
    assert "USER=victim" in revert and "GROUP=Domain Admins" in revert


def test_add_group_member_masks_login():
    req = _req(OP.add_group_member, group="Domain Admins")
    masked = d.build_setup_argv(req, mask=True)
    assert masked[masked.index("-p") + 1] == d.STARS
    assert PW not in " ".join(masked)


def test_add_group_member_needs_group():
    with pytest.raises(ValueError):
        _req(OP.add_group_member)


# -- targeted_kerberoast (nxc): self-reverting, no separate revert argv -------------------------

def test_targeted_kerberoast_is_self_reverting():
    req = _req(OP.targeted_kerberoast, target="svcuser")
    setup = d.build_setup_argv(req)
    assert "--targeted-kerberoast" in setup
    assert setup[setup.index("--targeted-kerberoast") + 1] == "svcuser"
    assert req.is_self_reverting()
    assert d.build_revert_argv(req) is None                 # removed inside the one run
    assert "self-reverting" in d.manual_revert_command(req)


def test_targeted_kerberoast_aes_login_masked():
    req = _req(OP.targeted_kerberoast, target="svcuser", password=None, aes_key=AES)
    masked = d.build_setup_argv(req, mask=True)
    assert masked[masked.index("--aesKey") + 1] == d.STARS
    assert AES not in " ".join(masked)


# -- the injection guard ------------------------------------------------------------------------

def test_guard_refuses_unsafe_non_exempt_argument():
    req = _req(OP.grant_rights, right=R.full_control)
    with pytest.raises(ValueError, match="unsafe argument"):
        d._guard(["dacledit.py", "-action", "write", "$(reboot)"], req, set())


def test_guard_allows_a_machine_account_login():
    # a '$' machine-account login is legitimate and must survive the guard (it is exempt)
    req = _req(OP.add_group_member, username="attacker$", group="Domain Admins")
    argv = d.build_setup_argv(req)       # must not raise
    assert "-u" in argv and argv[argv.index("-u") + 1] == "attacker$"


def test_guard_allows_group_name_with_spaces():
    req = _req(OP.add_group_member, group="Enterprise Admins")
    assert "GROUP=Enterprise Admins" in d.build_setup_argv(req)  # spaces exempt, no raise


# -- validators ---------------------------------------------------------------------------------

def test_one_login_secret_enforced():
    with pytest.raises(ValueError):
        d.DaclRequest(operation=OP.grant_rights, domain=DOM, username="a", dc_ip=DC, target="v",
                      right=R.full_control, password=PW, nt_hash=NT)  # two
    with pytest.raises(ValueError):
        d.DaclRequest(operation=OP.grant_rights, domain=DOM, username="a", dc_ip=DC, target="v",
                      right=R.full_control)  # none


def test_grant_rights_requires_a_right():
    with pytest.raises(ValueError):
        _req(OP.grant_rights)


def test_custom_requires_guid_or_mask_and_rejects_bad_guid():
    with pytest.raises(ValueError):
        _req(OP.grant_rights, right=R.custom)                     # neither guid nor mask
    with pytest.raises(ValueError):
        _req(OP.grant_rights, right=R.custom, rights_guid="not-a-guid")
    with pytest.raises(ValueError):
        _req(OP.grant_rights, right=R.full_control, rights_guid=GUID)  # guid on a non-custom right


def test_bad_domain_and_bad_dc_ip_rejected():
    with pytest.raises(ValueError):
        _req(OP.grant_rights, right=R.full_control, domain="notfqdn")
    with pytest.raises(ValueError):
        _req(OP.grant_rights, right=R.full_control, dc_ip="999.1.1.1")


def test_spec_round_trips_to_request():
    spec = d.DaclSpec(operation=OP.add_group_member, domain=DOM, username="attacker",
                      credential_id="loot-1", dc_ip=DC, target="victim", group="Domain Admins")
    assert spec.action_class() is ActionClass.intrusive
    req = spec.to_request(login={"password": PW})
    assert req.operation is OP.add_group_member and req.group == "Domain Admins"
    assert "USER=victim" in d.build_setup_argv(req)


# -- parsers (against the live-verified success lines) ------------------------------------------

def test_parse_dacl_modify_matches_write_and_remove():
    assert d.parse_dacl_modify("[*] DACL modified successfully!\n")["ok"]
    assert not d.parse_dacl_modify("[-] Could not modify object, the server reports insufficient rights")["ok"]


def test_parse_owner_read_and_modify():
    out = ("[*] Current owner information below\n"
           "[*] - SID: S-1-5-21-1-2-3-512\n"
           "[*] - sAMAccountName: Domain Admins\n")
    parsed = d.parse_owner_read(out)
    assert parsed["owner_sid"] == "S-1-5-21-1-2-3-512"
    assert parsed["owner_sam"] == "Domain Admins"
    assert d.parse_owner_modify("[*] OwnerSid modified successfully!\n")["ok"]


def test_parse_changepw_reset_and_change():
    assert d.parse_changepw("[*] Password was set successfully for CORP\\victim.\n")["ok"]
    assert d.parse_changepw("[*] Password was changed successfully.\n")["ok"]
    assert not d.parse_changepw("[-] Password not changed: STATUS_ACCESS_DENIED")["ok"]


def test_parse_modify_group_add_and_remove():
    add = d.parse_modify_group("LDAP 10.0.0.1 389 DC Successfully added victim to group Domain Admins\n")
    assert add["ok"] and add["verb"] == "added" and add["group"] == "Domain Admins"
    rem = d.parse_modify_group("LDAP 10.0.0.1 389 DC Successfully removed victim from group Domain Admins\n")
    assert rem["ok"] and rem["verb"] == "removed"
    assert not d.parse_modify_group("LDAP 10.0.0.1 389 DC Target user not found: victim")["ok"]


ROAST_HASH = "$krb5tgs$23$*svcuser$CORP.EXAMPLE$cifs/svcuser*$abcdef$0011223344"
NXCLINE = "LDAP               10.0.0.1        389   DC01             "  # nxc/logger.py: four padded columns


def test_parse_targeted_kerberoast_reads_the_hash_where_nxc_prints_it():
    """nxc prefixes every line with four columns and may colour its highlight. The old parser wanted
    the hash at the start of a line: on real output it found nothing, and a run that changed the
    account and roasted a ticket was reported as a success with no hashes."""
    out = (NXCLINE + "Found 1 enabled users without SPN.\n"
           + NXCLINE + "sAMAccountName: svcuser, memberOf: [], pwdLastSet: x, lastLogon: y\n"
           + "\x1b[1;92m" + NXCLINE + ROAST_HASH + "\x1b[0m\n")
    parsed = d.parse_targeted_kerberoast(out)
    assert parsed["ok"]
    assert parsed["hashes"] == [{"account": "svcuser", "realm": "CORP.EXAMPLE", "hash": ROAST_HASH}]
    assert parsed["spn_left"] == [] and parsed["error"] == ""
    assert "hashes" in d.PARSER_SECRET_KEYS["parse_targeted_kerberoast"]  # routed to depot, not log


def test_targeted_roast_with_nothing_roasted_is_not_a_success():
    """The banner is printed before roasting, with a count of 0 as readily as of 1. It used to be
    what 'ok' was decided on."""
    parsed = d.parse_targeted_kerberoast(NXCLINE + "Found 0 enabled users without SPN.\n")
    assert parsed["ok"] is False and parsed["hashes"] == [] and "nothing to roast" in parsed["error"]
    refused = d.parse_targeted_kerberoast(NXCLINE + "Found 1 enabled users without SPN.\n"
                                           + NXCLINE + "[-] No write access to svcuser's SPN attribute\n")
    assert refused["ok"] is False and "No write access" in refused["error"]


def test_targeted_roast_reports_a_temporary_spn_it_could_not_remove():
    """The SPN removal sits in a finally block and its failure is only logged. Unseen, the account
    keeps an SPN it should not have while the plan says the change reverted itself."""
    parsed = d.parse_targeted_kerberoast(
        NXCLINE + "Found 1 enabled users without SPN.\n" + NXCLINE + ROAST_HASH + "\n"
        + NXCLINE + "[-] Failed to remove SPN for svcuser: insufficientAccessRights\n")
    assert parsed["ok"] and parsed["spn_left"] == ["svcuser"]
    hint = d.spn_left_hint("svcuser")
    assert "cifs/svcuser" in hint and "by hand" in hint


def test_manual_revert_never_raises():
    """It is produced on failure paths, including inside finally blocks, with whatever is known."""
    hint = d.manual_revert_command(_req(OP.grant_ownership, target="alice"), original_owner_sid=None)
    assert "by hand" in hint and "alice" in hint


def test_only_kerberoast_parser_marks_a_secret():
    secretful = {k for k, v in d.PARSER_SECRET_KEYS.items() if v}
    assert secretful == {"parse_targeted_kerberoast"}
