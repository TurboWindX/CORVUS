"""Tool-layer tests for ldap_enum: argv per module (flag-on-wire), the login-secret mask, the
injection/validation guards, and the parsers against sample NetExec output in the exact console
format verified from the installed nxc (logger.py line shape + each module's source)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from turboharness.tools import ldap_enum as le

# a credential cache as the engine reveals one: its first bytes are 05 04
CCACHE = __import__("base64").b64encode(b"\x05\x04not-a-real-cache").decode("ascii")

M = le.LdapModule


def _req(module, **kw):
    base = dict(domain="corp.example", username="jdoe", dc_ip="10.213.77.10", module=module)
    # default to a password login unless the caller supplies its own secret
    if not any(k in kw for k in ("password", "nt_hash", "aes_key", "use_ccache")):
        base["password"] = "LowPriv-P@ss!"
    base.update(kw)
    return le.LdapEnumRequest(**base)


def _banner(msg: str, col1: str = "LDAP", host: str = "10.213.77.10", port: int = 389,
            hostname: str = "DC01") -> str:
    """One nxc console line: '<col1> <host> <port> <hostname> <message>' (logger.py format)."""
    return f"{col1:<24} {host:<15} {port:<6} {hostname:<16} {msg}"


# --- action class ---------------------------------------------------------------------------------

def test_action_class_is_read_only():
    from turboharness.policy.scope import ActionClass
    assert _req(M.whoami).action_class() is ActionClass.auth_traverse
    assert le.LdapEnumSpec(domain="corp.example", username="jdoe", credential_id="abc",
                           dc_ip="10.213.77.10", module=M.maq).action_class() is ActionClass.auth_traverse


# --- argv: the right module + options on the wire -------------------------------------------------

def test_argv_base_shape_and_login_split():
    argv = le.build_argv(_req(M.maq, username="jdoe@corp.example"))
    assert argv[:7] == ["nxc", "ldap", "10.213.77.10", "-u", "jdoe", "-d", "corp.example"]
    assert argv[argv.index("-M") + 1] == "maq"


def test_argv_daclread_pins_action_read_and_filters():
    argv = le.build_argv(_req(M.daclread, target="DC01$", principal="S-1-5-21-1-2-3-500",
                              rights="DCSync"))
    o = argv[argv.index("-o") + 1:]
    assert "TARGET=DC01$" in o and "ACTION=read" in o
    assert "PRINCIPAL=S-1-5-21-1-2-3-500" in o and "RIGHTS=DCSync" in o
    assert not any(tok.startswith("ACTION=backup") for tok in o)  # never a write action


def test_argv_shadow_creds_pins_action_list():
    argv = le.build_argv(_req(M.shadow_creds, target="DESKTOP-1$"))
    o = argv[argv.index("-o") + 1:]
    assert o == ["TARGET=DESKTOP-1$", "ACTION=list"]  # list only, never add/remove/clear/revert


def test_argv_groupmembership_and_whoami_user_option():
    assert "USER=svc" in le.build_argv(_req(M.groupmembership, target="svc"))
    assert "USER=admin" in le.build_argv(_req(M.whoami, target="admin"))
    # whoami with no target queries self -> no -o
    assert "-o" not in le.build_argv(_req(M.whoami))


def test_argv_laps_computer_and_subnets_showservers():
    assert "COMPUTER=WIN-*" in le.build_argv(_req(M.laps, target="WIN-*"))
    assert "SHOWSERVERS=false" in le.build_argv(_req(M.subnets, show_servers=False))


def test_argv_desc_filter_option():
    assert "FILTER=pass" in le.build_argv(_req(M.get_desc_users, filter="pass"))
    assert "DESC_FILTER=pwd" in le.build_argv(_req(M.user_desc, filter="pwd"))


# --- argv: the secret flag per credential kind, always masked where asked -------------------------

@pytest.mark.parametrize("secret,flag,raw", [
    ({"password": "LowPriv-P@ss!"}, "-p", "LowPriv-P@ss!"),
    ({"nt_hash": "a" * 32}, "-H", f"{le._BLANK_LM}:{'a' * 32}"),
    ({"aes_key": "b" * 64}, "--aesKey", "b" * 64),
])
def test_argv_secret_flag_and_mask(secret, flag, raw):
    req = _req(M.maq, **secret)
    live = le.build_argv(req, mask=False)
    masked = le.build_argv(req, mask=True)
    assert live[live.index(flag) + 1] == raw
    assert masked[masked.index(flag) + 1] == "********"
    assert raw not in " ".join(masked)                 # the live secret never leaks when masked
    assert "********" in le.render_command(req)


def test_argv_ccache_uses_kerberos_no_secret():
    argv = le.build_argv(_req(M.maq, password=None, use_ccache=True, ccache_b64=CCACHE))
    assert "-k" in argv and "--use-kcache" in argv
    assert "-p" not in argv and "-H" not in argv


def test_render_command_masks_password():
    assert "LowPriv-P@ss!" not in le.render_command(_req(M.whoami))


# --- validation guards ----------------------------------------------------------------------------

def test_exactly_one_secret_required():
    with pytest.raises(ValidationError):
        le.LdapEnumRequest(domain="corp.example", username="jdoe", dc_ip="10.213.77.10",
                           module=M.maq)  # no secret
    with pytest.raises(ValidationError):
        le.LdapEnumRequest(domain="corp.example", username="jdoe", dc_ip="10.213.77.10",
                           module=M.maq, password="x", nt_hash="a" * 32)  # two secrets


def test_target_required_for_target_modules():
    for mod in (M.groupmembership, M.shadow_creds, M.daclread):
        with pytest.raises(ValidationError):
            _req(mod)  # missing target


def test_daclread_only_knobs_rejected_elsewhere():
    with pytest.raises(ValidationError):
        _req(M.whoami, target="admin", principal="S-1-5-21-1-2-3-500")
    with pytest.raises(ValidationError):
        _req(M.maq, rights="DCSync")
    with pytest.raises(ValidationError):
        _req(M.whoami, filter="pass")  # filter is desc-only


def test_unknown_module_rejected():
    with pytest.raises(ValidationError):
        le.LdapEnumRequest(domain="corp.example", username="jdoe", dc_ip="10.213.77.10",
                           module="get-userPassword", password="x")  # not in the allowlist


def test_injection_in_target_rejected_at_validation():
    with pytest.raises(ValidationError):
        _req(M.groupmembership, target="a;id")  # ';' not in the sAMAccountName charset
    with pytest.raises(ValidationError):
        _req(M.get_desc_users, filter="a b")    # space would split the -o token


def test_extra_field_forbidden():
    with pytest.raises(ValidationError):
        _req(M.maq, bogus=1)


def test_dc_ip_must_be_ip():
    with pytest.raises(ValidationError):
        _req(M.maq, dc_ip="not-an-ip")


def test_machine_account_login_survives_guard():
    # a '$' machine-account login/target must not trip the structural arg guard
    argv = le.build_argv(_req(M.shadow_creds, username="attacker$", target="DC01$"))
    assert "-u" in argv and argv[argv.index("-u") + 1] == "attacker$"
    assert "TARGET=DC01$" in argv


# --- parsers against sample output in the real nxc console format ---------------------------------

def test_parse_laps_password_is_secret_not_metadata():
    out = "\n".join([
        _banner("Getting LAPS Passwords", col1="laps"),
        _banner(f"Computer:WS01$ User:{'Administrator':<15} Password:Sup3rSecret!", col1="laps"),
        _banner(f"Computer:WS02$ User:{'':<15} Password:An0ther#PW", col1="laps"),
    ])
    r = le.parse_ldap_enum(M.laps, out)
    assert r["metadata"]["computers"] == ["WS01$", "WS02$"] and r["metadata"]["count"] == 2
    pws = {s["computer"]: s["password"] for s in r["secrets"]}
    assert pws == {"WS01$": "Sup3rSecret!", "WS02$": "An0ther#PW"}
    assert r["secrets"][0]["user"] == "Administrator"
    # the recovered password must never appear in the loggable metadata
    assert "Sup3rSecret!" not in str(r["metadata"])


def test_parse_maq():
    out = "\n".join([
        _banner("MachineAccountQuota: 10", col1="maq"),
        _banner("- CN=Computers,DC=corp,DC=example", col1="maq"),
    ])
    r = le.parse_ldap_enum(M.maq, out)
    assert r["metadata"]["machine_account_quota"] == 10
    assert r["metadata"]["containers"] == ["CN=Computers,DC=corp,DC=example"]
    assert r["secrets"] == []


def test_parse_subnets():
    out = "\n".join([
        _banner('Site "Default-First-Site-Name" (Subnet:10.0.0.0/24)', col1="subnets"),
        _banner('Site "Default-First-Site-Name" (Subnet:10.0.1.0/24) (Server:DC01)', col1="subnets"),
        _banner('Site "Empty-Site"', col1="subnets"),
    ])
    r = le.parse_ldap_enum(M.subnets, out)
    sites = r["metadata"]["sites"]
    assert {"site": "Default-First-Site-Name", "subnet": "10.0.0.0/24"} in sites
    assert {"site": "Empty-Site", "subnet": None} in sites
    assert r["secrets"] == []


def test_parse_groupmembership():
    out = "\n".join([
        _banner("[+] corp.example\\jdoe:LowPriv-P@ss!", col1="LDAP"),      # login banner, not a group
        _banner("User: jdoe is member of following groups: ", col1="groupmem..."),
        _banner("Domain Admins", col1="groupmem..."),
        _banner("Enterprise Admins", col1="groupmem..."),
    ])
    r = le.parse_ldap_enum(M.groupmembership, out)
    assert r["metadata"]["user"] == "jdoe"
    assert r["metadata"]["groups"] == ["Domain Admins", "Enterprise Admins"]
    assert r["secrets"] == []


def test_parse_whoami():
    out = "\n".join([
        _banner("Name: John Doe", col1="whoami"),
        _banner("sAMAccountName: jdoe", col1="whoami"),
        _banner("Enabled: Yes", col1="whoami"),
        _banner("User SID: S-1-5-21-1-2-3-1104", col1="whoami"),
        _banner("Member of: CN=Help Desk,OU=Groups,DC=corp,DC=example", col1="whoami"),
        _banner("Member of: CN=VPN Users,OU=Groups,DC=corp,DC=example", col1="whoami"),
    ])
    f = le.parse_ldap_enum(M.whoami, out)["metadata"]["fields"]
    assert f["sAMAccountName"] == "jdoe" and f["User SID"] == "S-1-5-21-1-2-3-1104"
    assert f["Enabled"] == "Yes"
    assert len(f["Member of"]) == 2


def test_parse_daclread_ace_blocks():
    out = "\n".join([
        _banner("ACE[0] info", col1="daclread"),
        _banner(f"{'ACE Type':<26}: ACCESS_ALLOWED_OBJECT_ACE", col1="daclread"),
        _banner(f"{'Trustee (SID)':<26}: S-1-5-21-1-2-3-1104", col1="daclread"),
        _banner("ACE[1] info", col1="daclread"),
        _banner(f"{'ACE Type':<26}: ACCESS_ALLOWED_ACE", col1="daclread"),
    ])
    aces = le.parse_ldap_enum(M.daclread, out)["metadata"]["aces"]
    assert len(aces) == 2
    assert aces[0]["index"] == 0
    assert aces[0]["attributes"]["ACE Type"] == "ACCESS_ALLOWED_OBJECT_ACE"
    assert aces[0]["attributes"]["Trustee (SID)"] == "S-1-5-21-1-2-3-1104"


def test_parse_get_desc_users_description_is_secret():
    out = _banner(f"User: {'svc_sql':<20} description: service account pw=P@ssw0rd", col1="get-desc...")
    r = le.parse_ldap_enum(M.get_desc_users, out)
    assert r["metadata"]["users"] == ["svc_sql"]
    assert r["secrets"][0] == {"kind": "description", "account": "svc_sql",
                               "description": "service account pw=P@ssw0rd"}
    assert "P@ssw0rd" not in str(r["metadata"])  # the maybe-password stays out of metadata


def test_parse_user_desc_description_is_secret():
    out = _banner("User: svc_web - Description: default creds admin/admin", col1="user-desc")
    r = le.parse_ldap_enum(M.user_desc, out)
    assert r["metadata"]["users"] == ["svc_web"]
    assert r["secrets"][0]["description"] == "default creds admin/admin"


def test_parse_shadow_creds_list():
    out = "\n".join([
        _banner("Found 2 KeyCredential(s) on DESKTOP-1$", col1="shadow-c..."),
        _banner("Device ID: 1b2c3d4e-0000-1111-2222-333344445555 | Creation time: 2026-01-02 03:04:05",
                col1="shadow-c..."),
        _banner("Device ID: aaaabbbb-cccc-dddd-eeee-ffff00001111 | Creation time: 2026-02-03 04:05:06",
                col1="shadow-c..."),
    ])
    r = le.parse_ldap_enum(M.shadow_creds, out)
    assert r["metadata"]["target"] == "DESKTOP-1$" and r["metadata"]["count"] == 2
    ids = [c["device_id"] for c in r["metadata"]["key_credentials"]]
    assert "1b2c3d4e-0000-1111-2222-333344445555" in ids
    assert r["secrets"] == []  # list produces no PFX


def test_parse_shadow_creds_none():
    out = _banner("No KeyCredentials found on DESKTOP-9$", col1="shadow-c...")
    r = le.parse_ldap_enum(M.shadow_creds, out)
    assert r["metadata"]["count"] == 0 and r["metadata"]["key_credentials"] == []


def test_spec_to_request_roundtrip():
    spec = le.LdapEnumSpec(domain="corp.example", username="jdoe", credential_id="loot-1",
                           dc_ip="10.213.77.10", module=M.daclread, target="DC01$", rights="DCSync")
    req = spec.to_request(password="LowPriv-P@ss!")
    assert req.module is M.daclread and req.target == "DC01$" and req.rights is le.DaclRight.dcsync
    assert "RIGHTS=DCSync" in le.build_argv(req)
