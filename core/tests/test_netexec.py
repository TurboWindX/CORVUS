import pytest

from turboharness.tools import netexec as nx


def spec():
    return nx.ReconSpec(domain_controller="10.2.10.10", domain="corp.local")


def test_argv_is_unauthenticated_and_has_no_secret():
    s = spec()
    assert nx.build_argv(s, nx.Mode.users_ldap) == ["nxc", "ldap", "10.2.10.10", "-u", "", "-p", "", "--users"]
    assert nx.build_argv(s, nx.Mode.rid_brute)[:3] == ["nxc", "smb", "10.2.10.10"]
    asrep = nx.build_argv(s, nx.Mode.asrep, userfile="/tmp/u.txt", outfile="/tmp/h.txt")
    assert asrep == [
        "nxc",
        "ldap",
        "10.2.10.10",
        "-u",
        "/tmp/u.txt",
        "-p",
        "",
        "--kdcHost",
        "10.2.10.10",
        "--asreproast",
        "/tmp/h.txt",
    ]
    with pytest.raises(ValueError):
        nx.build_argv(s, nx.Mode.asrep)  # asrep needs a user list


def test_bad_inputs_are_refused():
    with pytest.raises(ValueError):
        nx.ReconSpec(domain_controller="10.2.10.10", domain="not a domain!")
    with pytest.raises(ValueError):
        nx.ReconSpec(domain_controller="has spaces", domain="corp.local")


def test_users_are_parsed_from_rid_brute_and_ldap():
    rid = (
        "SMB  10.2.10.10  445  DC01  [+] Brute forcing RIDs\n"
        r"SMB  10.2.10.10  445  DC01  500: CORP\Administrator (SidTypeUser)" "\n"
        r"SMB  10.2.10.10  445  DC01  501: CORP\Guest (SidTypeUser)" "\n"
        r"SMB  10.2.10.10  445  DC01  512: CORP\Domain Admins (SidTypeGroup)" "\n"
        r"SMB  10.2.10.10  445  DC01  1104: CORP\alice (SidTypeUser)" "\n"
    )
    users = nx.parse_users(rid)
    assert users == ["Administrator", "Guest", "alice"]  # the group is not a user

    ldap = (
        "LDAP  10.2.10.10  389  DC01  bob\n"
        "LDAP  10.2.10.10  389  DC01  svc_sql\n"
    )
    assert nx.parse_users(ldap) == ["bob", "svc_sql"]


def test_asrep_hashes_are_parsed_and_deduped():
    text = (
        r"LDAP  10.2.10.10  389  DC01  $krb5asrep$23$carol@CORP.LOCAL:aa11bb22$ccddeeff0011" "\n"
        r"LDAP  10.2.10.10  389  DC01  $krb5asrep$23$carol@CORP.LOCAL:aa11bb22$ccddeeff0011" "\n"
        "LDAP  10.2.10.10  389  DC01  [-] dave account has pre-auth, skipping\n"
    )
    hashes = nx.parse_asrep(text)
    assert len(hashes) == 1  # deduped, and the pre-auth line is not a hash
    assert hashes[0]["account"] == "carol" and hashes[0]["realm"] == "CORP.LOCAL"
    assert hashes[0]["hash"].startswith("$krb5asrep$23$carol@CORP.LOCAL:")


def test_crafted_description_cannot_smuggle_a_name():
    text = (
        "LDAP  10.2.10.10  389  DC01  realuser\n"
        r"LDAP x x x  ; rm -rf / (SidTypeUser)" "\n"
    )
    assert nx.parse_users(text) == ["realuser"]
