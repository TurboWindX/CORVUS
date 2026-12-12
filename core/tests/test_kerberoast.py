import pytest

from turboharness.policy.scope import ActionClass
from turboharness.tools import kerberoast as kr


def req(**kw):
    base = dict(domain="corp.local", username="svc_low", domain_controller="10.2.10.10", password="S3cret!")
    base.update(kw)
    return kr.KerberoastRequest(**base)


def test_argv_roasts_and_masks_the_secret():
    r = req()
    argv = kr.build_argv(r, outfile="/tmp/h.txt")
    assert argv[:3] == ["nxc", "ldap", "10.2.10.10"]
    assert "--kerberoasting" in argv and argv[-1] == "/tmp/h.txt"
    i = argv.index("-u")
    assert argv[i + 1] == "svc_low"
    # the password is unmasked only in the exec vector, never in the rendered line
    assert "S3cret!" in argv
    rendered = kr.render_command(r)
    assert "S3cret!" not in rendered and "********" in rendered


def test_hash_auth_builds_lm_blank_pair_and_masks():
    r = req(password=None, nt_hash="8846f7eaee8fb117ad06bdd830b7586c")
    argv = kr.build_argv(r)
    i = argv.index("-H")
    assert argv[i + 1] == f"{kr._BLANK_LM}:8846f7eaee8fb117ad06bdd830b7586c"
    assert "********" in kr.render_command(r)


def test_action_class_is_intrusive():
    assert req().action_class() is ActionClass.intrusive
    assert kr.KerberoastSpec(domain="corp.local", username="u", credential_id="loot-1",
                             domain_controller="10.2.10.10").action_class() is ActionClass.intrusive


def test_exactly_one_secret_is_required():
    with pytest.raises(ValueError):
        kr.KerberoastRequest(domain="corp.local", username="u", domain_controller="10.2.10.10")
    with pytest.raises(ValueError):
        kr.KerberoastRequest(domain="corp.local", username="u", domain_controller="10.2.10.10",
                             password="x", aes_key="a" * 32)


def test_tgs_hashes_are_parsed_and_deduped():
    text = (
        r"LDAP  10.2.10.10  389  DC01  $krb5tgs$23$*svc_sql$CORP.LOCAL$MSSQLSvc/db.corp.local:1433*$aa11$bb22ccdd" "\n"
        r"LDAP  10.2.10.10  389  DC01  $krb5tgs$23$*svc_sql$CORP.LOCAL$MSSQLSvc/db.corp.local:1433*$aa11$bb22ccdd" "\n"
        r"LDAP  10.2.10.10  389  DC01  $krb5tgs$23$*svc_web$CORP.LOCAL$HTTP/web.corp.local*$ee55$ff66" "\n"
        "LDAP  10.2.10.10  389  DC01  [-] No entries found\n"
    )
    hashes = kr.parse_kerberoast(text)
    assert len(hashes) == 2  # deduped
    accounts = {h["account"] for h in hashes}
    assert accounts == {"svc_sql", "svc_web"}
    sql = next(h for h in hashes if h["account"] == "svc_sql")
    assert sql["realm"] == "CORP.LOCAL" and sql["hash"].startswith("$krb5tgs$23$*svc_sql$")


def test_crafted_spn_cannot_smuggle_a_bad_account():
    # an account field with shell metacharacters fails the strict _SAM filter
    text = r"LDAP x x x  $krb5tgs$23$*$(rm -rf /)$CORP.LOCAL$spn*$aa$bb" "\n"
    assert kr.parse_kerberoast(text) == []


def test_kerberoast_passes_kdchost_and_parses_aes_tgs_hashes():
    from turboharness.loot_parsers import identify_hash

    r = req()
    argv = kr.build_argv(r, outfile="/tmp/h.txt")
    kdc_idx = argv.index("--kdcHost")
    assert argv[kdc_idx + 1] == "10.2.10.10"

    aes18 = "$krb5tgs$18$jon.snow$NORTH.SEVENKINGDOMS.LOCAL$*HTTP/winterfell.north.sevenkingdoms.local*$aabbcc$ddeeff"
    aes17 = "$krb5tgs$17$sql_svc$ESSOS.LOCAL$*MSSQLSvc/meereen.essos.local~1433*$112233$445566"
    parsed = kr.parse_kerberoast(f"LDAP 10.2.10.11 389 WINTERFELL {aes18}\n{aes17}\n")
    assert [(h["account"], h["realm"]) for h in parsed] == [
        ("jon.snow", "NORTH.SEVENKINGDOMS.LOCAL"),
        ("sql_svc", "ESSOS.LOCAL"),
    ]
    assert parsed[0]["hash"] == aes18
    assert parsed[1]["hash"] == aes17

    ht18, acct18, realm18 = identify_hash(aes18)
    assert (ht18, acct18, realm18) == ("krb5tgs_aes256", "jon.snow", "NORTH.SEVENKINGDOMS.LOCAL")
    ht17, acct17, realm17 = identify_hash(aes17)
    assert (ht17, acct17, realm17) == ("krb5tgs_aes128", "sql_svc", "ESSOS.LOCAL")
