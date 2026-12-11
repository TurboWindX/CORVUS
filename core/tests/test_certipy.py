import pytest

from turboharness.tools import certipy as cp


def req(**kw):
    base = dict(domain="corp.local", username="svc_low", dc_ip="10.2.10.10", password="S3cret!")
    base.update(kw)
    return cp.CertipyFindRequest(**base)


def test_argv_is_find_vulnerable_and_masks_the_secret():
    r = req()
    argv = cp.build_argv(r)
    assert argv[:2] == ["certipy", "find"]
    assert "-vulnerable" in argv and "-stdout" in argv and "-enabled" in argv
    # bare sAMAccountName gets the realm appended for -u
    i = argv.index("-u")
    assert argv[i + 1] == "svc_low@corp.local"
    j = argv.index("-dc-ip")
    assert argv[j + 1] == "10.2.10.10"
    # the password is present unmasked only in the exec vector
    assert "S3cret!" in argv
    assert "S3cret!" not in cp.render_command(r)
    assert "********" in cp.render_command(r)


def test_dc_only_and_ldap_scheme_toggles():
    assert "-dc-only" in cp.build_argv(req(dc_only=True))
    assert "-dc-only" not in cp.build_argv(req())
    # default is ldaps (no scheme flag); turning it off asks for plain ldap
    assert "-ldap-scheme" not in cp.build_argv(req())
    argv = cp.build_argv(req(use_ldaps=False))
    k = argv.index("-ldap-scheme")
    assert argv[k + 1] == "ldap"


def test_hash_auth_uses_lm_blank_and_masks():
    r = req(password=None, nt_hash="8846f7eaee8fb117ad06bdd830b7586c")
    argv = cp.build_argv(r)
    i = argv.index("-hashes")
    assert argv[i + 1] == f"{cp._BLANK_LM}:8846f7eaee8fb117ad06bdd830b7586c"
    assert "-hashes" in cp.build_argv(r, mask=True)
    assert "********" in cp.render_command(r)


def test_exactly_one_secret_is_required():
    with pytest.raises(ValueError):
        cp.CertipyFindRequest(domain="corp.local", username="u", dc_ip="10.2.10.10")  # none
    with pytest.raises(ValueError):
        cp.CertipyFindRequest(domain="corp.local", username="u", dc_ip="10.2.10.10",
                              password="x", aes_key="a" * 32)  # two
    with pytest.raises(ValueError):
        cp.CertipyFindRequest(domain="bad domain", username="u", dc_ip="10.2.10.10", password="x")


FIND_OUTPUT = """\
Certificate Authorities
  0
    CA Name                             : CORP-CA
    DNS Name                            : dc01.corp.local
    [!] Vulnerabilities
      ESC8                              : Web Enrollment is enabled and ADCS HTTP endpoint is vulnerable to relay.
Certificate Templates
  0
    Template Name                       : UserAuth
    Enabled                             : True
    [!] Vulnerabilities
      ESC1                              : Enrollee supplies subject and template allows client authentication.
  1
    Template Name                       : Machine
    Enabled                             : True
    [!] Vulnerabilities
      ESC1                              : Enrollee supplies subject.
      ESC2                              : Template defines Any Purpose EKU.
"""


def test_findings_are_parsed_by_section_with_esc_ids():
    found = {(f.kind, f.name): f.escs for f in cp.parse_findings(FIND_OUTPUT)}
    assert found[("ca", "CORP-CA")] == ["ESC8"]
    assert found[("template", "UserAuth")] == ["ESC1"]
    assert found[("template", "Machine")] == ["ESC1", "ESC2"]  # sorted, multiple


def test_a_template_without_a_vuln_block_is_not_a_finding():
    text = (
        "Certificate Templates\n"
        "  0\n"
        "    Template Name                       : BenignTemplate\n"
        "    Enabled                             : True\n"
    )
    assert cp.parse_findings(text) == []


def test_crafted_template_name_is_filtered_and_escs_bounded():
    text = (
        "Certificate Templates\n"
        "  0\n"
        "    Template Name                       : $(rm -rf /); evil`whoami`\n"
        "    [!] Vulnerabilities\n"
        "      ESC1                              : x\n"
        "      ESC99                             : not a real class, out of range\n"
    )
    # the name has backticks/semicolons -> rejected by _NAME, so no finding is emitted
    assert cp.parse_findings(text) == []
    # and an out-of-range ESC id is ignored even on a valid name
    ok = (
        "Certificate Templates\n"
        "  0\n"
        "    Template Name                       : GoodName\n"
        "    [!] Vulnerabilities\n"
        "      ESC1                              : x\n"
        "      ESC99                             : out of range\n"
    )
    assert [f.escs for f in cp.parse_findings(ok)] == [["ESC1"]]


def test_esc17_is_in_range_not_dropped():
    # certipy 5.1.0 find detects through ESC17 (ESC15/16/17). The parser must not cap at 16.
    text = (
        "Certificate Templates\n"
        "  0\n"
        "    Template Name                       : WebServer\n"
        "    [!] Vulnerabilities\n"
        "      ESC16                             : Security Extension is disabled.\n"
        "      ESC17                             : Enrollee supplies subject and template allows server authentication.\n"
    )
    assert [f.escs for f in cp.parse_findings(text)] == [["ESC16", "ESC17"]]
