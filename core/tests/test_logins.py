"""How a login is written for a tool that takes the domain separately."""

import pytest

from turboharness.tools import nopac, ticketer
from turboharness.tools.logins import sam


@pytest.mark.parametrize("written", ["jdoe", r"CORP\jdoe", "jdoe@corp.example", " jdoe@corp.example "])
def test_sam_account_name_from_every_way_of_writing_a_login(written):
    assert sam(written) == "jdoe"


def test_every_nxc_tool_passes_the_sam_account_name_next_to_d():
    """nxc hands -u and -d to the bind unchanged and splits no `@`, so a UPN beside -d is refused."""
    req = nopac.NopacRequest(dc_ip="10.0.0.5", domain="corp.example", username="jdoe@corp.example",
                             password="P@ss")
    argv = nopac.build_argv(req)
    assert argv[argv.index("-u") + 1] == "jdoe" and argv[argv.index("-d") + 1] == "corp.example"


def test_the_forged_principal_cannot_read_as_a_flag():
    """It is ticketer's positional argument: "-h" would be its help flag, and the forge a no-op."""
    for name in ("-h", "-debug", "-ts"):
        with pytest.raises(ValueError):
            ticketer.TicketerRequest(kind="golden", domain="corp.example", domain_sid="S-1-5-21-1-2-3",
                                     username=name, nthash="a" * 32)
    for name in ("administrator", "svc/host", "user@corp.example", "machine$"):
        assert ticketer.TicketerRequest(kind="golden", domain="corp.example", domain_sid="S-1-5-21-1-2-3",
                                        username=name, nthash="a" * 32).username == name
