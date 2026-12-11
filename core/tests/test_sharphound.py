import io
import json
import zipfile

import pytest
from pydantic import ValidationError

from turboharness.policy.scope import ActionClass
from turboharness.tools.sharphound import (
    CollectionMethod,
    CollectionParseError,
    SharphoundRequest,
    build_argv,
    collection_summary,
    render_command,
)

# a credential cache as the engine reveals one: its first bytes are 05 04
CCACHE = __import__("base64").b64encode(b"\x05\x04not-a-real-cache").decode("ascii")


def _req(**kw):
    base = {"domain": "corp.example", "username": "svc_scan", "password": "Winter2026!"}
    base.update(kw)
    return SharphoundRequest(**base)


def test_argv_default_password():
    argv = build_argv(_req(domain_controller="dc01.corp.example"))
    assert argv[:11] == [
        "bloodhound-ce-python", "-c", "Default,ACL,Container,ObjectProps", "-d", "corp.example",
        "-u", "svc_scan", "--auth-method", "auto", "--zip", "-p",
    ]
    assert argv[11] == "Winter2026!"
    assert argv[argv.index("-dc") + 1] == "dc01.corp.example"


def test_argv_methods_joined_and_deduped():
    argv = build_argv(_req(methods=["DCOnly", "ACL", "DCOnly"]))
    assert argv[argv.index("-c") + 1] == "DCOnly,ACL"


def test_argv_hash_pass_the_hash():
    argv = build_argv(_req(password=None, nt_hash="a" * 32))
    assert argv[argv.index("--hashes") + 1] == "aad3b435b51404eeaad3b435b51404ee:" + "a" * 32


def test_argv_aes_and_ccache():
    assert "-aesKey" in build_argv(_req(password=None, aes_key="b" * 64))
    k = build_argv(_req(password=None, use_ccache=True, ccache_b64=CCACHE, username="svc_scan"))
    assert "-k" in k and "-no-pass" in k and "-p" not in k


def test_argv_optional_flags():
    argv = build_argv(_req(
        nameserver="10.0.0.10", dns_tcp=True, workers=20, exclude_dcs=True,
        use_ldaps=True, output_prefix="goad-run",
    ))
    assert argv[argv.index("-ns") + 1] == "10.0.0.10"
    assert "--dns-tcp" in argv and "--exclude-dcs" in argv and "--use-ldaps" in argv
    assert argv[argv.index("-w") + 1] == "20"
    assert argv[argv.index("-op") + 1] == "goad-run"
    # defaults stay off the command line
    plain = build_argv(_req())
    assert "-w" not in plain and "--dns-tcp" not in plain and "--dns-timeout" not in plain


def test_render_masks_the_secret():
    cmd = render_command(_req(password="Winter2026!"))
    assert "Winter2026!" not in cmd and "-p ********" in cmd
    cmd = render_command(_req(password=None, nt_hash="a" * 32))
    assert "a" * 32 not in cmd and "--hashes ********" in cmd
    cmd = render_command(_req(password=None, aes_key="b" * 64))
    assert "b" * 64 not in cmd and "-aesKey ********" in cmd


def test_action_class_tracks_methods():
    assert _req(methods=["DCOnly"]).action_class() is ActionClass.auth_traverse
    assert _req(methods=["ACL", "Group", "Trusts"]).action_class() is ActionClass.auth_traverse
    assert _req(methods=["Default"]).action_class() is ActionClass.active_safe
    assert _req(methods=["DCOnly", "Session"]).action_class() is ActionClass.active_safe


def test_output_glob():
    assert _req().output_glob() == "*_bloodhound.zip"
    assert _req(output_prefix="goad-run").output_glob() == "goad-run_*_bloodhound.zip"


@pytest.mark.parametrize(
    "payload",
    [
        {"domain": "corp.example", "username": "u"},  # no secret
        {"domain": "corp.example", "username": "u", "password": "p", "nt_hash": "a" * 32},  # two secrets
        {"domain": "corp", "username": "u", "password": "p"},  # domain not an FQDN
        {"domain": "corp.example", "username": "a b", "password": "p"},  # space in username
        {"domain": "corp.example", "username": "u", "nt_hash": "zz"},  # bad hash
        {"domain": "corp.example", "username": "u", "aes_key": "a" * 40},  # wrong aes length
        {"domain": "corp.example", "username": "u", "password": "p", "lm_hash": "a" * 32},  # lm without nt
        {"domain": "corp.example", "username": "u", "password": "p", "nameserver": "not-an-ip"},
        {"domain": "corp.example", "username": "u", "password": "p", "methods": ["Bogus"]},
        {"domain": "corp.example", "username": "u", "password": "p", "extra": "x"},  # extra field
        {"domain": "corp.example", "username": "u", "password": "p", "workers": 999},
        {"domain": "corp.example", "username": "u", "password": "p", "ldap_channel_binding": True},  # needs ldaps
        {"domain": "corp.example", "username": "u@corp.example", "use_ccache": True},  # ccache wants bare name
    ],
)
def test_invalid_requests_never_reach_argv(payload):
    with pytest.raises(ValidationError):
        SharphoundRequest.model_validate(payload)


def test_unsafe_domain_rejected_before_argv():
    # the FQDN validator stops shell metacharacters long before build_argv
    with pytest.raises(ValidationError):
        _req(domain="corp.example; id")


def _zip(*docs):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, obj in docs:
            z.writestr(name, json.dumps(obj))
    return buf.getvalue()


def _doc(kind, n):
    return {"meta": {"type": kind, "count": n}, "data": [{"ObjectIdentifier": f"S-{i}"} for i in range(n)]}


def test_collection_summary_counts_a_zip():
    content = _zip(
        ("20261207_users.json", _doc("users", 3)),
        ("20261207_computers.json", _doc("computers", 2)),
        ("20261207_domains.json", _doc("domains", 1)),
    )
    result = collection_summary(content, command="bloodhound-ce-python ...")
    assert result.counts == {"users": 3, "computers": 2, "domains": 1}
    assert result.total() == 6
    assert "20261207_users.json" in result.files


def test_collection_summary_reads_a_bare_json_file():
    result = collection_summary(json.dumps(_doc("groups", 5)).encode())
    assert result.counts == {"groups": 5}


def test_collection_summary_rejects_junk():
    for bad in [b"", b"not json", _zip(("readme.txt", {}))[:-10]]:
        with pytest.raises(CollectionParseError):
            collection_summary(bad)
    # a valid zip with no SharpHound documents is rejected too
    with pytest.raises(CollectionParseError):
        collection_summary(_zip(("note.json", {"meta": {"type": "other"}, "data": []})))


def test_directory_ingests_what_the_collector_describes(tmp_path):
    # the zip the collector drops is exactly what directory.import_archive() reads
    from turboharness.directory import Directory
    from turboharness.evidence.log import EvidenceLog

    content = _zip(
        ("x_users.json", {"meta": {"type": "users"},
                          "data": [{"ObjectIdentifier": "S-1-5-21-1-1-1-1105",
                                    "Properties": {"name": "ALICE@CORP.EXAMPLE", "samaccountname": "alice"}}]}),
    )
    summary = collection_summary(content)
    assert summary.counts == {"users": 1}

    directory = Directory(tmp_path, EvidenceLog(tmp_path / "evidence.jsonl", "eng"))
    record = directory.import_archive(content, "x_bloodhound.zip", operator="op")
    assert record["counts"]["user"] == 1
