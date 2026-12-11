"""DCSync: the NTDS parser, and the acting path with the strictest hygiene in the set. One run is
the whole domain's NT hashes, so the leak test seeds distinctive fake hashes (incl. krbtgt) and
asserts NONE of them reach the evidence log, the plan, or the raw_dir artifact."""

from __future__ import annotations

from pathlib import Path

from turboharness.tools import dcsync

# importing the API registers the dcsync acting descriptor (via create_dcsync)
from turboharness.api import app as _app  # noqa: F401

from test_api import PASSPHRASE, client, sign_in
from test_mission import settle


# -- the tool module ---------------------------------------------------------------------------

DUMP = (
    "SMB 10.0.0.1 445 DC Dumping the NTDS, this could take a while...\n"
    "CORP.LOCAL\\Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n"
    "CORP.LOCAL\\krbtgt:502:aad3b435b51404eeaad3b435b51404ee:abcdef0123456789abcdef0123456789:::\n"
    "CORP.LOCAL\\DC01$:1000:aad3b435b51404eeaad3b435b51404ee:deadbeefdeadbeefdeadbeefdeadbeef:::\n"
    "CORP.LOCAL\\jdoe:1104:aad3b435b51404eeaad3b435b51404ee:11223344556677889900aabbccddeeff:::\n"
    "CORP.LOCAL\\krbtgt_history0:502:aad3b435b51404eeaad3b435b51404ee:00000000000000000000000000000000:::\n"
)


def test_parse_ntds_keeps_users_and_krbtgt_skips_machines():
    rows = dcsync.parse_ntds(DUMP)
    accounts = [r["account"] for r in rows]
    assert accounts == ["Administrator", "krbtgt", "jdoe"]  # DC01$ (machine) and *_history skipped
    krbtgt = next(r for r in rows if r["account"] == "krbtgt")
    assert krbtgt["nt_hash"] == "abcdef0123456789abcdef0123456789" and krbtgt["realm"] == "corp.local"


def test_parse_ntds_is_strict_about_the_hash_and_dedups():
    assert dcsync.parse_ntds("CORP\\bob:1:aad3b435b51404eeaad3b435b51404ee:tooShort:::\n") == []
    twice = "A\\x:1:" + "ee" * 16 + ":" + "ab" * 16 + ":::\n"
    assert len(dcsync.parse_ntds(twice + twice)) == 1


def test_argv_masks_secret_and_scopes_the_dump():
    req = dcsync.DcsyncRequest(domain="corp.example", username="Administrator",
                               domain_controller="10.0.0.1", password="DAp@ss!", just_user="krbtgt")
    argv = dcsync.build_argv(req)
    assert argv[-4:] == ["--ntds", "drsuapi", "--user", "krbtgt"]
    assert "DAp@ss!" not in dcsync.render_command(req) and "********" in dcsync.render_command(req)
    enabled = dcsync.DcsyncRequest(domain="corp.example", username="a", domain_controller="10.0.0.1",
                                   nt_hash="a" * 32, enabled_only=True)
    assert dcsync.build_argv(enabled)[-1] == "--enabled"


# -- the acting path end to end ----------------------------------------------------------------

def _add_login(c, value="DA-P@ssw0rd!") -> str:
    return c.post("/api/loot", json={"kind": "password", "value": value, "account": "Administrator",
                                     "realm": "corp.example"}, headers={"X-Operator-Token": c.token}).json()["id"]


def test_dcsync_is_intrusive_and_stores_every_hash(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    h = {"X-Operator-Token": c.token}
    c.harness.loot.unlock(PASSPHRASE)
    cid = _add_login(c)

    created = c.post("/api/dcsync", json={"domain_controller_ip": "10.213.77.10", "domain": "corp.example",
                                          "username": "Administrator", "credential_id": cid}, headers=h)
    assert created.status_code == 200, created.text
    plan = created.json()
    assert plan["kind"] == "dcsync" and plan["action_class"] == "intrusive"
    assert plan["targets"] == ["10.213.77.10/32"] and plan["status"] == "pending_approval"

    c.post(f"/api/plans/{plan['id']}/approve", headers=h)
    settle(c, plan["id"])
    done = c.get(f"/api/plans/{plan['id']}").json()
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    result = done["steps"][0]["result"]
    assert result == {"accounts": 3, "krbtgt": True, "names": ["Administrator", "krbtgt", "svc_sql"]}

    # every account's NT hash is in the depot, krbtgt included, classified nt
    krb = [i for i in c.harness.loot.items.values() if i.account.lower() == "krbtgt"]
    assert len(krb) == 1 and krb[0].kind.value == "hash" and krb[0].hash_type == "nt"
    assert c.harness.loot.reveal([krb[0].id], "test")[0]["value"] == "deadbeefdeadbeefdeadbeefdeadbeef"


def test_dcsync_leaks_no_hash_anywhere(settings, runner):
    """The blast-radius test: a bug that leaks one hash leaks all of them at once."""
    c = client(settings, runner)
    sign_in(c)
    h = {"X-Operator-Token": c.token}
    c.harness.loot.unlock(PASSPHRASE)
    cid = _add_login(c, value="DA-Secret-2026")
    plan = c.post("/api/dcsync", json={"domain_controller_ip": "10.213.77.10", "domain": "corp.example",
                                       "username": "Administrator", "credential_id": cid}, headers=h).json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=h)
    settle(c, plan["id"])

    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    # the three seeded NT hashes (incl. krbtgt's) must appear in NONE of evidence, state, or disk
    seeded = ["a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", "deadbeefdeadbeefdeadbeefdeadbeef",
              "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0"]
    for hashval in seeded:
        assert hashval not in evidence and hashval not in state
    # the privileged login is not leaked either
    assert "DA-Secret-2026" not in evidence and "DA-Secret-2026" not in state
    # the raw_dir artifact holds account NAMES, never the hashes
    artifacts = list(Path(c.harness.dir).rglob("dcsync.txt"))
    assert artifacts, "expected the dcsync raw artifact"
    body = artifacts[0].read_text(encoding="utf-8")
    assert "krbtgt" in body  # the name is recorded
    for hashval in seeded:
        assert hashval not in body  # no hash is ever written to disk outside the depot
    # but the account name IS recorded as metadata
    assert "krbtgt" in evidence or "krbtgt" in state
