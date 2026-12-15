import io
import json
import time
import zipfile

import pytest

from turboharness.depot import Depot, DepotError
from turboharness.loot_parsers import detect, identify_hash, parse
from turboharness.service import Harness

from test_api import PASSPHRASE, call, client, mcp_session, rpc, sign_in

NT_PASSWORD = "8846f7eaee8fb117ad06bdd830b7586c"  # NT hash of "password"
NT_OTHER = "64f12cddaa88057e06a81b54e73b949b"
EMPTY_LM = "aad3b435b51404eeaad3b435b51404ee"
EMPTY_NT = "31d6cfe0d16ae931b73c59d7e0c089c0"
AES = "4c1f" * 16
ESC = chr(27)

SECRETSDUMP = rf"""Impacket v0.12.0 - Copyright Fortra, LLC and its affiliated companies

[*] Target system bootKey: 0x8a3b1c2d4e5f60718293a4b5c6d7e8f9
[*] Dumping local SAM hashes (uid:rid:lmhash:nthash)
Administrator:500:{EMPTY_LM}:{NT_PASSWORD}:::
Guest:501:{EMPTY_LM}:{EMPTY_NT}:::
[*] Dumping cached domain logon information (domain/username:hash)
CORP.LOCAL/alice:$DCC2$10240#alice#e4e938d12fe5974dc42a90120bd9c90f: (2026-11-30 09:12:11)
[*] Dumping LSA Secrets
[*] $MACHINE.ACC
CORP\WS01$:aes256-cts-hmac-sha1-96:{AES}
CORP\WS01$:plain_password_hex:6a004b00
CORP\WS01$:{EMPTY_LM}:0f0e0d0c0b0a09080706050403020100:::
[*] DPAPI_SYSTEM
dpapi_machinekey:0x{"12" * 20}
[*] NL$KM
 0000   E4 F1 3C 5A 11 22 33 44  55 66 77 88 99 AA BB CC   ..<Z."3DUfw.....
NL$KM:{"e4f1" * 16}
[*] _SC_MSSQLSERVER
CORP\svc_sql:Sup3r:Secret!
[*] DefaultPassword
(Unknown User):Welcome1
[*] Dumping Domain Credentials (domain\uid:rid:lmhash:nthash)
[*] Using the DRSUAPI method to get NTDS.DIT secrets
corp.local\bob:1104:{EMPTY_LM}:{NT_PASSWORD}:::
corp.local\bob_history0:1104:{EMPTY_LM}:{NT_OTHER}:::
DC01$:1000:{EMPTY_LM}:aaaabbbbccccddddeeeeffff00001111:::
krbtgt:502:{EMPTY_LM}:19fd0a1b2c3d4e5f60718293a4b5c6d7::: (status=Disabled)
[*] Kerberos keys grabbed
corp.local\bob:aes256-cts-hmac-sha1-96:{AES}
[*] Cleaning up...
"""

NETEXEC = rf"""SMB         10.213.77.10    445    DC01             [*] Windows Server 2022 Build 20348 x64 (name:DC01) (domain:corp.local) (signing:True)
SMB         10.213.77.10    445    DC01             [+] corp.local\alice:Summer2026! (Pwn3d!)
SMB         10.213.77.11    445    WS01             [+] corp.local\alice:Summer2026!
SMB         10.213.77.11    445    WS01             [-] corp.local\bob:wrong STATUS_LOGON_FAILURE
SMB         10.213.77.12    445    WS02             [+] corp.local\carol:{EMPTY_LM}:{NT_PASSWORD} (Pwn3d!)
SMB         10.213.77.12    445    WS02             [+] corp.local\nobody:x (Guest)
SMB         10.213.77.12    445    WS02             [+] corp.local\:
SMB         10.213.77.10    445    DC01             [+] Dumping the NTDS, this could take a while so go grab a redbull...
SMB         10.213.77.10    445    DC01             Administrator:500:{EMPTY_LM}:{NT_PASSWORD}:::
SMB         10.213.77.10    445    DC01             [+] Dumped 1 NTDS hashes to /root/.nxc/logs/DC01.ntds of which 1 were added to the database
LDAP        10.213.77.10    389    DC01             $krb5tgs$23$*svc_web$CORP.LOCAL$corp.local/svc_web*$aabbccdd$eeff0011
{ESC}[1;32mSSH{ESC}[0m         10.213.77.20    22     10.213.77.20     [+] root:toor (Pwn3d!) Linux - Shell access!
"""

SNAFFLER = r"""[CORP\alice@WS01] 2026-12-01 10:00:00Z [Share] {Green}<\\FS01\IT>(R) IT share
[CORP\alice@WS01] 2026-12-01 10:00:05Z [File] {Red}<KeepConfigRegexRed|R|connectionstring.{1,200}passw|1.2kB|2026-01-15 08:30:00Z>(\\FS01\IT\web (old)\web.config) <add connectionString="Server=sql01;User Id=sa;Password=Hunter2|x>;" />
[CORP\alice@WS01] 2026-12-01 10:00:06Z [Info] nothing to see
"""
SNAFFLER_TSV = "\t".join(
    [r"[CORP\alice@WS01]", "2026-12-01 10:00:05Z", "[File]", "Red", "KeepPassOrKeyInCode", "R", "", "", "passw",
     "1234", "2026-01-15 08:30:00Z", r"\\FS02\dev\deploy.ps1", "", r'$password = "Winter2026"\n# end']
)

CERTIPY = f"""Certipy v4.8.2 - by Oliver Lyak (ly4k)

[*] Using principal: administrator@corp.local
[*] Trying to get TGT...
[*] Saved credential cache to 'administrator.ccache'
[*] Got hash for 'administrator@corp.local': {EMPTY_LM}:fc525c9683e8fe067095ba2ddc971889
"""

HASHES = """alice::CORP:1122334455667788:0123456789abcdef0123456789abcdef:0101000000000000aabb
$krb5asrep$23$dave@CORP.LOCAL:aabbccdd$eeff00112233
root:$6$salt$hashhashhash:19000:0:99999:7:::
0123456789ABCDEF0123456789abcdef
not a hash at all
"""


def by(records, **want):
    return [r for r in records if all(getattr(r, k) == v for k, v in want.items())]


def test_secretsdump_parser():
    assert detect(SECRETSDUMP) == "secretsdump"
    used, records = parse("auto", SECRETSDUMP)
    assert used == "secretsdump"
    nt = by(records, kind="hash", hash_type="nt")
    assert {(r.realm, r.account) for r in nt} == {
        ("", "Administrator"), ("", "Guest"), ("CORP", "WS01$"), ("corp.local", "bob"),
        ("corp.local", "bob_history0"), ("", "DC01$"), ("", "krbtgt"),
    }
    assert by(nt, account="Guest")[0].tags == ["blank"]
    assert by(nt, account="bob_history0")[0].tags == ["history"]
    assert "machine" in by(nt, account="DC01$")[0].tags and "disabled" in by(nt, account="krbtgt")[0].tags
    assert by(nt, account="bob")[0].meta == {"rid": "1104", "dump": "ntds"}
    assert not by(records, hash_type="lm")  # the empty LM hash is not a hash worth keeping
    dcc2 = by(records, hash_type="dcc2")[0]
    assert (dcc2.account, dcc2.realm, dcc2.value) == ("alice", "CORP.LOCAL", "$DCC2$10240#alice#e4e938d12fe5974dc42a90120bd9c90f")
    passwords = {(r.account, r.value, r.label) for r in by(records, kind="password")}
    assert passwords == {
        ("svc_sql", "Sup3r:Secret!", "LSA secret _SC_MSSQLSERVER"),
        ("", "Welcome1", "LSA secret DefaultPassword"),
        ("WS01$", "6a004b00", "machine account password, hex of UTF-16LE"),
    }
    keys = by(records, kind="key")
    assert {(k.account, k.hash_type or k.label) for k in keys} == {
        ("WS01$", "aes256-cts-hmac-sha1-96"), ("bob", "aes256-cts-hmac-sha1-96"), ("", "dpapi"), ("", "NL$KM"),
    }
    assert all(r.line > 0 for r in records)


def test_netexec_parser():
    used, records = parse("auto", NETEXEC)
    assert used == "netexec"
    alice = by(records, account="alice")
    assert [(r.kind, r.value, r.valid, r.works_on[0]["asset"], r.works_on[0]["privilege"]) for r in alice] == [
        ("password", "Summer2026!", True, "10.213.77.10", "admin"),
        ("password", "Summer2026!", True, "10.213.77.11", "user"),
    ]
    carol = by(records, account="carol")[0]
    assert (carol.kind, carol.hash_type, carol.value, carol.works_on[0]["service"]) == ("hash", "nt", NT_PASSWORD, "smb")
    # a failed logon, a Guest session and a null session are not credentials
    assert not by(records, account="bob") and not by(records, account="nobody") and not by(records, account="")
    dumped = by(records, account="Administrator")[0]
    assert dumped.found_on == ["10.213.77.10"] and dumped.meta["dump"] == "ntds"
    roast = by(records, hash_type="krb5tgs_rc4")[0]
    assert (roast.account, roast.realm, roast.found_on) == ("svc_web", "CORP.LOCAL", ["10.213.77.10"])
    root = by(records, account="root")[0]
    assert (root.value, root.works_on) == ("toor", [{"asset": "10.213.77.20", "service": "ssh", "privilege": "admin"}])
    assert len(records) == 6


def test_snaffler_certipy_and_hash_lists():
    used, records = parse("auto", SNAFFLER)
    assert used == "snaffler" and [r.kind for r in records] == ["share", "file"]
    share, hit = records
    assert (share.label, share.found_on, share.meta["access"], share.meta["comment"]) == (r"\\FS01\IT", ["FS01"], "R", "IT share")
    assert hit.label == r"\\FS01\IT\web (old)\web.config" and hit.found_on == ["FS01"]
    assert hit.value.endswith('Password=Hunter2|x>;" />') and hit.tags == ["red"]
    assert hit.meta["rule"] == "KeepConfigRegexRed" and hit.meta["size"] == "1.2kB"

    tsv = parse("snaffler", SNAFFLER_TSV)[1][0]
    assert (tsv.label, tsv.meta["rule"], tsv.meta["access"]) == (r"\\FS02\dev\deploy.ps1", "KeepPassOrKeyInCode", "R")
    assert tsv.value == '$password = "Winter2026"\n# end'
    as_json = json.dumps({"entries": [{"level": "Warn", "message": line} for line in SNAFFLER.splitlines()]})
    assert [r.label for r in parse("auto", as_json)[1]] == [share.label, hit.label]

    used, records = parse("auto", CERTIPY)
    assert used == "certipy" and [(r.kind, r.account, r.realm) for r in records] == [
        ("ticket", "administrator", "corp.local"), ("hash", "administrator", "corp.local"),
    ]
    assert records[1].value == "fc525c9683e8fe067095ba2ddc971889"

    used, records = parse("auto", HASHES)
    assert used == "hashes"
    assert [(r.hash_type, r.account, r.realm) for r in records] == [
        ("netntlmv2", "alice", "CORP"), ("krb5asrep_rc4", "dave", "CORP.LOCAL"), ("sha512crypt", "root", ""), ("nt", "", ""),
    ]
    assert records[2].value == "$6$salt$hashhashhash"
    assert identify_hash("$krb5tgs$18$*u$R$spn*$aa$bb")[0] == "krb5tgs_aes256"
    with pytest.raises(ValueError):
        parse("mimikatz", "x")


def depot(settings, runner, unlock=True) -> Harness:
    h = Harness(settings, runner=runner)
    if unlock:
        assert h.loot.unlock(PASSPHRASE)
    return h


def test_values_are_sealed_and_survive_a_restart(settings, runner):
    h = Harness(settings, runner=runner)
    assert h.loot.locked and "first time" in h.loot.lock_reason
    with pytest.raises(DepotError, match="locked"):
        h.loot.import_text("auto", SECRETSDUMP, "ws01.txt", "10.213.77.11", "operator")
    assert h.loot.unlock(PASSPHRASE)
    done = h.loot.import_text("auto", SECRETSDUMP, "ws01.txt", "10.213.77.11", "operator")
    assert done["parser"] == "secretsdump" and done["added"] == done["records"] == 15 and done["merged"] == 0

    # nothing secret is readable on disk: not in the depot file, the kept import or the evidence log
    on_disk = b"".join(p.read_bytes() for p in h.dir.rglob("*") if p.is_file())
    for secret in (NT_PASSWORD, "Sup3r:Secret!", "Welcome1", AES, "e4e938d12fe5974dc42a90120bd9c90f"):
        assert secret.encode() not in on_disk
    assert b"svc_sql" in on_disk  # account names are metadata, kept in the clear
    assert (h.loot.imports_dir / f"{done['id']}.enc").is_file()

    # a restart locks it; the wrong passphrase does not open it; the right one does
    again = Harness(settings, runner=runner)
    assert again.loot.locked and len(again.loot.items) == 15 and "restarted" in again.loot.lock_reason
    listed = again.loot.listing(q="svc_sql")["items"]
    assert len(listed) == 1 and "sealed" not in listed[0] and "value" not in listed[0]
    with pytest.raises(DepotError, match="locked"):
        again.loot.reveal([listed[0]["id"]], "brain")
    assert not again.loot.unlock("some other passphrase") and "different operator passphrase" in again.loot.lock_reason
    assert again.loot.unlock(PASSPHRASE)
    seen = again.loot.reveal([listed[0]["id"]], "brain")[0]
    assert seen["value"] == "Sup3r:Secret!" and seen["found_on"] == ["10.213.77.11"]
    assert seen["sources"][0]["file"] == "ws01.txt" and seen["sources"][0]["line"] == 20
    reads = [r for r in again.evidence.read() if r["kind"] == "loot_read"]
    assert reads[-1]["operator"] == "brain" and reads[-1]["payload"] == {"items": [listed[0]["id"]]}
    assert again.evidence.verify() == (True, None)


def test_repeats_merge_and_shared_secrets_show(settings, runner):
    h = depot(settings, runner)
    h.loot.import_text("secretsdump", SECRETSDUMP, "ws01.txt", "10.213.77.11", "operator")
    second = h.loot.import_text("auto", NETEXEC, "nxc.log", "", "operator")
    # Administrator's hash was already known: merged, now seen on a second host
    assert second["records"] == 6 and second["merged"] == 2 and second["added"] == 4
    admin = h.loot.listing(q="administrator")["items"][0]
    assert admin["found_on"] == ["10.213.77.11", "10.213.77.10"] and admin["sightings"] == 2
    assert [s["tool"] for s in admin["sources"]] == ["secretsdump", "netexec"]
    assert admin["shared_by"] == 3  # Administrator, bob and carol hold the same NT hash

    alice = [i for i in h.loot.listing(kind="password", q="alice")["items"]][0]
    assert alice["status"] == "valid" and alice["sightings"] == 2
    assert {(w["asset"], w["privilege"]) for w in alice["works_on"]} == {("10.213.77.10", "admin"), ("10.213.77.11", "user")}
    assert [i["account"] for i in h.loot.listing(host="10.213.77.20")["items"]] == ["root"]

    summary = h.loot.summary()
    nt = next(row for row in summary["hashes"] if row["type"] == "nt")
    assert (nt["hashcat_mode"], nt["total"], nt["blank"], nt["machine"], nt["to_crack"]) == (1000, 8, 1, 2, 5)
    assert summary["kinds"]["password"] == 5 and summary["valid"] == 3 and not summary["locked"]

    # the operator's own notes
    updated = h.loot.update(alice["id"], "operator", status="expired", note="rotated", tags=["DA", "da"],
                            works_on={"asset": "10.213.77.12", "service": "RDP", "privilege": "user"})
    assert updated["status"] == "expired" and updated["tags"] == ["da"] and len(updated["works_on"]) == 3
    h.loot.delete(alice["id"], "operator")
    assert not h.loot.listing(kind="password", q="alice")["items"]
    with pytest.raises(DepotError):
        h.loot.delete(alice["id"], "operator")


def test_hashes_go_out_grouped_and_come_back_cracked(settings, runner):
    h = depot(settings, runner)
    with pytest.raises(DepotError, match="no uncracked hashes"):
        h.loot.export_hashes("operator")
    h.loot.import_text("secretsdump", SECRETSDUMP, "ws01.txt", "10.213.77.11", "operator")
    h.loot.import_text("netexec", NETEXEC, "nxc.log", "", "operator")
    h.loot.import_text("hashes", HASHES, "responder.txt", "", "operator")

    archive, summary = h.loot.export_hashes("operator")
    files = {n: zipfile.ZipFile(io.BytesIO(archive)).read(n).decode() for n in zipfile.ZipFile(io.BytesIO(archive)).namelist()}
    assert set(files) == {
        "hashcat-1000-nt.txt", "hashcat-2100-dcc2.txt", "hashcat-13100-krb5tgs_rc4.txt", "hashcat-5600-netntlmv2.txt",
        "hashcat-18200-krb5asrep_rc4.txt", "hashcat-1800-sha512crypt.txt", "index.csv", "README.txt",
    }
    nt = files["hashcat-1000-nt.txt"].split()
    # one line per distinct hash; blank and machine-account hashes stay home
    assert nt.count(NT_PASSWORD) == 1 and NT_OTHER in nt and EMPTY_NT not in nt and len(nt) == 4
    assert "aaaabbbbccccddddeeeeffff00001111" not in nt
    assert "hashcat -m 13100 hashcat-13100-krb5tgs_rc4.txt" in files["README.txt"]
    assert "carol" in files["index.csv"] and NT_PASSWORD not in files["index.csv"]
    assert summary["files"]["hashcat-1000-nt.txt"] == 4
    assert len(zipfile.ZipFile(io.BytesIO(h.loot.export_hashes("operator", include_machine=True)[0]))
               .read("hashcat-1000-nt.txt").split()) == 6

    potfile = "\n".join([
        f"{NT_PASSWORD}:password",
        f"{NT_OTHER.upper()}:$HEX[50c3a47373776f7264]",
        "ALICE::CORP:1122334455667788:0123456789abcdef0123456789abcdef:0101000000000000aabb:Tr1cky:pass",
        "svc_web:$krb5tgs$23$*svc_web$CORP.LOCAL$corp.local/svc_web*$aabbccdd$eeff0011:Web2026",
        "ffffffffffffffffffffffffffffffff:not ours",
    ])
    result = h.loot.import_cracked(potfile, "hashcat.potfile", "operator")
    assert result["lines"] == 5 and result["matched"] == 4 and result["not_in_depot"] == 1
    assert result["hashes_cracked"] == 6 and result["passwords"] == 6  # the shared hash covers three accounts

    cracked = {(i["account"], i["id"]) for i in h.loot.listing(kind="password", q="cracked")["items"]}
    assert {a for a, _ in cracked} == {"Administrator", "bob", "carol", "bob_history0", "alice", "svc_web"}
    values = {i["account"]: i["value"] for i in h.loot.reveal([i for _, i in cracked], "operator")}
    assert values == {"Administrator": "password", "bob": "password", "carol": "password",
                      "bob_history0": "Pässword", "alice": "Tr1cky:pass", "svc_web": "Web2026"}
    # carol's NT hash was shown to work on WS02 as admin, so her password does too
    carol = next(i for i in h.loot.listing(kind="password", q="carol")["items"])
    assert carol["status"] == "valid" and carol["label"] == "cracked from nt hash"
    assert [(w["asset"], w["privilege"]) for w in carol["works_on"]] == [("10.213.77.12", "admin")]
    bob_hash = next(i for i in h.loot.listing(kind="hash", q="bob")["items"] if i["account"] == "bob")
    bob_plain = next(i for a, i in cracked if a == "bob")
    assert bob_hash["cracked"] and bob_hash["cracked_as"] == bob_plain

    # cracked hashes leave the next export; a second import of the same file changes nothing
    left = zipfile.ZipFile(io.BytesIO(h.loot.export_hashes("operator")[0])).read("hashcat-1000-nt.txt").split()
    assert len(left) == 2 and NT_PASSWORD.encode() not in left
    assert h.loot.import_cracked(potfile, "hashcat.potfile", "operator")["hashes_cracked"] == 0
    kinds = [r["kind"] for r in h.evidence.read()]
    assert kinds.count("hashes_exported") == 3 and kinds.count("hashes_cracked") == 2
    assert "Web2026" not in json.dumps([r["payload"] for r in h.evidence.read() if r["kind"].startswith("hashes")])


def test_wipe_and_manual_entries(settings, runner):
    h = depot(settings, runner)
    item = h.loot.add_manual("hash", "$krb5asrep$23$eve@CORP.LOCAL:aa$bb", found_on="10.213.77.10", note="from Rubeus")
    assert (item["hash_type"], item["hashcat_mode"], item["account"], item["realm"]) == ("krb5asrep_rc4", 18200, "eve", "CORP.LOCAL")
    token = h.loot.add_manual("token", "ghp_exampleexampleexample", label="GitHub token in build script")
    assert token["kind"] == "token" and token["hash_type"] == ""
    for bad in (dict(kind="password", value=""), dict(kind="nonsense", value="x"), dict(kind="hash", value="x", hash_type="rot13")):
        with pytest.raises(DepotError):
            h.loot.add_manual(**bad)
    h.loot.wipe("operator")
    assert h.loot.locked and not h.loot.items and not h.loot.path.exists() and not h.loot.key_path.exists()
    assert h.loot.unlock("a brand new passphrase") and h.loot.summary()["total"] == 0


def test_api_and_assistant_surface(settings, runner):
    with client(settings, runner) as c:
        body = {"text": SECRETSDUMP, "filename": "ws01.txt", "found_on": "10.213.77.11"}
        # every write, and every value, needs the operator session
        for path, payload in (
            ("/api/loot/import", body), ("/api/loot", {"kind": "password", "value": "x"}),
            ("/api/loot/reveal", {"ids": ["x"]}), ("/api/loot/hashes/export", {}),
            ("/api/loot/hashes/cracked", {"text": "x"}), ("/api/loot/wipe", {"passphrase": "x"}),
            ("/api/loot/x/update", {}), ("/api/loot/x/delete", {}),
        ):
            assert c.post(path, json=payload).status_code == 401, path
        assert c.get("/api/loot").status_code == 401
        assert c.harness.loot.summary()["locked"]

        sign_in(c)  # signing in is what unlocks the depot
        op = {"X-Operator-Token": c.token}
        assert not c.get("/api/loot").json()["summary"]["locked"]
        assert c.post("/api/loot/import", json=body, headers=op).json()["added"] == 15
        assert c.post("/api/loot/import", json={"text": "hello world"}, headers=op).status_code == 422
        assert c.post("/api/loot/import", json={"text": NETEXEC}, headers=op).json()["parser"] == "netexec"

        listing = c.get("/api/loot", params={"kind": "password", "q": "svc_sql"}).json()
        assert listing["matching"] == 1 and "value" not in listing["items"][0]
        loot_id = listing["items"][0]["id"]
        shown = c.post("/api/loot/reveal", json={"ids": [loot_id]}, headers=op).json()
        assert shown[0]["value"] == "Sup3r:Secret!"
        assert c.post("/api/loot/reveal", json={"ids": ["loot-nope"]}, headers=op).status_code == 404
        assert c.post(f"/api/loot/{loot_id}/update", json={"status": "valid"}, headers=op).json()["status"] == "valid"

        exported = c.post("/api/loot/hashes/export", json={}, headers=op)
        assert exported.headers["content-type"] == "application/zip"
        assert "hashcat-1000-nt.txt" in zipfile.ZipFile(io.BytesIO(exported.content)).namelist()
        cracked = c.post("/api/loot/hashes/cracked", json={"text": f"{NT_PASSWORD}:password"}, headers=op).json()
        assert cracked["hashes_cracked"] == 3

        # the host view and the graph know about loot
        plan = c.post("/api/plans", json={"targets": ["10.213.77.0/24"]}, headers=op).json()
        c.post(f"/api/plans/{plan['id']}/approve", headers=op)
        for _ in range(200):
            if c.get(f"/api/plans/{plan['id']}").json()["status"] == "done":
                break
            time.sleep(0.02)
        detail = c.get("/api/hosts/10.213.77.10").json()["loot"]
        assert detail["found_here_total"] == 3 and {i["account"] for i in detail["works_here"]} == {"alice"}
        node = next(n for n in c.get("/api/graph").json()["nodes"] if n["id"] == "host:10.213.77.10")
        assert node["loot"] == 4

        # the assistant can list, read values, and file only what a tool really returned -- and it
        # can ask for a crack plan (a credential attack, gated like the others), not touch the
        # depot's own imports, exports and deletes
        session = mcp_session(c)
        tools, _ = rpc(c, "tools/list", session=session, id_=2)
        names = {t["name"] for t in tools["result"]["tools"]}
        assert {"loot_list", "loot_get", "loot_add_from_evidence", "crack"} <= names
        assert not any(w in n for n in names for w in ("import", "export", "wipe", "delete", "update"))
        listed = call(c, session, "loot_list", {"kind": "password", "search": "svc_sql"})
        assert listed["summary"]["total"] > 15 and "value" not in listed["items"][0]
        assert listed["items"][0]["account"].startswith("<<data:") and listed["items"][0]["loot_id"] == loot_id
        # a long list is read in pages: each call says where the next page starts (None: this was the last)
        page = call(c, session, "loot_list", {"limit": 5})
        assert len(page["items"]) == 5 and page["offset"] == 0 and page["next_offset"] == 5
        seen = {i["loot_id"] for i in page["items"]}
        while page["next_offset"] is not None:
            page = call(c, session, "loot_list", {"limit": 5, "offset": page["next_offset"]})
            assert not seen & {i["loot_id"] for i in page["items"]}  # no item twice
            seen |= {i["loot_id"] for i in page["items"]}
        assert len(seen) == page["matching"] > 15 and page["next_offset"] is None
        got = call(c, session, "loot_get", {"loot_ids": [loot_id]})["items"][0]
        assert "Sup3r:Secret!" in got["value"] and got["value"].startswith("<<data:")
        assert call(c, session, "loot_get", {"loot_ids": ["loot-nope"]})["error"].startswith("unknown loot item")
        told = call(c, session, "host_details", {"address": "10.213.77.10"})
        assert told["loot"]["found_here_total"] == 3 and "value" not in told["loot"]["found_here"][0]

        steps = c.get(f"/api/plans/{plan['id']}").json()["steps"]
        last = steps[-1]["id"]
        made_up = call(c, session, "loot_add_from_evidence",
                       {"kind": "password", "value": "hunter2hunter2", "plan_id": plan["id"], "step_id": last})
        assert "not found verbatim" in made_up["error"]
        real = call(c, session, "loot_add_from_evidence",
                    {"kind": "other", "value": 'product="nginx" version="1.27.3"', "plan_id": plan["id"], "step_id": last})
        assert real["evidence_verified"] is True
        origin = c.post("/api/loot/reveal", json={"ids": [real["loot_id"]]}, headers=op).json()[0]["sources"][0]
        assert origin["origin"] == f"{plan['id']}/{last}" and origin["by"] == "brain"

        who = [(r["kind"], r["operator"]) for r in c.harness.evidence.read() if r["kind"].startswith(("loot_", "hashes_"))]
        assert ("loot_read", "brain") in who and ("loot_read", "operator") in who and ("loot_imported", "operator") in who

        # wiping needs the passphrase again, and leaves a fresh, unlocked depot
        assert c.post("/api/loot/wipe", json={"passphrase": "not the passphrase"}, headers=op).status_code == 401
        wiped = c.post("/api/loot/wipe", json={"passphrase": PASSPHRASE}, headers=op).json()
        assert wiped["total"] == 0 and not wiped["locked"]
