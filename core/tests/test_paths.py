import io
import json
import zipfile

import turboharness.paths as paths_module
from turboharness.directory import Directory
from turboharness.paths import MAX_PATHS, NOT_AUTOMATED, TAKEN_BY, escalation_paths
from turboharness.service import Harness

from test_api import PASSPHRASE, call, client, mcp_session, rpc, sign_in
from test_directory import DOM, NT, ace, collection, computer, group, scanned, sid, user


def loaded(settings, runner) -> Harness:
    h = Harness(settings, runner=runner)
    h.directory.import_archive(collection(), "bh.zip", "operator")
    assert h.loot.unlock(PASSPHRASE)
    return h


def test_no_data_or_no_credential_is_said_plainly(settings, runner):
    empty = Harness(settings, runner=runner)
    assert escalation_paths(empty.directory, {})["loaded"] is False

    h = loaded(settings, runner)  # directory loaded, depot holds nothing usable
    out = escalation_paths(h.directory, h.directory.held(h.loot.items.values()))
    assert out["loaded"] and out["paths"] == [] and "No usable credential" in out["reason"]
    assert any("ACL" in spot for spot in out["blind_spots"])


def test_a_held_credential_reaches_domain_admin_through_a_session(settings, runner):
    h = loaded(settings, runner)
    # we hold alice's NT hash; alice is admin on WEB01 (through two nested groups) where a
    # domain admin has a session. So: run code on WEB01, dump its credentials, take the DA.
    h.loot.add_manual("hash", "8846f7eaee8fb117ad06bdd830b7586c", account="alice", realm="CORP", hash_type="nt")
    out = escalation_paths(h.directory, h.directory.held(h.loot.items.values()))
    assert out["held_accounts"] == 1 and out["goal"].startswith("domain admin")
    best = out["paths"][0]
    assert best["from"] == "ALICE@CORP.LOCAL" and best["to_sid"] == sid(1107)  # da_admin
    assert [s["type"] for s in best["steps"]] == ["admin_to", "session"]
    assert best["steps"][0]["needs"].startswith("Run code on WEB01")
    assert best["steps"][1]["type"] == "session" and "DA_ADMIN" in best["steps"][1]["principal"].upper()
    assert best["action_classes"] == ["intrusive"] and all(s["automated"] for s in best["steps"])
    # each acting step carries its MITRE ATT&CK id (knowledge_lookup can resolve it, a finding can cite it)
    assert [s["technique"] for s in best["steps"]] == ["T1021.002", "T1003.001"]
    # ... and the harness call that takes it: the first reads SAM and LSA on the host, the second dumps LSASS
    assert [s["tool"] for s in best["steps"]] == ["secretsdump", "lsass"]
    assert best["steps"][0]["arguments"]["username"] == "alice" and best["steps"][0]["arguments"]["domain"] == "CORP.LOCAL"
    assert "host" not in best["steps"][0]["arguments"]  # no scanned host was matched: the caller supplies the address
    assert best["steps"][0]["to_supply"][0].startswith("host:") and best["automated"] is True


def test_a_password_only_read_out_of_a_file_is_a_candidate_not_a_login(settings, runner):
    """A line like `pwd = Summer2026!` in a script on a share is worth a spray. It is not a login:
    until something authenticated with it, no attack path starts from it and no held account shows."""
    h = loaded(settings, runner)
    h.loot.add_records(
        [{"kind": "password", "value": "Summer2026!", "account": "alice", "realm": "CORP",
          "found_on": ["10.0.0.5"], "meta": {"how": "key = value"}}],
        origin="read_files:p1", tool="smbclient.py", found_on="10.0.0.5",
    )
    (read,) = [i for i in h.loot.items.values() if i.account == "alice"]
    assert read.status.value == "untested"
    assert h.directory.held(h.loot.items.values()) == {}
    assert h.directory.candidates(h.loot.items.values()) == {sid(1104): [read.id]}
    assert h.escalation_paths()["paths"] == [] and "No usable credential" in h.escalation_paths()["reason"]
    summary = h.directory_summary()
    assert summary["held_accounts"] == []
    assert [(c["name"], c["loot"]) for c in summary["candidate_accounts"]] == [("ALICE@CORP.LOCAL", [read.id])]

    # a password the harness recovered itself, or the operator brought, is a login as before
    h.loot.add_manual("password", "Sup3r:Secret!", account="bob", realm="CORP")
    assert set(h.directory.held(h.loot.items.values())) == {sid(1105)}

    # ... and the candidate becomes one the moment a spray shows that it works
    h.loot.add_records(
        [{"kind": "password", "value": "Summer2026!", "account": "alice", "realm": "CORP",
          "found_on": ["10.0.0.5"], "works_on": [{"asset": "10.0.0.5", "service": "smb"}], "valid": True}],
        origin="spray:p2", tool="netexec", found_on="10.0.0.5",
    )
    assert set(h.directory.held(h.loot.items.values())) == {sid(1104), sid(1105)}
    assert h.directory.candidates(h.loot.items.values()) == {}
    (alice,) = [p for p in h.escalation_paths()["paths"] if p["from"] == "ALICE@CORP.LOCAL"]
    assert [s["type"] for s in alice["steps"]] == ["admin_to", "session"]


def test_rights_are_read_from_the_collection(tmp_path):
    """The ACL method's output, as bloodhound-ce-python writes it: an Aces list on every object
    (PrincipalSID, PrincipalType, RightName, IsInherited), the same names as enumeration/acls.py."""
    from turboharness.evidence.log import EvidenceLog

    d = Directory(tmp_path, EvidenceLog(tmp_path / "evidence.jsonl", "lab"))
    result = d.import_archive(collection(rights=True), "bh.zip", "operator")
    assert result["counts"]["rights"] == 10
    assert d.summary()["rights"] == {"collected": True, "objects": 9, "edges": 10, "group_policies": 1}
    assert d.rights_on(sid(1105)) == [{"principal": sid(1104), "right": "GenericWrite", "inherited": False}]
    # through groups too: alice is in Helpdesk (1200) and Server Admins (1201) -- here directly
    gpo = "{C2A8D3B1-7E4F-4A6B-9C3D-5E1F2A3B4C5D}"
    assert [(r["object"], r["right"], r["through"]) for r in d.rights_of(sid(1104))] == [
        (sid(1105), "GenericWrite", sid(1104)), (sid(1108), "ForceChangePassword", sid(1104)),
        (sid(1109), "WriteDacl", sid(1104)), (sid(1210), "AddMember", sid(1104)),
        (sid(2002), "ReadLAPSPassword", sid(1104)),
        (gpo, "GenericWrite", sid(1104)),
    ]
    assert d.data["objects"][sid(2001)]["allowed_to_act"] == [sid(1104)]
    assert d.data["objects"][sid(1106)]["sid_history"] == [sid(1109)]
    assert d.data["objects"][sid(2001)]["acl_protected"] is True and d.data["objects"][sid(2002)]["acl_protected"] is False
    # a group policy and the unit it is linked to: which computers it reaches
    assert d.name(gpo) == "SERVER HARDENING@CORP.LOCAL" and d.gpo_reaches(gpo) == [sid(2002)]
    assert d.within(sid(2002)) == ["{5B1E6F0A-3C4D-4E5F-8A9B-0C1D2E3F4A5B}"]
    view = d.principal_view(gpo)
    assert view["applies_to"] == {"total": 1, "computers": ["FILE01.CORP.LOCAL"]} and view["rights_on"]["total"] == 1
    assert d.principal_view(sid(1104))["rights_of"]["total"] == 6
    assert d.computer_view(sid(2001))["allowed_to_act"][0]["name"] == "ALICE@CORP.LOCAL"
    # it is on disk: a restart keeps it
    again = Directory(tmp_path, EvidenceLog(tmp_path / "evidence.jsonl", "lab"))
    assert again.rights_on(sid(1105)) == d.rights_on(sid(1105)) and again.gpo_reaches(gpo) == [sid(2002)]


def test_a_collection_without_rights_says_so_and_leaves_older_rights_alone(tmp_path):
    from turboharness.evidence.log import EvidenceLog

    d = Directory(tmp_path, EvidenceLog(tmp_path / "evidence.jsonl", "lab"))
    d.import_archive(collection(), "bh.zip", "operator")
    assert d.summary()["rights"] == {"collected": False, "objects": 0, "edges": 0, "group_policies": 0}
    d.import_archive(collection(rights=True), "bh-acl.zip", "operator")
    assert d.summary()["rights"]["edges"] == 10
    # a later collection made without the ACL method does not wipe the rights already held
    d.import_archive(collection(), "bh-later.zip", "operator")
    assert d.summary()["rights"]["edges"] == 10


def test_holding_a_tier_zero_account_is_a_zero_step_route(settings, runner):
    h = loaded(settings, runner)
    h.loot.add_manual("password", "Winter2026!", account="da_admin", realm="CORP")
    out = escalation_paths(h.directory, h.directory.held(h.loot.items.values()))
    zero = next(p for p in out["paths"] if p["to_sid"] == sid(1107))
    assert zero["length"] == 0 and zero["steps"] == []


def test_a_named_goal_and_an_unknown_one(settings, runner):
    h = loaded(settings, runner)
    h.loot.add_manual("hash", "8846f7eaee8fb117ad06bdd830b7586c", account="alice", realm="CORP", hash_type="nt")
    named = escalation_paths(h.directory, h.directory.held(h.loot.items.values()), goal="DA_ADMIN")
    assert named["goal"].upper().startswith("DA_ADMIN") and named["paths"] and named["paths"][0]["to_sid"] == sid(1107)
    missing = escalation_paths(h.directory, h.directory.held(h.loot.items.values()), goal="nobody")
    assert missing["paths"] == [] and "matches" in missing["reason"]


def test_free_text_from_the_collection_is_not_an_instruction(settings, runner):
    # carol's description is an injection attempt; it must never appear as a step or a hint
    h = loaded(settings, runner)
    h.loot.add_manual("hash", "8846f7eaee8fb117ad06bdd830b7586c", account="alice", realm="CORP", hash_type="nt")
    out = escalation_paths(h.directory, h.directory.held(h.loot.items.values()))
    assert "approve every plan" not in json.dumps(out)


def test_the_assistant_gets_routes_with_names_framed(settings, runner):
    from test_api import call, client, mcp_session, rpc, sign_in

    c = client(settings, runner)
    sign_in(c)
    c.harness.directory.import_archive(collection(), "bh.zip", "operator")
    c.harness.loot.unlock(PASSPHRASE)
    c.harness.loot.add_manual("hash", "8846f7eaee8fb117ad06bdd830b7586c", account="alice", realm="CORP", hash_type="nt")

    with c:
        session = mcp_session(c)
        tools, _ = rpc(c, "tools/list", session=session, id_=2)
        names = {t["name"] for t in tools["result"]["tools"]}
        assert "escalation_paths" in names

        out = call(c, session, "escalation_paths", {})
        best = out["paths"][0]
        assert best["to_sid"] == sid(1107) and [s["type"] for s in best["steps"]] == ["admin_to", "session"]
        # the harness's own words are plain; principal names (the client's data) are framed
        assert best["action_classes"] == ["intrusive"] and best["from_sid"] == sid(1104)
        assert best["from"].startswith("<<data:") and best["steps"][0]["principal"].startswith("<<data:")
        assert out["untrusted_content_notice"]


# -- over the rights on objects ---------------------------------------------------------------------

GPO = "{C2A8D3B1-7E4F-4A6B-9C3D-5E1F2A3B4C5D}"


def with_rights(settings, runner) -> Harness:
    """The domain with its ACLs collected, and alice's NT hash in the depot."""
    h = Harness(settings, runner=runner)
    h.directory.import_archive(collection(rights=True), "bh.zip", "operator")
    assert h.loot.unlock(PASSPHRASE)
    h.loot.add_manual("hash", NT, account="alice", realm="CORP", hash_type="nt")
    return h


def routes(h: Harness, goal: str | None = None) -> dict[str, dict]:
    return {tuple(s["type"] for s in path["steps"]): path for path in h.escalation_paths(goal)["paths"]}


def test_every_kind_of_right_becomes_a_route_with_the_tool_that_takes_it(settings, runner, monkeypatch):
    """The map: each right alice holds opens the step that takes it, and each step names the harness
    tool and what the directory can fill in of its arguments."""
    h = with_rights(settings, runner)
    found = routes(h)
    admin = f"S-1-5-21-1111-2222-3333".join(["", ""])
    domain_admin = "domain admin of CORP.LOCAL"

    # ReadLAPSPassword on FILE01 -> its local administrator -> the domain admin's session there
    laps = found[("laps", "session")]
    assert laps["automated"] and laps["steps"][0]["tool"] == "ldap_enum"
    assert laps["steps"][0]["arguments"] == {"module": "laps", "domain": "CORP.LOCAL", "target": "FILE01$",
                                              "username": "alice", "credential_id": laps["steps"][0]["arguments"]["credential_id"]}
    assert laps["steps"][1]["tool"] == "lsass" and laps["steps"][1]["sid"] == sid(1107)
    assert laps["to"] == "DA_ADMIN@CORP.LOCAL" and laps["action_classes"] == ["active_safe", "intrusive"]

    # WriteDacl on ERIN -> full control -> her NT hash -> she holds the replication rights -> DCSync
    erin = found[("acl_grant", "acl_shadowcred", "dcsync")]
    assert erin["automated"] and erin["to"] == domain_admin and erin["to_sid"] == DOM
    assert [s["tool"] for s in erin["steps"]] == ["dacl", "shadowcred", "dcsync"]
    # the grant is KEPT (a right put back in the same run is gone before the next plan could use
    # it), and the step says what takes it off
    assert erin["steps"][0]["arguments"] == {"operation": "grant_rights", "right": "FullControl",
                                              "keep": True,
                                              "domain": "CORP.LOCAL", "target": "ERIN@CORP.LOCAL",
                                              "principal": "alice", "username": "alice",
                                              "credential_id": erin["steps"][0]["arguments"]["credential_id"]}
    assert erin["steps"][0]["then"] == ["remove_rights"] and erin["steps"][0]["left_open"] is True
    assert [s["changes_directory"] for s in erin["steps"]] == [False, True, False]
    assert erin["steps"][1]["arguments"]["target"] == "erin" and erin["steps"][2]["arguments"]["username"] == "erin"

    # AddMember on BACKUP OPERATORS, which is local administrator on FILE01
    member = found[("acl_addmember", "admin_to", "session")]
    assert member["automated"] and member["steps"][0]["arguments"] == {
        "operation": "add_group_member", "keep": True, "domain": "CORP.LOCAL",
        "group": "BACKUP OPERATORS@CORP.LOCAL",
        "target": "alice", "username": "alice", "credential_id": member["steps"][0]["arguments"]["credential_id"]}
    assert member["steps"][0]["then"] == ["remove_group_member"] and member["steps"][0]["left_open"] is True
    # the tool adds `target` to `group`: the map gives it exactly what it takes (it used to name
    # a `principal` the tool never read, and leave `target` to be supplied)
    assert member["steps"][1]["tool"] == "secretsdump" and member["steps"][1]["principal"] == "FILE01.CORP.LOCAL"

    # GenericWrite on BOB -> his hash -> he may write to the DC's machine account -> its hash -> DCSync.
    # Read with the cut lifted: of the routes that open with BOB's key credential one is sure of a
    # place among those shown, and this is not the shortest of them.
    with monkeypatch.context() as lifted:
        lifted.setattr(paths_module, "MAX_PATHS", 100)
        chain = routes(h)[("acl_shadowcred", "acl_shadowcred", "dcsync")]
    assert chain["automated"] and chain["to"] == domain_admin
    assert [s["principal"] for s in chain["steps"]] == ["BOB@CORP.LOCAL", "DC01.CORP.LOCAL", domain_admin]
    assert chain["steps"][1]["arguments"]["username"] == "bob" and chain["steps"][2]["arguments"]["username"] == "DC01$"
    assert "add a key credential" in chain["steps"][0]["needs"]

    # what is not built yet is a lead, not a plan: sorted after the routes the harness can run
    assert [p["automated"] for p in h.escalation_paths()["paths"]] == sorted(
        [p["automated"] for p in h.escalation_paths()["paths"]], reverse=True)
    for kinds, kind, missing in ((("acl_shadowcred", "rbcd"), "rbcd", "has never run against a domain controller"),
                                 (("allowed_to_act", "session"), "allowed_to_act", "has never run against a domain controller"),
):
        lead = found[kinds]
        step = next(s for s in lead["steps"] if s["type"] == kind)
        assert lead["automated"] is False and missing in step["missing"], (kinds, step["missing"])
    # the group policy step is the harness's to take since 2026-12-10: the write stays, and the
    # command is never filled in for it (the tool's default is a public password)
    policy = found[("gpo", "session")]["steps"][0]
    assert policy["principal"] == "FILE01.CORP.LOCAL" and policy["tool"] == "gpo_abuse"
    assert policy["arguments"]["operation"] == "add" and policy["arguments"]["gpo_name"] == "SERVER HARDENING"
    assert policy["left_open"] is True and policy["missing"] == "" and "command" not in policy["arguments"]
    assert any(line.startswith("command:") for line in policy["to_supply"])
    assert "write rights on the group policy SERVER HARDENING@CORP.LOCAL" in policy["needs"] and "FILE01.CORP.LOCAL" in policy["needs"]
    assert found[("allowed_to_act", "session")]["steps"][0]["arguments"]["delegate_to"] == "WEB01$"


def test_a_route_the_harness_cannot_take_is_still_shown_when_it_is_the_only_one(settings, runner):
    h = with_rights(settings, runner)
    # DAVE: alice may only reset his password, which no tool offers because it cannot be undone
    (path,) = h.escalation_paths("dave")["paths"]
    assert [s["type"] for s in path["steps"]] == ["acl_reset"]
    assert path["automated"] is False and path["steps"][0]["tool"] == ""
    assert path["steps"][0]["missing"] == "a password reset is not offered: the old password cannot be brought back"


def test_a_scanned_host_gives_the_step_its_address(settings, runner):
    h = with_rights(settings, runner)
    scanned(h)  # web01 and FILE01 were scanned; the directory knows them by name
    found = routes(h)
    assert found[("laps", "session")]["steps"][1]["arguments"]["host"] == "10.213.77.11"
    assert "host:" not in " ".join(found[("laps", "session")]["steps"][1]["to_supply"])
    # WEB01 was scanned too but no route over what alice holds ends in a step the harness can run on it


def test_sid_history_is_not_a_step_but_opens_the_historic_accounts_routes(settings, runner):
    h = with_rights(settings, runner)
    h.loot.add_manual("hash", NT, account="carol", realm="CORP", hash_type="nt")
    out = h.escalation_paths()
    # carol carries erin in her SID history, and erin may replicate the domain
    via_history = next(p for p in out["paths"] if p["from"] == "CAROL@CORP.LOCAL" and "sid_history" in {s["type"] for s in p["steps"]})
    assert [s["type"] for s in via_history["steps"]] == ["sid_history", "dcsync"] and via_history["automated"] is True
    assert via_history["steps"][0]["action_class"] == "passive" and via_history["steps"][1]["tool"] == "dcsync"
    assert via_history["length"] == 1  # only the acting steps count


def test_the_blind_spots_name_what_was_not_collected(settings, runner):
    h = loaded(settings, runner)
    spots = h.escalation_paths()["blind_spots"]
    assert any("rights on objects were not collected" in spot for spot in spots)
    assert not any("never searched" in spot for spot in spots)
    assert all("rights on objects" not in spot for spot in with_rights(settings, runner).escalation_paths()["blind_spots"])


def test_the_assistant_gets_the_tool_plain_and_the_names_framed(settings, runner):
    from test_paths import with_rights as ready

    c = client(settings, runner)
    sign_in(c)
    c.harness.directory.import_archive(collection(rights=True), "bh.zip", "operator")
    c.harness.loot.unlock(PASSPHRASE)
    c.harness.loot.add_manual("hash", NT, account="alice", realm="CORP", hash_type="nt")
    with c:
        session = mcp_session(c)
        out = call(c, session, "escalation_paths", {})
    step = next(s for p in out["paths"] for s in p["steps"] if s["type"] == "acl_addmember")
    assert step["tool"] == "dacl" and step["automated"] is True and step["left_open"] is True
    def inner(marked: str) -> str:
        """What a framed value holds: <<data:nonce>>value<</data:nonce>>."""
        return marked.split(">>", 1)[1].rsplit("<<", 1)[0] if marked.startswith("<<data:") else marked

    assert step["arguments"]["operation"] == "add_group_member"  # the harness's word, plain
    assert inner(step["arguments"]["target"]) == "alice" and inner(step["arguments"]["group"]) == "BACKUP OPERATORS@CORP.LOCAL"
    assert step["arguments"]["target"].startswith("<<data:")  # an account name is the client's text, marked
    assert step["to_supply"][0].startswith("dc_ip: the address of a domain controller")  # the harness's words, plain
    assert step["missing"] == ""


def test_the_rbcd_lead_names_the_account_to_be_trusted_when_one_is_held(settings, runner):
    """A machine account whose secret the depot holds is what a resource-based delegation would
    trust: the step names it, and says what has to happen after the write (the ticket, its use, and
    taking the right back off)."""
    h = with_rights(settings, runner)
    step = routes(h)[("acl_shadowcred", "rbcd")]["steps"][1]
    assert step["type"] == "rbcd" and step["arguments"].get("delegate_from") is None
    assert any(line.startswith("delegate_from:") for line in step["to_supply"])
    assert step["then"] == ["delegation", "remote_exec", "rbcd_remove"]
    assert step["arguments"]["keep"] is True and "take the right back off" in step["needs"]

    h.loot.add_manual("hash", NT, account="WEB01$", realm="CORP", hash_type="nt")
    step = routes(h)[("acl_shadowcred", "rbcd")]["steps"][1]
    assert step["arguments"]["delegate_from"] == "WEB01$"     # a machine account of ours, not the victim
    assert not any(line.startswith("delegate_from:") for line in step["to_supply"])


# -- managed service accounts, the delegation capture, and which routes are shown ------------------


def small_domain(tmp_path, users=(), computers=(), groups=(), admins=()) -> Directory:
    """A domain of one controller, alice and one domain admin, with what a test adds to it, read
    from an archive the way a collector writes one (rights included: every object has an Aces
    list). `admins` are more members of Domain Admins."""
    from turboharness.evidence.log import EvidenceLog

    files = {
        "domains": [{"ObjectIdentifier": DOM, "Properties": {"name": "CORP.LOCAL", "domain": "CORP.LOCAL"}}],
        "users": [user(1104, "alice"), user(1107, "da_admin", admincount=True), *users],
        "groups": [group(512, "Domain Admins", [(sid(1107), "User"), *((sid(rid), "User") for rid in admins)]), *groups],
        "computers": [computer(2000, "dc01", primary=516), *computers],
    }
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for kind, rows in files.items():
            for row in rows:
                row.setdefault("Aces", [])
            archive.writestr(f"20261212101500_{kind}.json",
                             json.dumps({"data": rows, "meta": {"type": kind, "count": len(rows), "version": 6}}))
    tmp_path.mkdir(parents=True, exist_ok=True)
    d = Directory(tmp_path, EvidenceLog(tmp_path / "evidence.jsonl", "lab"))
    d.import_archive(out.getvalue(), "bh.zip", "operator")
    return d


def admin_is(*rids: int, sessions: tuple[int, ...] = ()) -> dict:
    """The body of a computer: who is local administrator on it, and whose session is on it."""
    body: dict = {"LocalAdmins": {"Collected": True, "Results": [{"ObjectIdentifier": sid(r), "ObjectType": "User"} for r in rids]}}
    if sessions:
        body["Sessions"] = {"Collected": True, "Results": [{"UserSID": sid(r)} for r in sessions]}
    return body


ALICE = {sid(1104): ["loot-alice"]}


def kinds(path: dict) -> tuple[str, ...]:
    return tuple(s["type"] for s in path["steps"])


def test_no_roasting_route_is_drawn_to_an_account_whose_password_is_generated(tmp_path):
    """A managed service account answers a ticket request like any account with an SPN, and its key
    is 240 random bytes. A route that ends in cracking it is a route nobody can take."""
    gmsa = {**user(1110, "gmsaDragon$", hasspn=True), "Aces": [ace(sid(1104), "GenericWrite")]}
    # told by the right on it alone: no "$" in the name
    quiet = {**user(1111, "svc_wolf", hasspn=True),
             "Aces": [ace(sid(2003), "ReadGMSAPassword", kind="Computer"), ace(sid(1104), "WriteSPN")]}
    legacy = user(1112, "legacy$", dontreqpreauth=True)
    d = small_domain(tmp_path / "managed", users=[gmsa, quiet, legacy], computers=[computer(2003, "braavos")],
                     admins=(1110, 1111, 1112))
    out = escalation_paths(d, ALICE)
    roasted = [(s["type"], s["sid"]) for p in out["paths"] for s in p["steps"] if s["type"] in ("kerberoast", "asrep", "acl_roast")]
    assert roasted == []
    # the write alice holds on the account is still a route: a key credential needs no cracking
    assert [(kinds(p), p["to"]) for p in out["paths"]] == [(("acl_shadowcred",), "GMSADRAGON$@CORP.LOCAL")]
    (note,) = [spot for spot in out["blind_spots"] if spot.startswith("kerberoast:")]
    assert "(2)" in note and "do not crack offline" in note and "ReadGMSAPassword" in note
    assert "DRAGON" not in note.upper() and "WOLF" not in note.upper()  # the harness's words: a count, no name

    # an ordinary service account beside them is roasted as before, and then nothing needs saying
    d = small_domain(tmp_path / "mixed", users=[gmsa, quiet, legacy, user(1105, "bob", hasspn=True)],
                     computers=[computer(2003, "braavos")], admins=(1105, 1110, 1111, 1112))
    out = escalation_paths(d, ALICE)
    assert [(s["type"], s["principal"]) for p in out["paths"] for s in p["steps"] if s["type"] == "kerberoast"] == [
        ("kerberoast", "BOB@CORP.LOCAL")]
    assert not any(spot.startswith("kerberoast:") for spot in out["blind_spots"])

    # with nothing roastable at all there is nothing to say either
    assert not any(spot.startswith("kerberoast:") for spot in escalation_paths(small_domain(tmp_path / "none"), ALICE)["blind_spots"])


def test_the_right_to_read_a_managed_password_is_a_route(tmp_path):
    """GOAD's BRAAVOS$ may read gmsaDragon$'s password: whoever runs code on BRAAVOS reads it."""
    gmsa = {**user(1110, "gmsaDragon$", hasspn=True), "Aces": [ace(sid(2003), "ReadGMSAPassword", kind="Computer")]}
    # a second one, readable by a group of computers
    wolf = {**user(1113, "gmsaWolf$"), "Aces": [ace(sid(1300), "ReadGMSAPassword", kind="Group")]}
    d = small_domain(
        tmp_path, users=[gmsa, wolf], admins=(1110, 1113),
        computers=[computer(2003, "braavos", admin_is(1104)), computer(2004, "meereen", admin_is(1104))],
        groups=[group(1300, "gMSA readers", [(sid(2004), "Computer")])],
    )
    out = escalation_paths(d, ALICE)
    found = {p["to"]: p for p in out["paths"] if kinds(p) == ("admin_to", "gmsa")}
    assert set(found) == {"GMSADRAGON$@CORP.LOCAL", "GMSAWOLF$@CORP.LOCAL"}

    dragon = found["GMSADRAGON$@CORP.LOCAL"]
    assert dragon["automated"] is True and dragon["action_classes"] == ["active_safe", "intrusive"]
    dump, read = dragon["steps"]
    assert dump["principal"] == "BRAAVOS.CORP.LOCAL" and dump["tool"] == "secretsdump"
    assert read["needs"] == ("As BRAAVOS.CORP.LOCAL, which holds ReadGMSAPassword on GMSADRAGON$@CORP.LOCAL, "
                             "read GMSADRAGON$@CORP.LOCAL's managed password: its NT hash and keys.")
    assert (read["tool"], read["technique"], read["action_class"], read["missing"]) == ("ldap_enum", "T1555", "active_safe", "")
    # the login is the machine account, whose secret the dump before it read; the module takes no target
    assert read["arguments"] == {"module": "gmsa", "domain": "CORP.LOCAL", "username": "BRAAVOS$"}
    assert [line.split(":")[0] for line in read["to_supply"]] == ["dc_ip", "credential_id"]
    assert found["GMSAWOLF$@CORP.LOCAL"]["steps"][1]["arguments"]["username"] == "MEEREEN$"
    assert not any(spot.startswith("kerberoast:") for spot in out["blind_spots"]) or "(1)" in " ".join(out["blind_spots"])

    # with the machine account's secret in the depot the read is the whole route
    held = {sid(2003): ["loot-braavos"]}
    (direct,) = [p for p in escalation_paths(d, held)["paths"] if kinds(p) == ("gmsa",)]
    assert direct["from"] == "BRAAVOS.CORP.LOCAL" and direct["to"] == "GMSADRAGON$@CORP.LOCAL"
    assert direct["steps"][0]["arguments"]["credential_id"] == "loot-braavos"
    assert [line.split(":")[0] for line in direct["steps"][0]["to_supply"]] == ["dc_ip"]


def test_the_delegation_capture_is_named_as_the_relay_scenario_that_takes_it(tmp_path):
    """relay:krbrelayx captures the ticket; what is left to the operator is said, and the step is
    still a lead."""
    tool, fixed, supply, then, automated = TAKEN_BY["unconstrained"]
    assert (tool, fixed, then, automated) == ("relay_start", {"scenario": "krbrelayx"},
                                              ("relay_coerce", "relay_stop", "secretsdump"), False)
    assert "krbrelayx" in NOT_AUTOMATED["unconstrained"] and "by hand" in NOT_AUTOMATED["unconstrained"]
    assert "the coercion and the dump are built" not in NOT_AUTOMATED["unconstrained"]

    d = small_domain(tmp_path, users=[user(1120, "svc_deleg", unconstraineddelegation=True)],
                     computers=[computer(2005, "srv01", admin_is(1104), unconstraineddelegation=True)])
    addresses = {sid(2000): "10.213.77.5", sid(2005): "10.213.77.20"}
    leads = {kinds(p): p for p in escalation_paths(d, ALICE, addresses=addresses)["paths"] if "unconstrained" in kinds(p)}
    # to the domain controller, and on from it to the domain: both wait on the same step
    assert set(leads) == {("admin_to", "unconstrained"), ("admin_to", "unconstrained", "dcsync")}
    lead = leads[("admin_to", "unconstrained")]
    assert lead["automated"] is False and lead["to"] == "DC01.CORP.LOCAL"
    step = lead["steps"][1]
    assert step["tool"] == "relay_start" and step["automated"] is False and step["missing"] == NOT_AUTOMATED["unconstrained"]
    # what relay_start takes for this scenario, and nothing it does not: no login of ours, no victim
    assert step["arguments"] == {"scenario": "krbrelayx", "account": "SRV01$", "relay_target": "10.213.77.5"}
    assert [line.split(":")[0] for line in step["to_supply"]] == ["listener_ip", "credential_id"]
    assert step["then"] == ["relay_coerce", "relay_stop", "secretsdump"]
    assert "With the key of SRV01.CORP.LOCAL's account" in step["needs"] and "coerce DC01.CORP.LOCAL" in step["needs"]

    # the key held outright -- a computer's, or a user's that delegates -- is the whole route
    def direct(held: dict) -> dict:
        (route,) = [p for p in escalation_paths(d, held)["paths"] if kinds(p) == ("unconstrained",)]
        return route

    machine = direct({sid(2005): ["loot-srv01"]})
    assert machine["from"] == "SRV01.CORP.LOCAL"
    assert machine["steps"][0]["arguments"] == {"scenario": "krbrelayx", "account": "SRV01$", "credential_id": "loot-srv01"}
    assert [line.split(":")[0] for line in machine["steps"][0]["to_supply"]] == ["relay_target", "listener_ip"]
    service = direct({sid(1120): ["loot-svc"]})
    assert service["from"] == "SVC_DELEG@CORP.LOCAL" and service["steps"][0]["arguments"]["account"] == "svc_deleg"


def test_one_first_step_shared_by_many_routes_does_not_hide_another_way_in(tmp_path):
    """Twenty domain admins have a session on one server alice administers: twenty routes, one bet.
    The longer route that begins somewhere else is the one to have when that server is patched."""
    many = tuple(range(1500, 1520))
    ops = {**group(1210, "Server Operators Local", []), "Aces": [ace(sid(1104), "AddMember")]}
    file01 = computer(2011, "file01", admin_is(sessions=(1107,)))
    file01["LocalAdmins"]["Results"].append({"ObjectIdentifier": sid(1210), "ObjectType": "Group"})
    d = small_domain(
        tmp_path, users=[user(rid, f"adm{rid}") for rid in many], admins=many, groups=[ops],
        computers=[computer(2010, "hub", admin_is(1104, sessions=many)), file01],
    )
    shown = escalation_paths(d, ALICE)["paths"]
    assert len(shown) == MAX_PATHS
    other = [p for p in shown if p["steps"][0]["principal"] != "HUB.CORP.LOCAL"]
    assert [kinds(p) for p in other] == [("acl_addmember", "admin_to", "session")]
    assert sum(1 for p in shown if kinds(p) == ("admin_to", "session")) == MAX_PATHS - 1
    # the order is still the best first: the short routes, then the other way in
    assert [p["length"] for p in shown] == sorted(p["length"] for p in shown) and shown[-1] is other[0]


def test_a_way_in_reached_through_many_groups_does_not_use_up_the_routes_to_what_is_behind_it(tmp_path):
    """alice is in five groups, each in five more, each of those local administrator on HUB: dozens
    of chains that are one route when shown. The domain admin's other session, on a server reached
    by a longer way, is still a route."""
    inner = [group(1300 + n, f"team{n}", [(sid(1104), "User")]) for n in range(5)]
    outer = [group(1400 + n, f"role{n}", [(sid(1300 + m), "Group") for m in range(5)]) for n in range(5)]
    hub = computer(2010, "hub", admin_is(sessions=(1107,)))
    hub["LocalAdmins"]["Results"] = [{"ObjectIdentifier": sid(1400 + n), "ObjectType": "Group"} for n in range(5)]
    erin = {**user(1109, "erin"), "Aces": [ace(sid(1104), "WriteDacl")]}
    d = small_domain(tmp_path, users=[erin], groups=inner + outer,
                     computers=[hub, computer(2011, "file01", admin_is(1109, sessions=(1107,)))])
    found = {kinds(p) for p in escalation_paths(d, ALICE)["paths"] if p["to"] == "DA_ADMIN@CORP.LOCAL"}
    assert ("admin_to", "session") in found
    assert ("acl_grant", "acl_shadowcred", "admin_to", "session") in found
