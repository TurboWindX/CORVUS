import json

from turboharness.directory import Directory
from turboharness.paths import escalation_paths
from turboharness.service import Harness

from test_api import PASSPHRASE, call, client, mcp_session, rpc, sign_in
from test_directory import DOM, NT, collection, scanned, sid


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


def test_every_kind_of_right_becomes_a_route_with_the_tool_that_takes_it(settings, runner):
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

    # GenericWrite on BOB -> his hash -> he may write to the DC's machine account -> its hash -> DCSync
    chain = found[("acl_shadowcred", "acl_shadowcred", "dcsync")]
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
