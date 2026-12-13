"""The relay session lifecycle through the API: start (gated) -> approve -> coerce (per-fire gated)
-> stop (ingest). Plus the two things that matter most: NO relay secret reaches evidence/state (the
blast radius is every secret the relay caught), and the kill switch tears down a LIVE idle listener
(an idle listener is a live backdoor), even if the mandate revoke errors."""

from __future__ import annotations

from turboharness.api import app as _app  # noqa: F401  (ensures the relay endpoints are built)

from conftest import FakeRunner
from test_api import PASSPHRASE, client, sign_in
from test_mission import settle  # noqa: F401  (kept for parity; relay has no plan settle)


def _h(c):
    return {"X-Operator-Token": c.token}


def _login(c, value="Trig-Pw!") -> str:
    return c.post("/api/loot", json={"kind": "password", "value": value, "account": "lowpriv",
                                     "realm": "corp.example"}, headers=_h(c)).json()["id"]


def _start(c, scenario, **opts) -> dict:
    body = {"relay_target": "10.213.77.10", "scenario": scenario, "listener_ip": "10.213.77.2", **opts}
    r = c.post("/api/relay", json=body, headers=_h(c))
    assert r.status_code == 200, r.text
    return r.json()


def test_relay_lifecycle_is_intrusive_gated_and_stores_sam(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    cid = _login(c)

    sess = _start(c, "smb_dump")
    assert sess["scenario"] == "smb_dump" and sess["action_class"] == "intrusive"
    assert sess["status"] == "pending_approval" and sess["playbook"] == "relay:smb_dump"
    sid = sess["id"]

    # operator brings the listener up
    c.post(f"/api/relay/{sid}/approve", headers=_h(c))
    got = c.get(f"/api/relay/{sid}").json()
    assert got["status"] == "listening" and got["runner_sid"]

    # a coercion: a separate gated act at a separate victim, fired now (operator-approved)
    fired = c.post(f"/api/relay/{sid}/coerce", json={"victim": "10.213.77.11", "method": "PetitPotam",
                   "domain": "corp.example", "username": "lowpriv", "credential_id": cid}, headers=_h(c))
    assert fired.status_code == 200, fired.text
    rec = fired.json()["coercions"][0]
    assert rec["status"] == "fired" and rec["victim"] == "10.213.77.11"
    assert runner.coerces and runner.coerces[0][1].victim == "10.213.77.11"

    # stop ingests the SAM dump to the depot
    stopped = c.post(f"/api/relay/{sid}/stop", headers=_h(c)).json()
    assert stopped["status"] == "stopped"
    admin = [i for i in c.harness.loot.items.values() if i.account == "Administrator" and i.kind.value == "hash"]
    assert len(admin) == 1
    assert c.harness.loot.reveal([admin[0].id], "test")[0]["value"] == FakeRunner.FAKE_SAM_NT


def test_shadowcred_stores_cert_and_password_and_records_the_ad_write(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)

    sess = _start(c, "ldap_shadowcred", shadow_target="DC01$")
    sid = sess["id"]
    assert sess["start_spec"]["shadow_target"] == "DC01$"
    c.post(f"/api/relay/{sid}/approve", headers=_h(c))
    stopped = c.post(f"/api/relay/{sid}/stop", headers=_h(c)).json()

    # two linked depot items: the PFX (certificate) and its password, both for the target
    certs = [i for i in c.harness.loot.items.values() if i.kind.value == "certificate"]
    pws = [i for i in c.harness.loot.items.values() if i.kind.value == "password" and i.account == "DC01$"]
    assert len(certs) == 1 and len(pws) == 1
    assert c.harness.loot.reveal([certs[0].id], "t")[0]["value"] == FakeRunner.FAKE_PFX_B64
    assert c.harness.loot.reveal([pws[0].id], "t")[0]["value"] == FakeRunner.FAKE_PFX_PW
    # the AD write is recorded as revertable metadata
    assert any(ch["kind"] == "shadowcred" for ch in stopped["changes"])
    assert stopped["changes"][0]["revert_hint"]


def test_rbcd_add_computer_records_changes_and_stores_machine_password(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)

    sess = _start(c, "ldap_rbcd", add_computer="EVIL$")
    sid = sess["id"]
    c.post(f"/api/relay/{sid}/approve", headers=_h(c))
    stopped = c.post(f"/api/relay/{sid}/stop", headers=_h(c)).json()

    kinds = {ch["kind"] for ch in stopped["changes"]}
    assert {"rbcd", "computer_added"} <= kinds
    mach = [i for i in c.harness.loot.items.values() if i.account == "EVIL$" and i.kind.value == "password"]
    assert len(mach) == 1 and c.harness.loot.reveal([mach[0].id], "t")[0]["value"] == FakeRunner.FAKE_MACH_PW


def test_esc8_stores_the_minted_certificate(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    sess = _start(c, "adcs_esc8", template="Machine")
    sid = sess["id"]
    c.post(f"/api/relay/{sid}/approve", headers=_h(c))
    c.post(f"/api/relay/{sid}/stop", headers=_h(c))
    certs = [i for i in c.harness.loot.items.values() if i.kind.value == "certificate"]
    assert len(certs) == 1 and c.harness.loot.reveal([certs[0].id], "t")[0]["value"] == FakeRunner.FAKE_PFX_B64


def test_sccm_policies_stores_the_naa_credential(settings, runner):
    """SCCM CRED-8: the relayed MP policy request yields a Network Access Account password -- the
    payoff. It must land in the depot with its colon-bearing password intact, not be lost."""
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    sess = _start(c, "sccm_policies")
    sid = sess["id"]
    c.post(f"/api/relay/{sid}/approve", headers=_h(c))
    c.post(f"/api/relay/{sid}/stop", headers=_h(c))
    naa = [i for i in c.harness.loot.items.values()
           if i.account == FakeRunner.FAKE_NAA_USER and i.kind.value == "password"]
    assert len(naa) == 1
    assert c.harness.loot.reveal([naa[0].id], "t")[0]["value"] == FakeRunner.FAKE_NAA_PW


def test_sccm_dp_reports_file_counts_as_metadata_only(settings, runner):
    """SCCM CRED-6: DP looting downloads a file tree. We surface the counts (metadata) and store no
    secret of our own -- the files are reviewed off the ephemeral dir."""
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    sess = _start(c, "sccm_dp")
    sid = sess["id"]
    c.post(f"/api/relay/{sid}/approve", headers=_h(c))
    stopped = c.post(f"/api/relay/{sid}/stop", headers=_h(c)).json()
    # the counts rode the SAFE summary into the stopped-event; nothing secret was stored
    assert not [i for i in c.harness.loot.items.values()]  # no loot items from a DP file dump


def test_relay_leaks_no_secret_to_evidence_or_state(settings, runner):
    """One bug here leaks every secret the relay caught. Run the two secret-heavy scenarios and
    assert none of the distinctive fakes appear in the evidence log or the persisted state."""
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)

    for scenario, opts in (("ldap_shadowcred", {"shadow_target": "DC01$"}), ("smb_dump", {}),
                           ("sccm_policies", {})):
        sess = _start(c, scenario, **opts)
        sid = sess["id"]
        c.post(f"/api/relay/{sid}/approve", headers=_h(c))
        c.post(f"/api/relay/{sid}/stop", headers=_h(c))

    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    relays = (c.harness.dir / "relays.json").read_text(encoding="utf-8")
    for secret in (FakeRunner.FAKE_SAM_NT, FakeRunner.FAKE_PFX_B64, FakeRunner.FAKE_PFX_PW,
                   FakeRunner.FAKE_NAA_PW):
        assert secret not in evidence, secret
        assert secret not in state, secret
        assert secret not in relays, secret   # not in the relay store either (LootRefs are ids only)
    # the pfx_path (points at key material / leaks layout) is not logged
    assert "shadow.pfx" not in evidence and "shadow.pfx" not in relays


def test_a_declared_but_uncollected_cert_warns_not_silently_lost(settings, runner):
    """If a minted cert is declared in the outcome but its bytes did not reach us, the operator must
    NOT read a clean empty success -- the session is flagged so they re-run."""
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    sess = _start(c, "adcs_esc8", template="Machine")
    sid = sess["id"]
    c.post(f"/api/relay/{sid}/approve", headers=_h(c))

    async def cert_declared_no_bytes(_sid):   # outcome says a cert, but pfx has no matching bytes
        return {"hashes": [], "pfx": {}, "outcome": {
            "sam_done": False, "lsa_done": False, "exec_done": False, "changes": [],
            "computer": None, "shadowcred": None, "adcs": {"cert_id": "9", "pfx_path": "lost.pfx"}}}
    c.harness.runner.relay_stop = cert_declared_no_bytes

    stopped = c.post(f"/api/relay/{sid}/stop", headers=_h(c)).json()
    assert not [i for i in c.harness.loot.items.values() if i.kind.value == "certificate"]  # nothing stored
    assert "WARNING" in stopped["note"] and "re-run" in stopped["note"]


def test_kill_switch_tears_down_a_live_listener_before_revoke(settings, runner):
    """An idle listener is a live backdoor, so the kill switch must tear it down FIRST -- before the
    mandate revoke -- so that even a failing revoke cannot skip the teardown. Proven by a spy that
    records the listener's status at the moment revoke runs: it must already be stopped."""
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)

    sess = _start(c, "ldap_shadowcred", shadow_target="DC01$")
    sid = sess["id"]
    c.post(f"/api/relay/{sid}/approve", headers=_h(c))
    assert c.get(f"/api/relay/{sid}").json()["status"] == "listening"

    seen: dict = {}
    original = c.harness.autonomy.revoke_all

    def spy(*args, **kwargs):
        seen["status_at_revoke"] = c.harness.relays.get(sid).status.value
        return original(*args, **kwargs)

    c.harness.autonomy.revoke_all = spy
    killed = c.post("/api/killswitch", json={"engaged": True}, headers=_h(c))
    assert killed.status_code == 200
    assert seen["status_at_revoke"] == "stopped"            # listener was down BEFORE the revoke ran
    assert c.get(f"/api/relay/{sid}").json()["status"] == "stopped"
    # loot was still ingested on the forced teardown
    assert [i for i in c.harness.loot.items.values() if i.kind.value == "certificate"]


def test_a_relayed_ldap_dump_brings_its_laps_and_gmsa_back(settings, runner):
    """Until this the LAPS and gMSA files a relayed LDAP dump wrote were shredded unread: the stop
    said 'nothing found' however much the relayed account could read."""
    async def dumped(session_id):
        return {"hashes": [], "pfx": {}, "laps": [{"computer": "WS01", "password": "Laps-Relay-1", "realm": "corp.example"}],
                "gmsa": [{"account": "SVC_WEB$", "nt_hash": "b" * 32}],
                "exec_output": "", "outcome": {"sam_done": False, "lsa_done": False, "exec_done": False,
                                               "changes": [], "computer": None, "shadowcred": None, "adcs": None}}
    runner.relay_stop = dumped
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    sid = _start(c, "ldap_dump")["id"]
    c.post(f"/api/relay/{sid}/approve", headers=_h(c))
    stopped = c.post(f"/api/relay/{sid}/stop", headers=_h(c)).json()
    assert stopped["status"] == "stopped" and len(stopped["loot"]) == 2
    laps = [i for i in c.harness.loot.items.values() if i.kind.value == "password" and i.account == "WS01"]
    gmsa = [i for i in c.harness.loot.items.values() if i.kind.value == "hash" and i.account == "SVC_WEB$"]
    assert len(laps) == 1 and len(gmsa) == 1 and gmsa[0].hash_type == "nt"
    assert c.harness.loot.reveal([laps[0].id, gmsa[0].id], "test")[0]["value"] == "Laps-Relay-1"
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    assert '"laps": 1' in evidence and '"gmsa": 1' in evidence
    assert "Laps-Relay-1" not in evidence and "b" * 32 not in evidence
    assert "Laps-Relay-1" not in (c.harness.dir / "state.json").read_text(encoding="utf-8")


def test_an_smb_exec_relay_keeps_what_its_command_printed(settings, runner):
    async def ran(session_id):
        return {"hashes": [], "pfx": {}, "laps": [], "gmsa": [], "exec_output": "nt authority/system",
                "outcome": {"sam_done": False, "lsa_done": False, "exec_done": True,
                            "changes": [], "computer": None, "shadowcred": None, "adcs": None}}
    runner.relay_stop = ran
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    sid = _start(c, "smb_exec", command="whoami")["id"]
    c.post(f"/api/relay/{sid}/approve", headers=_h(c))
    stopped = c.post(f"/api/relay/{sid}/stop", headers=_h(c)).json()
    assert stopped["exec_output"] == "nt authority/system"
    art = list((c.harness.dir).rglob("exec.txt"))
    assert art and "nt authority/system" in art[0].read_text(encoding="utf-8")
    assert "nt authority/system" not in (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")


def test_the_session_asks_the_runner_how_the_listener_really_is(settings, runner):
    """It used to say 'listening' from approval to stop whatever happened on the runner: a listener
    that had died, or one that had already relayed a login and written to the directory, looked the
    same as one waiting for its first authentication."""
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    sid = _start(c, "ldap_rbcd", escalate_user="jdoe")["id"]
    c.post(f"/api/relay/{sid}/approve", headers=_h(c))
    assert c.harness.relays.get(sid).live == {}                   # the runner was not asked yet

    async def landed(session_id):
        return {"id": session_id, "status": "listening", "changes": [
                    {"kind": "rbcd", "object": "DC01$", "value": "EVIL$",
                     "revert_hint": "clear msDS-AllowedToActOnBehalfOfOtherIdentity on DC01$"}],
                "sam_done": False, "lsa_done": False, "exec_done": False, "cert_minted": False,
                "computer_added": True, "landed": True,
                "adcs_services": [{"service": "CORP-CA", "host": "ca01.corp.example"}], "started": "", "note": ""}
    runner.relay_status = landed
    got = c.get(f"/api/relay/{sid}").json()
    assert got["status"] == "listening" and got["live"]["landed"] is True
    assert got["live"]["adcs_services"] == [{"service": "CORP-CA", "host": "ca01.corp.example"}]
    assert [ch["object"] for ch in got["changes"]] == ["DC01$"]    # the write is on the session at once
    c.get(f"/api/relay/{sid}")                                    # asked again: nothing is duplicated
    assert len(c.harness.relays.get(sid).changes) == 1

    async def died(session_id):
        return {"id": session_id, "status": "failed", "note": "listener exited unexpectedly (rc=1)",
                "changes": []}
    runner.relay_status = died
    assert c.get(f"/api/relay/{sid}").json()["status"] == "failed"
    assert "listener on the runner ended" in c.get(f"/api/relay/{sid}").json()["note"]
    assert '"kind": "relay_failed"' in (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    # a listener that died is still asked for what it wrote when the session is stopped
    asked = []
    async def stop(session_id):
        asked.append(session_id)
        return {"hashes": [], "pfx": {}, "laps": [], "gmsa": [], "exec_output": "",
                "outcome": {"sam_done": False, "lsa_done": False, "exec_done": False, "changes": [
                    {"kind": "rbcd", "object": "DC01$", "value": "EVIL$", "revert_hint": "clear it"}]}}
    runner.relay_stop = stop
    stopped = c.post(f"/api/relay/{sid}/stop", headers=_h(c)).json()
    assert asked == [stopped["runner_sid"]] and stopped["status"] == "stopped"


def test_a_relayed_query_and_a_distribution_point_dump_bring_their_output_back(settings, runner):
    """The rows an mssql_query relay printed, and the files a relayed SCCM DP attack downloaded,
    were both dropped with the workspace: the stop said nothing however much came back."""
    SCRIPT = "XHByZWQ="   # base64 of a script's text
    async def ran(session_id):
        if runner.relay_specs[session_id].scenario.value == "mssql_query":
            return {"hashes": [], "pfx": {}, "laps": [], "gmsa": [], "exec_output": "",
                    "query_output": "name\nmaster\ntempdb", "files": [], "files_skipped": 0,
                    "outcome": {"sam_done": False, "lsa_done": False, "exec_done": False,
                                "changes": [], "computer": None, "shadowcred": None, "adcs": None}}
        return {"hashes": [], "pfx": {}, "laps": [], "gmsa": [], "exec_output": "", "query_output": "",
                "files": [{"path": "mp01_sccm_dp_loot/packages/PKG001/install.ps1", "size": 4, "b64": SCRIPT},
                          {"path": "mp01_sccm_dp_loot/packages/PKG001/cert.pfx", "size": 3, "b64": "cGZ4"}],
                "files_skipped": 2,
                "outcome": {"sam_done": False, "lsa_done": False, "exec_done": False, "changes": [],
                            "computer": None, "shadowcred": None, "adcs": None, "sccm_dp": {"packages": 1, "files": 2}}}
    runner.relay_stop = ran
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    sid = _start(c, "mssql_query", query="select name from sys.databases")["id"]
    c.post(f"/api/relay/{sid}/approve", headers=_h(c))
    stopped = c.post(f"/api/relay/{sid}/stop", headers=_h(c)).json()
    assert stopped["status"] == "stopped" and stopped["query_output"] == "name\nmaster\ntempdb"
    assert "master" in list((c.harness.dir).rglob("query.txt"))[0].read_text(encoding="utf-8")
    assert "tempdb" not in (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")

    dp = _start(c, "sccm_dp")["id"]
    c.post(f"/api/relay/{dp}/approve", headers=_h(c))
    stopped = c.post(f"/api/relay/{dp}/stop", headers=_h(c)).json()
    session = c.harness.relays.get(dp)
    assert sorted(r.kind for r in session.loot) == ["cert", "file"]
    assert [r.note for r in session.loot if r.kind == "file"] == ["mp01_sccm_dp_loot/packages/PKG001/install.ps1"]
    items = {i.kind.value: i for i in c.harness.loot.items.values()}
    assert items["file"].label.endswith("install.ps1") and "pfx" in items["certificate"].label
    assert c.harness.loot.reveal([items["file"].id], "t")[0]["value"] == SCRIPT
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    assert '"files": 1' in evidence and '"files_skipped": 2' in evidence and SCRIPT not in evidence
    assert SCRIPT not in (c.harness.dir / "state.json").read_text(encoding="utf-8")


# -- krbrelayx: unconstrained-delegation TGT capture --------------------------------------------

KRB_NT = "ab12ab12ab12ab12ab12ab12ab12ab12"


def _krb_key(c) -> str:
    return c.post("/api/loot", json={"kind": "hash", "value": KRB_NT, "hash_type": "nt",
                                     "account": "DC01$", "realm": "corp.local"},
                  headers=_h(c)).json()["id"]


def test_krbrelayx_listener_captures_a_tgt_into_the_depot_and_leaks_no_key(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    key = _krb_key(c)
    session = _start(c, "krbrelayx", account="DC01$", credential_id=key, timeout_s=120)
    assert session["status"] == "pending_approval" and session["playbook"] == "relay:krbrelayx"
    assert session["credential_id"] == key
    assert session["start_spec"]["account"] == "DC01$" and session["start_spec"]["timeout_s"] == 120
    assert runner.krb_starts == []                       # nothing is revealed before approval

    sid = session["id"]
    assert c.post(f"/api/relay/{sid}/approve", headers=_h(c)).status_code == 200
    got = c.get(f"/api/relay/{sid}").json()
    assert got["status"] == "listening" and got["runner_sid"]
    assert runner.krb_starts and runner.krb_starts[-1].nt_hash == KRB_NT
    assert runner.krb_starts[-1].spec.account == "DC01$"
    assert got["live"]["tickets"][0]["account"] == "DC01$"   # metadata from a poll, no bytes

    stopped = c.post(f"/api/relay/{sid}/stop", headers=_h(c)).json()
    assert stopped["status"] == "stopped"
    tickets = [i for i in c.harness.loot.items.values() if i.kind.value == "ticket"]
    assert len(tickets) == 1 and tickets[0].account == "DC01$"
    assert c.harness.loot.reveal([tickets[0].id], "test")[0]["value"] == FakeRunner.FAKE_TGT_B64
    # KEY MATERIAL: neither the TGT bytes nor the delegating account's key reach evidence or state
    everywhere = ((c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
                  + (c.harness.dir / "state.json").read_text(encoding="utf-8"))
    for secret in (FakeRunner.FAKE_TGT_B64, KRB_NT):
        assert secret not in everywhere


def test_krbrelayx_needs_the_delegating_accounts_key_and_a_salt_for_a_password(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    password = _login(c, "Mach-Pw-77")
    body = {"relay_target": "10.213.77.10", "scenario": "krbrelayx", "listener_ip": "10.213.77.2",
            "account": "DC01$", "credential_id": password}
    refused = c.post("/api/relay", json=body, headers=_h(c))
    assert refused.status_code == 422 and "salt" in refused.text
    ok = c.post("/api/relay", json={**body, "salt": "CORP.LOCALhostdc01.corp.local"}, headers=_h(c))
    assert ok.status_code == 200, ok.text
    missing = c.post("/api/relay", json={**body, "salt": "x", "credential_id": None}, headers=_h(c))
    assert missing.status_code == 422 and "credential_id" in missing.text


# -- a relay behind a Perch: listener_add / listener_stop ----------------------------------------

class _FakePivotGate:
    def __init__(self) -> None:
        self.added: list[dict] = []
        self.removed: list[tuple[str, int]] = []
        self.fail_remove = ""

    async def add_listener(self, pivot_id, *, listen_addr, listen_port, to, proto="tcp"):
        self.added.append({"pivot_id": pivot_id, "listen_addr": listen_addr,
                           "listen_port": listen_port, "to": to, "proto": proto})
        return {"id": 7, "listen_addr": listen_addr, "listen_port": listen_port, "to": to, "proto": proto}

    async def remove_listener(self, pivot_id, listener_id):
        if self.fail_remove:
            raise RuntimeError(self.fail_remove)
        self.removed.append((pivot_id, listener_id))
        return {"id": listener_id, "removed": True}


def _active_pivot(c) -> str:
    from turboharness.pivot_models import PivotSession, PivotStatus

    pivot = PivotSession(agent_addr="10.213.77.20", listen_port=443, targets=["10.213.77.0/24"],
                         status=PivotStatus.active, interface="pivot0")
    c.harness.pivots.add(pivot)
    return pivot.id


def _pivot_relay(c):
    gate = _FakePivotGate()
    c.harness.gate = gate
    c.harness.playbooks.gate = gate
    pid = _active_pivot(c)
    body = {"relay_target": "10.213.77.10", "scenario": "smb_dump", "listener_ip": "10.213.77.2",
            "pivot_id": pid, "pivot_listen_addr": "10.213.77.50", "pivot_listen_port": 8445}
    return pid, gate, body


def test_a_relay_behind_a_perch_makes_the_listener_only_when_it_comes_up(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    pid, gate, body = _pivot_relay(c)
    session = c.post("/api/relay", json=body, headers=_h(c)).json()
    assert session["status"] == "pending_approval" and session["pivot_id"] == pid
    assert gate.added == []                                  # nothing is made before approval
    sid = session["id"]
    assert c.post(f"/api/relay/{sid}/approve", headers=_h(c)).status_code == 200
    assert gate.added == [{"pivot_id": pid, "listen_addr": "10.213.77.50", "listen_port": 8445,
                           "to": "10.213.77.2:445", "proto": "tcp"}]
    got = c.get(f"/api/relay/{sid}").json()
    assert got["pivot_listener_id"] == 7 and got["pivot_listener_removed"] is False
    assert [ch["kind"] for ch in got["changes"]] == ["pivot_listener"] and not got["changes"][0]["reverted"]
    # coercions point at the Perch, where the victim on the segmented subnet can reach it
    cid = _login(c)
    fired = c.post(f"/api/relay/{sid}/coerce", json={"victim": "10.213.77.11", "method": "PetitPotam",
                   "domain": "corp.example", "username": "lowpriv", "credential_id": cid}, headers=_h(c))
    assert fired.status_code == 200, fired.text
    request = runner.coerces[-1][1]
    assert (request.listener_ip, request.listener_port) == ("10.213.77.50", 8445)
    # stop takes the forwarder off and closes the Left-open change
    stopped = c.post(f"/api/relay/{sid}/stop", headers=_h(c)).json()
    assert gate.removed == [(pid, 7)] and stopped["pivot_listener_removed"] is True
    assert stopped["changes"][0]["reverted"] is True


def test_a_listener_that_will_not_come_off_stays_open_and_says_so(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    pid, gate, body = _pivot_relay(c)
    sid = c.post("/api/relay", json=body, headers=_h(c)).json()["id"]
    c.post(f"/api/relay/{sid}/approve", headers=_h(c))
    gate.fail_remove = "the proxy's terminal is gone"
    stopped = c.post(f"/api/relay/{sid}/stop", headers=_h(c)).json()
    assert stopped["pivot_listener_removed"] is False
    assert not stopped["changes"][0]["reverted"]
    assert "WARNING" in stopped["note"] and "Left open" in stopped["note"]


def test_a_relay_behind_a_perch_needs_an_active_pivot_in_its_cidrs(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    pid, gate, body = _pivot_relay(c)
    c.harness.pivots.get(pid).status = __import__("turboharness.pivot_models", fromlist=["PivotStatus"]).PivotStatus.waiting_agent
    refused = c.post("/api/relay", json=body, headers=_h(c))
    assert refused.status_code == 422 and "carrying tunnel" in refused.text
    c.harness.pivots.get(pid).status = __import__("turboharness.pivot_models", fromlist=["PivotStatus"]).PivotStatus.active
    outside = c.post("/api/relay", json={**body, "pivot_listen_addr": "10.9.9.9"}, headers=_h(c))
    assert outside.status_code == 422 and "outside pivot" in outside.text


# -- mitm6: governed poisoning feeding the relay -------------------------------------------------

def test_mitm6_poisoning_is_gated_bounded_and_closed_on_stop(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    body = {"scenario": "mitm6", "listener_ip": "10.213.77.2",
            "targets": ["10.213.77.0/24"], "mitm6_domains": ["corp.example"], "timeout_s": 120}
    session = c.post("/api/relay", json=body, headers=_h(c))
    assert session.status_code == 200, session.text
    session = session.json()
    assert session["status"] == "pending_approval" and session["playbook"] == "relay:mitm6"
    assert runner.relay_specs == {}
    sid = session["id"]
    assert c.post(f"/api/relay/{sid}/approve", headers=_h(c)).status_code == 200
    started = next(spec for spec in runner.relay_specs.values() if spec.scenario.value == "mitm6")
    assert started.targets and all(t.startswith("10.213.77.") for t in started.targets)
    assert started.mitm6_domains == ["corp.example"]
    assert started.timeout_s == 120
    got = c.get(f"/api/relay/{sid}").json()
    assert [ch["kind"] for ch in got["changes"]] == ["mitm6_poison"]
    assert not got["changes"][0]["reverted"]          # Left open while it poisons
    stopped = c.post(f"/api/relay/{sid}/stop", headers=_h(c)).json()
    assert stopped["status"] == "stopped" and stopped["changes"][0]["reverted"] is True


def test_mitm6_refuses_a_wildcard_or_an_out_of_scope_segment(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    base = {"scenario": "mitm6", "listener_ip": "10.213.77.2", "targets": ["10.213.77.0/24"],
            "mitm6_domains": ["corp.example"], "timeout_s": 120}
    wildcard = c.post("/api/relay", json={**base, "mitm6_domains": ["*"]}, headers=_h(c))
    assert wildcard.status_code == 422
    outside = c.post("/api/relay", json={**base, "targets": ["192.0.2.0/24"]}, headers=_h(c))
    assert outside.status_code == 200 and outside.json()["status"] == "blocked"
    assert runner.relay_specs == {}
