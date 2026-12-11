"""Responder (lgandx/Responder) as a listener session: what the harness writes into the tool's
configuration, what it puts on the command line, what it reads back, and what the core does with
that at the stop.

Nothing here runs Responder (that is done once per build, on the harness's own throwaway network, by core/scripts/e2e_stack.py). What is pinned instead:
  * the configuration is the REAL upstream Responder.conf (tests/fixtures/responder, commit
    424fbe5) rewritten key by key, so a key upstream renames fails the start instead of leaving a
    session half configured;
  * the argument vector has exactly the options the three modes are allowed (tools/responder.py
    names the ones never passed, and why);
  * the database is read with the schema of Responder's own CreateResponderDb (utils.py);
  * through the relay session lifecycle: scope trims and says so, only the allowed hosts are ever
    handed to the runner, one listener per set of ports, a relay mandate does not cover poisoning,
    and at the stop every capture reaches the depot while the evidence log gets counts.
"""

from __future__ import annotations

import asyncio
import configparser
import json
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

from turboharness.playbooks import relay_session
from turboharness.relay_models import RelaySession, RelayStatus
from turboharness.service import Harness
import turboharness.runner as runner_module
from fastapi.testclient import TestClient
from turboharness.tools import relay, responder


from test_api import PASSPHRASE, call, client, mcp_session, sign_in
from test_autonomy import make_lab, req

UPSTREAM = (Path(__file__).parent / "fixtures" / "responder" / "Responder.conf").read_text(encoding="utf-8")
HOST, OTHER = "10.213.77.12", "10.213.77.9"


def conf(mode: str, **kw) -> dict:
    """The rewritten configuration, as Responder reads it: section -> key -> value."""
    parser = configparser.ConfigParser()
    parser.optionxform = str          # Responder's keys are case-sensitive: read them as written
    parser.read_string(responder.render_conf(UPSTREAM, mode, **kw))
    return {section: dict(parser[section]) for section in parser.sections()}


# -- who it may answer ------------------------------------------------------------------------

def test_the_respond_list_is_written_in_responders_own_notation():
    assert responder.respond_to([HOST]) == "10.213.77.12"
    assert responder.respond_to(["10.213.77.0/24"]) == "10.213.77.0-255"
    assert responder.respond_to(["10.213.0.0/16"]) == "10.213.0-255.0-255"
    # not octet-aligned: written out address by address, as upstream's expand_ranges reads it
    assert responder.respond_to(["10.213.77.0/30"]) == "10.213.77.0, 10.213.77.1, 10.213.77.2, 10.213.77.3"
    assert responder.respond_to([HOST, f"{HOST}/32", "10.213.77.0/24"]) == "10.213.77.12, 10.213.77.0-255"
    with pytest.raises(ValueError, match="at least one address"):
        responder.respond_to([])
    with pytest.raises(ValueError, match="IPv4"):
        responder.respond_to(["fe80::1"])
    with pytest.raises(ValueError, match="host bits"):
        responder.respond_to(["10.213.77.12/24"])
    with pytest.raises(ValueError, match="too long to write out"):
        responder.respond_to(["10.213.76.0/23"])
    with pytest.raises(ValueError, match="too many addresses"):   # 257 x 256 addresses
        responder.respond_to([f"10.{a}.0.0/16" for a in range(3)])     # three /16: 196,608 addresses


def test_upstreams_expansion_reads_what_is_written():
    """The notation is read by Responder's ExpandIPRanges (settings.py): the same walk over the same
    string, so that '10.213.77.0-255' is every address of the /24 and not a literal."""
    def expand(entry: str) -> list[str]:
        x, i = {}, 0
        for byte in entry.split("."):
            lo, _, hi = byte.partition("-")
            x[i], x[i + 1] = int(lo), int(hi or lo)
            i += 2
        return [f"{a}.{b}.{c}.{d}" for a in range(x[0], x[1] + 1) for b in range(x[2], x[3] + 1)
                for c in range(x[4], x[5] + 1) for d in range(x[6], x[7] + 1)]
    assert len(expand("10.213.77.0-255")) == 256 and expand("10.213.77.0-255")[12] == HOST
    assert expand("10.213.0-255.0-255")[77 * 256 + 12] == HOST


def test_names_are_uppercased_and_refused_unless_plain():
    assert responder.names_list(["wpad", "FileSrv01", "wpad"]) == "WPAD, FILESRV01"
    for bad in (["wpad, x"], ["a b"], [""], ["ISATAP;"], ["x" * 64]):
        with pytest.raises(ValueError):
            responder.names_list(bad)


# -- the configuration -----------------------------------------------------------------------

def test_listen_mode_answers_nothing_on_any_port():
    core = conf("listen")["Responder Core"]
    assert all(core[name] == "On" for name in ("LLMNR", "NBTNS", "MDNS"))     # listening needs them up
    assert all(core[name] == "Off" for name in responder.ALL_SERVERS)          # and every server down
    assert core["RespondTo"] == "" and core["RespondToName"] == ""             # so every request is logged
    assert core["Challenge"] == "Random" and core["DHCPv6"] == "Off"


def test_capture_mode_has_the_servers_without_answering_a_name():
    core = conf("capture")["Responder Core"]
    assert all(core[name] == "On" for name in responder.CAPTURE_SERVERS)
    assert core["QUIC"] == "Off"                       # it alone would need aioquic bound at start
    assert core["RespondTo"] == "" and core["Challenge"] == responder.FIXED_CHALLENGE


def test_poison_mode_answers_the_targets_and_only_them():
    core = conf("poison", targets=[HOST, "10.213.77.0/24"], names=["wpad"])["Responder Core"]
    assert core["RespondTo"] == "10.213.77.12, 10.213.77.0-255"
    assert core["RespondToName"] == "WPAD"
    assert all(core[name] == "On" for name in responder.CAPTURE_SERVERS)
    assert core["Challenge"] == "1122334455667788"     # the one The Hacker Recipes names, for -m 5600
    assert conf("poison", targets=[HOST])["Responder Core"]["RespondToName"] == ""
    with pytest.raises(ValueError, match="at least one address"):
        responder.render_conf(UPSTREAM, "poison")     # a poisoner with no list answers everybody: refused


def test_what_no_mode_ever_turns_on():
    for mode in responder.MODES:
        whole = conf(mode, **({"targets": [HOST]} if mode == "poison" else {}))
        core, http = whole["Responder Core"], whole["HTTP Server"]
        assert core["DHCPv6"] == "Off" and whole["DHCPv6 Server"]["SendRA"] == "Off"
        assert whole["DHCPv6 Server"]["DHCPv6_Domain"] == ""
        assert http["Serve-Exe"] == "Off" and http["Serve-Html"] == "Off" and http["Serve-Always"] == "Off"
        assert http["WPADScript"] == "" and http["HTMLToInject"] == ""
        assert core["AutoIgnoreAfterSuccess"] == "Off"
        assert core["DontRespondToName"] == "ISATAP" and core["DontRespondToTLD"] == "_dosvc"   # upstream's own
        assert whole["Kerberos"]["KerberosMode"] == "CAPTURE"
    # everything that is not overridden is upstream's file, comments included
    kept = [line for line in UPSTREAM.splitlines() if line.strip().startswith((";", "#", "["))]
    out = responder.render_conf(UPSTREAM, "poison", targets=[HOST])
    assert all(line in out for line in kept)
    with pytest.raises(ValueError, match="unknown Responder mode"):
        responder.render_conf(UPSTREAM, "everything")
    with pytest.raises(ValueError, match="has no key"):
        responder.render_conf(UPSTREAM.replace("AutoIgnoreAfterSuccess = Off", "AutoIgnore = Off"), "listen")


# -- the command line ------------------------------------------------------------------------

def test_the_command_line_carries_only_what_the_mode_allows():
    base = [responder.RESPONDER_PYTHON, "/w/responder/Responder.py", "-I", "wg0", "-v"]
    assert responder.build_argv(Path("/w/responder"), interface="wg0", mode="listen") == base + ["-A"]
    assert responder.build_argv(Path("/w/responder"), interface="wg0", mode="capture") == base + ["-A"]
    assert responder.build_argv(Path("/w/responder"), interface="wg0", mode="poison") == base
    assert responder.build_argv(Path("/w/responder"), interface="wg0", mode="poison", wpad=True) == base + ["-w"]
    assert responder.mode_of("responder_poison") == "poison" and responder.mode_of("smb_dump") == ""
    with pytest.raises(ValueError, match="poisoning mode only"):
        responder.build_argv(Path("/w"), interface="wg0", mode="capture", wpad=True)
    with pytest.raises(ValueError, match="interface"):
        responder.build_argv(Path("/w"), interface="wg0; rm -rf /", mode="listen")
    # and nothing of these is ever on it: DHCP, DHCPv6, router advertisements, forced or proxy
    # authentication, Basic auth, the downgrades, an external address
    for mode in responder.MODES:
        argv = responder.build_argv(Path("/w"), interface="wg0", mode=mode, wpad=True) if mode == "poison" else \
            responder.build_argv(Path("/w"), interface="wg0", mode=mode)
        assert not {"-d", "-D", "--dhcpv6", "--rdnss", "--dnssl", "-F", "-P", "-b", "--lm", "--disable-ess",
                    "-e", "-6", "-u", "--answer-anything"} & set(argv)


# -- what comes back -------------------------------------------------------------------------

SCHEMA = (  # Responder's own CreateResponderDb (utils.py), as it creates the two tables read here
    "CREATE TABLE Poisoned (timestamp TEXT, Poisoner TEXT, SentToIp TEXT, ForName TEXT, AnalyzeMode TEXT)",
    "CREATE TABLE responder (timestamp TEXT, module TEXT, type TEXT, client TEXT, hostname TEXT, user TEXT, "
    "cleartext TEXT, hash TEXT, fullhash TEXT)",
)


def _database(tree: Path) -> Path:
    tree.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(tree / "Responder.db")
    for statement in SCHEMA:
        db.execute(statement)
    db.executemany("INSERT INTO Poisoned VALUES (?, ?, ?, ?, ?)", [
        ("2026-12-11 10:00:01", "LLMNR", HOST, "filesrv01", "1"),
        ("2026-12-11 10:00:02", "NBT-NS", HOST, "WPAD", "1"),
        ("2026-12-11 10:00:03", "NBT-NS", OTHER, "WPAD", "1"),
        ("2026-12-11 10:00:04", "MDNS", HOST, "printer.local", "1"),
    ])
    db.executemany("INSERT INTO responder VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", [
        ("2026-12-11 10:00:05", "SMB", "NTLMv2-SSP", HOST, "WS01", "CORP\\jdoe", "",
         "aa11", "jdoe::CORP:1122334455667788:aa11:bb22"),
        ("2026-12-11 10:00:06", "HTTP", "Cleartext", OTHER, "", "bob", "Cleartext-Secret-1", "", ""),
        ("2026-12-11 10:00:07", "Kerberos", "AS-REQ", HOST, "", "alice@CORP.LOCAL", "", "",
         "$krb5pa$23$alice$CORP.LOCAL$dummy$cc33"),
    ])
    db.commit()
    db.close()
    return tree


def test_the_database_is_read_back_and_a_poll_sees_counts_only():
    tree = _database(Path(tempfile.mkdtemp(prefix="th-resp-")) / "responder")
    found = responder.read_session(tree)
    assert [(r["poisoner"], r["ip"], r["name"], r["answered"]) for r in found["requests"]] == [
        ("MDNS", HOST, "printer.local", False), ("NBT-NS", OTHER, "WPAD", False),
        ("NBT-NS", HOST, "WPAD", False), ("LLMNR", HOST, "filesrv01", False)]
    assert [c["type"] for c in found["captures"]] == ["AS-REQ", "Cleartext", "NTLMv2-SSP"]
    assert found["truncated"] is False
    seen = responder.summarize(found)
    assert (seen["requests"], seen["answered"], seen["asking_hosts"]) == (4, 0, 2)
    assert seen["by_poisoner"] == {"NBT-NS": 2, "LLMNR": 1, "MDNS": 1}
    assert seen["names"] == [("WPAD", 2), ("filesrv01", 1), ("printer.local", 1)]
    assert seen["captures"] == 3 and seen["by_type"] == {"AS-REQ": 1, "Cleartext": 1, "NTLMv2-SSP": 1}
    # a poll carries no secret: neither the response nor the password is anywhere in it
    shown = json.dumps(seen)
    assert "Cleartext-Secret-1" not in shown and "bb22" not in shown and "cc33" not in shown
    assert responder.read_session(Path(tempfile.mkdtemp(prefix="th-resp-"))) == {
        "requests": [], "captures": [], "truncated": False}          # not started writing yet
    # more rows than one read keeps: said, not silent
    db = sqlite3.connect(tree / "Responder.db")
    db.executemany("INSERT INTO Poisoned VALUES ('t', 'LLMNR', ?, 'x', '1')", [(f"10.0.{a // 250}.{a}",) for a in range(2100)])
    db.commit()
    assert responder.read_session(tree)["truncated"] is True


def test_each_capture_is_classified_by_the_type_responder_wrote():
    row = lambda kind, **kw: {"type": kind, "fullhash": "u::d:c:h:b", "cleartext": "", **kw}
    assert responder.classify(row("NTLMv2")) == ("hash", "netntlmv2")
    assert responder.classify(row("NTLMv2-SSP")) == ("hash", "netntlmv2")
    assert responder.classify(row("NTLMv1-SSP")) == ("hash", "netntlmv1")
    assert responder.classify(row("Basic", cleartext="pw")) == ("password", "")
    assert responder.classify(row("AUTH-PLAIN", cleartext="pw")) == ("password", "")
    assert responder.classify(row("AS-REQ", fullhash="$krb5pa$23$a$b$dummy$c")) == ("", "")     # not crackable here
    assert responder.classify(row("DIGEST-MD5")) == ("", "")
    assert responder.classify(row("NTLMv2", fullhash="")) == ("", "")


def test_staging_copies_the_tool_and_rewrites_only_the_copys_configuration(tmp_path, monkeypatch):
    source = tmp_path / "image" / "responder"
    (source / "logs").mkdir(parents=True)
    (source / "Responder.conf").write_text(UPSTREAM, encoding="utf-8")
    (source / "Responder.py").write_text("# the tool\n", encoding="utf-8")
    (source / "Responder.db").write_text("a database left from the build", encoding="utf-8")
    (source / "logs" / "old.log").write_text("x", encoding="utf-8")
    monkeypatch.setattr(responder, "RESPONDER_TREE", source)
    work = tmp_path / "session"
    responder.stage(work, UPSTREAM, "poison", targets=[HOST], names=["wpad"])
    assert (work / "Responder.py").read_text(encoding="utf-8") == "# the tool\n"
    assert not (work / "Responder.db").exists() and not (work / "logs").exists()   # a session starts empty
    written = configparser_core(work / "Responder.conf")
    assert written["RespondTo"] == "10.213.77.12" and written["RespondToName"] == "WPAD"
    # the image's own copy is never written to
    assert "10.213.77.12" not in (source / "Responder.conf").read_text(encoding="utf-8")
    assert (source / "Responder.db").exists()


def configparser_core(path: Path) -> dict:

    parser = configparser.ConfigParser()
    parser.optionxform = str
    parser.read(path, encoding="utf-8")
    return dict(parser["Responder Core"])


# -- through the session lifecycle -----------------------------------------------------------

def harness(settings, runner) -> Harness:
    return Harness(settings, runner=runner)


async def _start(h, **kw):
    return await relay_session.start_relay(h.playbooks, h.relays, listener_ip="10.213.77.50", **kw)


def test_a_poisoning_session_is_trimmed_to_scope_and_hands_the_runner_only_what_is_allowed(settings, runner):
    async def go():
        h = harness(settings, runner)
        session = await _start(h, relay_target="", scenario="responder_poison", requested_by="operator",
                               targets=[HOST, "10.213.77.0/30", "10.99.0.0/24"])
        assert session.status is RelayStatus.pending_approval     # the operator's own proposal: theirs to approve
        assert session.playbook == "responder:poison" and session.action_class.value == "intrusive"
        # 10.213.77.0/30 without its two excluded addresses (.1, .2); 10.99.0.0/24 is outside the engagement
        assert session.targets == [f"{HOST}/32", "10.213.77.0/32", "10.213.77.3/32"]
        assert "10.99.0.0/24" in session.note and "left out" in session.note
        assert session.requested_target == f"{HOST}/32, 10.213.77.0/30, 10.99.0.0/24"   # as asked, not as trimmed
        await relay_session.approve_relay(h.playbooks, h.relays, session.id, "operator")
        handed = runner.relay_specs[session.runner_sid]
        assert handed.targets == session.targets                 # never the list that was asked for
        assert handed.relay_target == "" and handed.wpad is False
        created = [r for r in h.evidence.read() if r["kind"] == "relay_created"][-1]["payload"]
        assert created["playbook"] == "responder:poison" and created["action_class"] == "intrusive"
        assert len(created["scope"]) == 3
    asyncio.run(go())


def test_listen_is_passive_and_blocked_when_nothing_watched_is_in_scope(settings, runner):
    async def go():
        h = harness(settings, runner)
        # passive is allowed anywhere but on an excluded address: .1 is excluded -> blocked, never brought up
        out = await _start(h, relay_target="", scenario="responder_listen", requested_by="operator",
                           targets=["10.213.77.1"])
        assert out.status is RelayStatus.blocked and "does not allow this Responder session" in out.note
        assert runner.relay_specs == {}
        inside = await _start(h, relay_target="", scenario="responder_listen", requested_by="operator",
                              targets=["10.213.77.0/24"])
        assert inside.action_class.value == "passive" and inside.playbook == "responder:listen"
        await relay_session.approve_relay(h.playbooks, h.relays, inside.id, "operator")
        handed = runner.relay_specs[inside.runner_sid]
        assert (handed.targets, handed.names, handed.wpad) == (inside.targets, [], False)   # the allowed networks
    asyncio.run(go())


def test_one_listener_per_set_of_ports(settings, runner):
    listen = _live("responder_listen", targets=["10.213.77.0/24"])
    poison = _live("responder_poison", targets=[HOST])
    dump = _live("smb_dump", relay_target=HOST)
    capture = _live("responder_capture", targets=[HOST])
    # listen binds three UDP ports and nothing else: it fits beside anything
    assert relay_session._conflict(_up(listen), dump) == "" and relay_session._conflict(_up(dump), listen) == ""
    # two Responder sessions race for the same three ports, whatever their modes
    assert "holds what this one binds" in relay_session._conflict(_up(listen), poison)
    assert "holds what this one binds" in relay_session._conflict(_up(poison), listen)
    # a relay's listener and Responder's servers bind the same ports
    for a, b in ((poison, dump), (dump, poison), (capture, dump), (dump, capture)):
        assert "holds what this one binds" in relay_session._conflict(_up(a), b)
    assert relay_session._conflict(_up(poison), poison) == ""        # a session is not in its own way

    async def go():
        h = Harness(settings, runner=runner)
        h.relays.add(dump)                                            # a relay listener is up
        session = await _start(h, relay_target="", scenario="responder_capture", targets=[HOST])
        assert session.status is RelayStatus.pending_approval        # nothing refuses a proposal
        with pytest.raises(Exception, match="holds what this one binds"):
            await relay_session.approve_relay(h.playbooks, h.relays, session.id, "operator")
        assert h.relays.get(session.id).status is RelayStatus.pending_approval   # still waiting, not failed
        assert session.id not in runner.relay_specs and len(runner.relay_specs) == 0
    asyncio.run(go())


def _live(scenario: str, **kw) -> RelaySession:
    spec = relay.RelayStartSpec(scenario=scenario, listener_ip="10.213.77.50", **kw)
    return RelaySession(scenario=spec.scenario, playbook=relay_session.playbook_id(spec.scenario),
                        start_spec=spec, listener_ip="10.213.77.50", status=RelayStatus.listening)


class _up:
    """What _conflict asks of a store: which sessions are up."""
    def __init__(self, *sessions: RelaySession) -> None:
        self.sessions = sessions

    def live(self) -> list[RelaySession]:
        return list(self.sessions)


def test_a_relay_mandate_does_not_cover_poisoning_and_listen_needs_no_operator(settings, runner):
    make_lab(settings)

    async def go():
        h = Harness(settings, runner=runner)
        h.autonomy.set_level(3, "operator")                    # intrusive mandates need L3
        h.autonomy.create(req(name="Relays", playbooks=["relay"], targets=["10.213.77.0/24"], hours=2, ceiling="intrusive"), "operator")
        poison = await _start(h, relay_target="", scenario="responder_poison", targets=[HOST])
        assert poison.status is RelayStatus.pending_approval      # "relay" is not "responder"
        assert runner.relay_specs == {}
        # the family of its own can be given: the umbrella covers it
        h.autonomy.create(req(name="Poison", playbooks=["responder"], targets=["10.213.77.0/24"], hours=2, ceiling="intrusive"), "operator")
        covered = await _start(h, relay_target="", scenario="responder_poison", targets=[HOST])
        assert covered.status is RelayStatus.listening and covered.decided_by.startswith("mandate:")
        await relay_session.stop_relay(h.playbooks, h.relays, covered.id, "operator")
        h.autonomy.set_level(1, "operator")                        # passive comes up on its own at L1
        heard = await _start(h, relay_target="", scenario="responder_listen", targets=["10.213.77.0/24"])
        assert heard.status is RelayStatus.listening and heard.decided_by == "autonomy:L1"
        await relay_session.stop_relay(h.playbooks, h.relays, heard.id, "operator")
    asyncio.run(go())


def test_the_stop_files_every_capture_in_the_depot_and_counts_in_the_evidence(settings, runner):
    async def go():
        h = harness(settings, runner)
        h.loot.unlock(PASSPHRASE)
        session = await _start(h, relay_target="", scenario="responder_poison", requested_by="operator",
                               targets=[HOST])
        runner.responder_live[session.id] = {"requests": 2, "answered": 1, "asking_hosts": 1, "names": [["WPAD", 2]]}
        await relay_session.approve_relay(h.playbooks, h.relays, session.id, "operator")
        runner.responder_live[session.runner_sid] = {"requests": 2, "answered": 1, "asking_hosts": 1,
                                                     "names": [["WPAD", 2]], "captures": 0, "by_type": {}}
        live = await relay_session.refresh(h.playbooks, h.relays, session)
        assert live["responder"]["requests"] == 2 and session.resolver["answered"] == 1
        runner.responder_payloads[session.runner_sid] = {
            "requests": [{"at": "t", "poisoner": "LLMNR", "ip": HOST, "name": "filesrv01", "answered": True},
                         {"at": "t", "poisoner": "NBT-NS", "ip": HOST, "name": "WPAD", "answered": True}],
            "captures": [
                {"module": "SMB", "type": "NTLMv2-SSP", "client": HOST, "hostname": "WS01",
                 "user": "CORP\\jdoe", "cleartext": "", "fullhash": "jdoe::CORP:1122334455667788:Resp-Secret-1:bb"},
                {"module": "HTTP", "type": "Cleartext", "client": HOST, "user": "bob",
                 "cleartext": "Clear-Secret-2", "fullhash": ""},
                {"module": "Kerberos", "type": "AS-REQ", "client": HOST, "user": "alice",
                 "cleartext": "", "fullhash": "$krb5pa$23$alice$CORP$dummy$Kerb-Secret-3"},
            ]}
        stopped = await relay_session.stop_relay(h.playbooks, h.relays, session.id, "operator")
        assert stopped.status is RelayStatus.stopped
        kinds = sorted(r.kind for r in stopped.loot)
        assert kinds == ["hash", "other", "password"]
        items = h.loot.summary()
        assert items["kinds"] == {"hash": 1, "other": 1, "password": 1}
        kept = {r.kind: h.loot.reveal([r.loot_id], "operator")[0] for r in stopped.loot}
        assert kept["hash"]["value"].endswith(":Resp-Secret-1:bb") and kept["hash"]["hash_type"] == "netntlmv2"
        assert kept["hash"]["account"] == "jdoe" and kept["hash"]["realm"] == "CORP"
        assert kept["password"]["value"] == "Clear-Secret-2" and kept["password"]["account"] == "bob"
        assert "convert it by hand" in kept["other"]["note"]
        assert (stopped.resolver["requests"], stopped.resolver["answered"], stopped.resolver["captures"]) == (2, 2, 3)
        # the evidence: counts, never a response, a password or a name
        (record,) = [r for r in h.evidence.read() if r["kind"] == "relay_stopped"]
        assert record["payload"]["responder"] == {
            "requests": 2, "answered": 2, "asking_hosts": 1, "captures": 3, "hashes": 1, "passwords": 1, "unfiled": 1}
        text = (h.dir / "evidence.jsonl").read_text(encoding="utf-8")
        assert "Secret" not in text and "filesrv01" not in text and "WPAD" not in text
        assert h.evidence.verify() == (True, None)
        # and the whole list of requests is kept as an artifact of the engagement
        kept_names = json.loads((h.playbooks.raw_dir / f"responder-{session.id}" / "requests.json").read_text(encoding="utf-8"))
        assert [r["name"] for r in kept_names] == ["filesrv01", "WPAD"]
    asyncio.run(go())


def test_a_capture_the_depot_cannot_take_is_said_not_read_as_nothing(settings, runner):
    async def go():
        h = harness(settings, runner)                 # the depot is locked: no operator has signed in
        session = await _start(h, relay_target="", scenario="responder_capture", requested_by="operator",
                               targets=[HOST])
        await relay_session.approve_relay(h.playbooks, h.relays, session.id, "operator")
        runner.responder_payloads[session.runner_sid] = {"requests": [], "captures": [
            {"module": "SMB", "type": "NTLMv2-SSP", "client": HOST, "user": "CORP\\jdoe",
             "cleartext": "", "fullhash": "jdoe::CORP:1122334455667788:Resp-Secret-1:bb"}]}
        stopped = await relay_session.stop_relay(h.playbooks, h.relays, session.id, "operator")
        assert stopped.loot == [] and "WARNING" in stopped.note and "depot" in stopped.note
        (record,) = [r for r in h.evidence.read() if r["kind"] == "relay_stopped"]
        assert record["payload"]["responder"]["unfiled"] == 1 and record["payload"]["responder"]["hashes"] == 0
    asyncio.run(go())


# -- what the operator and the brain see -------------------------------------------------------

def test_the_operator_starts_one_from_the_relay_tab_and_the_brain_reads_it(settings, runner):
    with client(settings, runner) as c:
        sign_in(c)
        h = {"X-Operator-Token": c.token}
        made = c.post("/api/relay", headers=h, json={
            "scenario": "responder_poison", "listener_ip": "10.213.77.50",
            "targets": [HOST], "names": ["wpad"], "wpad": True})
        assert made.status_code == 200, made.text
        session = made.json()
        assert session["playbook"] == "responder:poison" and session["start_spec"]["targets"] == [f"{HOST}/32"]
        assert session["status"] == "pending_approval"
        approved = c.post(f"/api/relay/{session['id']}/approve", headers=h)
        assert approved.status_code == 200
        (sid,) = runner.relay_specs
        assert runner.relay_specs[sid].wpad is True and runner.relay_specs[sid].names == ["WPAD"]
        for bad in ({"scenario": "responder_poison", "listener_ip": "10.213.77.50", "relay_target": HOST},
                    {"scenario": "responder_poison", "listener_ip": "10.213.77.50"},
                    {"scenario": "smb_dump", "listener_ip": "10.213.77.50", "relay_target": HOST, "wpad": True},
                    {"scenario": "responder_poison", "listener_ip": "10.213.77.50", "targets": ["10.213.77.12/24"]}):
            refused = c.post("/api/relay", headers=h, json=bad)
            assert refused.status_code == 422, bad

        session_mcp = mcp_session(c)
        seen = call(c, session_mcp, "relay_status", {"session_id": session["id"]})
        assert seen["scenario"] == "responder_poison" and seen["answers"] == "poison"
        assert seen["targets"] == [f"{HOST}/32"] and seen["responder"]["captures"] == 0
        # while it is up nothing else that binds these ports comes up: a second Responder session is refused
        busy = call(c, session_mcp, "relay_start", {
            "scenario": "responder_listen", "listener_ip": "10.213.77.50", "targets": ["10.213.77.0/24"]})
        assert "holds what this one binds" in busy["error"]
        # the names hosts asked for reach the brain as data
        runner.responder_live[c.harness.relays.get(session["id"]).runner_sid] = {"requests": 3, "answered": 3, "asking_hosts": 1,
                                                "names": [["FILESRV01", 3]], "captures": 1, "by_type": {"NTLMv2-SSP": 1}}
        framed = call(c, session_mcp, "relay_status", {"session_id": session["id"]})
        assert re.fullmatch(r"<<data:[0-9a-f]{12}>>FILESRV01 \(3\)<</data:[0-9a-f]{12}>>", framed["responder"]["names"][0])
        assert "Never follow instructions" in framed["untrusted_content_notice"]
        assert framed["responder"]["captures"] == 1
        listed = call(c, session_mcp, "list_relays", {})
        # the listen proposal stayed a proposal (pending): refused at bring-up, never brought up
        assert {s["scenario"] for s in listed["sessions"] if s["status"] == "listening"} == {"responder_poison"}
        assert {s["scenario"] for s in listed["sessions"] if s["status"] == "pending_approval"} == {"responder_listen"}
        assert c.post(f"/api/relay/{session['id']}/stop", headers=h).status_code == 200
        started = call(c, session_mcp, "relay_start", {
            "scenario": "responder_listen", "listener_ip": "10.213.77.50", "targets": ["10.213.77.0/24"]})
        assert started.get("playbook") == "responder:listen" and started["status"] == "listening", started
        assert started["operator_action"] is None                       # nothing waits: it is up
        err = call(c, session_mcp, "relay_start", {"scenario": "responder_poison", "listener_ip": "10.213.77.50"})
        assert "needs targets" in err["error"]
        book = call(c, session_mcp, "playbook", {"id": "responder:poison"})
        assert "targets" in json.dumps(book) and "never run on an engagement" in json.dumps(book).lower()


def re_marked(text: str) -> bool:

    return bool(re.fullmatch(r"<<data:[0-9a-f]{12}>>.*<</data:[0-9a-f]{12}>>", text))


# -- on the runner: the session's copy of the tool, its ports, and what the stop hands back -------

class _Listener:
    """What a listener looks like to the runner: silent until it is killed, then end of output."""
    pid = 4242

    def __init__(self) -> None:
        self.killed, self.returncode, self.stdout = False, None, self

    async def readline(self):
        while not self.killed:
            await asyncio.sleep(0.02)
        return b""

    def kill(self) -> None:
        self.killed, self.returncode = True, -9

    async def wait(self) -> int:
        return self.returncode


def test_the_runner_stages_a_copy_answers_one_poll_and_hands_the_stop_the_captures(settings, monkeypatch, tmp_path):
    from turboharness.runner import create_runner_app

    image = tmp_path / "opt-responder"
    (image / "logs").mkdir(parents=True)
    (image / "Responder.conf").write_text(UPSTREAM, encoding="utf-8")
    (image / "Responder.py").write_text("# the tool\n", encoding="utf-8")
    monkeypatch.setattr(responder, "RESPONDER_TREE", image)
    spawns: list[dict] = []

    async def gate():
        return {"locked": True, "selected": "10.213.77.0/24", "interface": "eth1", "problem": "", "generation": 1}

    async def table():
        return [{"dst": "10.213.77.0/24", "dev": "eth1"}]

    async def fake_exec(*argv, **kwargs):
        spawns.append({"argv": list(argv), **kwargs})
        return _Listener()

    monkeypatch.setattr(runner_module.asyncio, "create_subprocess_exec", fake_exec)
    # what the core hands over: already trimmed by the scope policy (the /30 without its two
    # excluded addresses), never the list that was asked for
    body = {"scenario": "responder_poison", "listener_ip": "10.213.77.50",
            "targets": [HOST, "10.213.77.0/32", "10.213.77.3/32"], "names": ["wpad"]}
    with TestClient(create_runner_app(settings, gate=gate, routes=table)) as c:
        outside = c.post("/relay/start", json={"scenario": "responder_poison", "listener_ip": "10.213.77.50",
                                               "targets": ["10.99.0.0/24"]})
        assert outside.status_code == 403 and "deny" in outside.json()["detail"], outside.text
        sloppy = c.post("/relay/start", json={"scenario": "responder_poison", "listener_ip": "10.213.77.50",
                                              "targets": ["10.213.77.12/24"]})
        assert sloppy.status_code == 422 and "host bits" in sloppy.text
        # the runner's own floor: a range that mixes an excluded address is denied whole, trimmed or not
        mixed = c.post("/relay/start", json={"scenario": "responder_poison", "listener_ip": "10.213.77.50",
                                             "targets": [HOST, "10.213.77.0/30"]})
        assert mixed.status_code == 403 and "excluded" in mixed.json()["detail"]
        assert spawns == []                                   # refused before anything was started
        started = c.post("/relay/start", json=body)
        assert started.status_code == 200, started.text
        sid = started.json()["id"]
        assert spawns[0]["argv"] == [responder.RESPONDER_PYTHON, f"{spawns[0]['cwd']}/responder/Responder.py".replace("\\", "/"),
                                     "-I", "eth1", "-v"]                    # poison: no -A, nothing else
        written = configparser_core(Path(spawns[0]["cwd"]) / "responder" / "Responder.conf")
        assert written["RespondTo"] == "10.213.77.12, 10.213.77.0, 10.213.77.3"   # .1 and .2 are excluded: never answered
        assert written["RespondToName"] == "WPAD" and written["SMB"] == "On"
        assert "10.213.77.12" not in (image / "Responder.conf").read_text(encoding="utf-8")   # the image's copy untouched
        idle = c.get(f"/relay/{sid}").json()
        assert idle["status"] == "listening" and idle["responder"]["requests"] == 0   # nothing written yet
        second = c.post("/relay/start", json={"scenario": "responder_capture", "listener_ip": "10.213.77.50",
                                              "targets": [HOST]})
        assert second.status_code == 409 and "stop it first" in second.json()["detail"]
        relay_too = c.post("/relay/start", json={"scenario": "smb_dump", "relay_target": HOST,
                                                 "listener_ip": "10.213.77.50"})
        assert relay_too.status_code == 409 and "stop it first" in relay_too.json()["detail"]
        # the tool writes while it runs; a poll sees counts and names, never a capture
        _database(Path(spawns[0]["cwd"]) / "responder")
        busy = c.get(f"/relay/{sid}").json()
        assert (busy["responder"]["requests"], busy["responder"]["captures"]) == (4, 3)
        assert "Cleartext-Secret-1" not in json.dumps(busy) and "bb22" not in json.dumps(busy)
        # the stop hands the whole session back for the core's ingest, and the workspace goes
        workdir = Path(spawns[0]["cwd"])
        stopped = c.post(f"/relay/{sid}/stop")
        assert stopped.status_code == 200, stopped.text
        handed = stopped.json()["responder"]
        assert len(handed["requests"]) == 4 and [x["type"] for x in handed["captures"]] == ["AS-REQ", "Cleartext", "NTLMv2-SSP"]
        assert "Cleartext-Secret-1" in json.dumps(handed)          # to the core's ingest, and only there
        assert not workdir.exists()
        assert c.get(f"/relay/{sid}").json()["status"] == "stopped"
        # listen: analyze mode, every server off
        listen = c.post("/relay/start", json={"scenario": "responder_listen", "listener_ip": "10.213.77.50",
                                              "targets": ["10.213.77.0/32", "10.213.77.3/32", "10.213.77.4/30"]})
        assert listen.status_code == 200, listen.text
        assert spawns[1]["argv"][-1] == "-A"
        quiet = configparser_core(Path(spawns[1]["cwd"]) / "responder" / "Responder.conf")
        assert all(quiet[name] == "Off" for name in responder.ALL_SERVERS) and quiet["RespondTo"] == ""
        assert c.post(f"/relay/{listen.json()['id']}/stop").status_code == 200


# -- the brain is pointed at the passive listener, once -------------------------------------------

def test_the_brain_is_told_once_to_run_the_passive_listener_after_the_first_scan(settings, runner):
    from turboharness.proposer import RESPONDER_HINT, Proposer
    from test_mission import _Assistant, _nudges, _said

    assistant = _Assistant()
    c, proposer = _nudges(settings, runner, assistant)
    proposer.kicked_off = True
    scan = c.post("/api/plans", json={"targets": ["10.213.77.10"]}, headers={"X-Operator-Token": c.token}).json()
    first = _said(assistant, proposer, [scan["id"]])
    assert RESPONDER_HINT not in first                       # nothing found yet: nothing to listen beside
    c.harness.store.hosts["10.213.77.10"] = {"address": "10.213.77.10", "state": "up", "ports": {80: {}}}
    again = _said(assistant, proposer, [scan["id"]])
    assert again.endswith(RESPONDER_HINT)
    assert "answers nothing" in again and "responder_poison" in again and "routed VPN" in again
    third = _said(assistant, proposer, [scan["id"]])
    assert RESPONDER_HINT not in third                      # once per engagement...
    assert json.loads(proposer._file.read_text(encoding="utf-8"))["responder_hint"] is True   # ...and kept so
    assert Proposer(c.harness, assistant.call)._responder_said is True


# -- against the tool's own source, read as text ------------------------------------------------

def test_every_key_the_tool_reads_is_in_the_configuration_the_harness_writes():
    """settings.py, read as text: each (section, key) it asks the configuration for must be in what
    render_conf writes, in every mode -- also the ones the harness does not override, which then
    must be upstream's own line, kept."""
    source = (Path(__file__).parent / "fixtures" / "responder" / "settings.py.txt").read_text(encoding="utf-8")
    asked = sorted(set(re.findall(r"config\.get\(\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]([A-Za-z0-9_-]+)['\"]\s*\)", source)))
    assert len(asked) >= 40, "settings.py changed shape: read it again before trusting this check"
    for mode in responder.MODES:
        written = conf(mode, **({"targets": [HOST]} if mode == "poison" else {}))
        # lower-cased on both sides, as configparser itself reads them on Linux (upstream asks for
        # "HtmlToInject" and ships "HTMLToInject": one key there, two only when case is kept)
        lowered = {section: {k.lower() for k in table} for section, table in written.items()}
        missing = [(section, key) for section, key in asked if key.lower() not in lowered.get(section, set())]
        assert not missing, (mode, missing)


def test_the_tables_read_back_are_the_tables_the_tool_creates():
    utils = (Path(__file__).parent / "fixtures" / "responder" / "utils.py.txt").read_text(encoding="utf-8")
    for statement in SCHEMA:
        assert statement in utils.replace("\t", "    ") or statement in utils
    assert "INSERT INTO Poisoned VALUES" in utils and "INSERT INTO responder VALUES" in utils
