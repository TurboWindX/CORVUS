"""adidnsdump (dns_records) and pyGPOAbuse (gpo_abuse): the argument vectors are the ones the tools
document (checked by the tool-usage manifest), the parsers read the tools' own lines and files, a
GPO write never runs without a command and never appends with -f, the write stays and the plan
carries the command that removes the task, and the login reaches the runner and nothing else."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from turboharness.api import app as _app  # noqa: F401
from turboharness.policy.scope import ActionClass
from turboharness.runner import create_runner_app
from turboharness.tools import dnsrecords, gpoabuse

from conftest import FakeRunner
from test_api import PASSPHRASE, call, client, mcp_session, sign_in
from test_mission import settle

DC, DOMAIN = "10.213.77.11", "north.sevenkingdoms.local"
LOGIN = "Snow-Winterfel1"
GPO = "{6F8BD644-2C29-418C-93F1-FE926F91F6B4}"
GUID = "6F8BD644-2C29-418C-93F1-FE926F91F6B4"
COMMAND = "net user th_backup Backup-Pass99 /add"

DNS_OUT = "type,name,value\nA,winterfell,192.168.56.11\nA,@,192.168.56.11\nCNAME,kingslanding,winterfell.north.sevenkingdoms.local\n?,DomainDnsZones,?\n"
GPO_ADD_OUT = "[*] Resolving GPO id 6F8BD644...\n[+] Version updated\n[+] ScheduledTask TASK_A1B2 created!\n"


def _dns(**extra) -> dnsrecords.DnsRecordsRequest:
    return dnsrecords.DnsRecordsRequest(**{"dc_ip": DC, "domain": DOMAIN, "username": "jon.snow",
                                           "password": LOGIN, **extra})


def _gpo(**extra) -> gpoabuse.GpoAbuseRequest:
    return gpoabuse.GpoAbuseRequest(**{"operation": "add", "dc_ip": DC, "domain": DOMAIN,
                                       "username": "samwell.tarly", "password": LOGIN, "gpo_id": GPO,
                                       "command": COMMAND, **extra})


def test_the_dns_vector_is_adidnsdumps():
    argv = dnsrecords.build_dns_argv(_dns(resolve=True, srv=True), mask=True)
    assert argv == ["adidnsdump.py", DC, "-u", "NORTH\\jon.snow", "-p", "********", "--outfile", "records.csv",
                    "-r", "--srv"]
    assert dnsrecords.render_dns_command(_dns(zone="north.sevenkingdoms.local")).endswith("--zone north.sevenkingdoms.local")
    assert "--forest" in dnsrecords.build_dns_argv(_dns(forest=True))
    hashed = dnsrecords.build_dns_argv(_dns(password=None, nt_hash="a" * 32), mask=True)
    assert hashed[5] == "********" and dnsrecords.build_dns_argv(_dns(password=None, nt_hash="a" * 32))[5].endswith(":" + "a" * 32)
    assert _dns().action_class() is ActionClass.auth_traverse


def test_what_the_dns_request_refuses():
    _dns()
    for bad in ({"password": None}, {"nt_hash": "zz"}, {"lm_hash": "a" * 32},
                {"forest": True, "zone": "x"}, {"zone": "a b"}, {"dc_ip": "dc01.corp.example"},
                {"domain": "north"}, {"ccache_b64": "BUckSQ=="}):
        with pytest.raises(ValidationError):
            _dns(**bad)


def test_the_dns_parser_reads_the_file_and_names_an_empty_run():
    parsed = dnsrecords.parse_dns_records(DNS_OUT)
    assert parsed["count"] == 4 and parsed["by_type"] == {"A": 2, "CNAME": 1, "?": 1} and parsed["hidden"] == 1
    assert parsed["records"][0] == {"type": "A", "name": "winterfell", "value": "192.168.56.11"}
    assert parsed["error"] is None
    refused = dnsrecords.parse_dns_records("", "[!] Could not bind with specified credentials: bad password")
    assert refused["count"] == 0 and "Could not bind" in refused["error"]
    assert dnsrecords.parse_dns_records("garbage,line,here")["error"] == "adidnsdump wrote no record"


def test_the_gpo_vector_never_carries_f_and_the_cleanup_is_its_inverse():
    masked = gpoabuse.render_gpo_command(_gpo(scope="user", taskname="TH task", powershell=True))
    assert masked.startswith(f"pygpoabuse north/samwell.tarly:******** -dc-ip {DC} -gpo-id {GUID} -user ")
    assert "-command net user th_backup Backup-Pass99 /add -taskname TH task -powershell" in masked
    assert LOGIN not in masked and "-f" not in masked.split()
    plain = gpoabuse.build_gpo_argv(_gpo())
    assert plain[1] == f"north/samwell.tarly:{LOGIN}"                  # the real argv carries the login
    assert gpoabuse.cleanup_command(_gpo()) == (
        f"pygpoabuse north/samwell.tarly:******** -dc-ip {DC} -gpo-id {GUID} --cleanup")
    assert gpoabuse.cleanup_command(_gpo(scope="user")).endswith("-user --cleanup")
    by_name = gpoabuse.build_gpo_argv(_gpo(gpo_id=None, gpo_name="Default Domain Policy"), mask=True)
    assert by_name[by_name.index("-gpo-name") + 1] == "Default Domain Policy"
    hashed = gpoabuse.build_gpo_argv(_gpo(password=None, nt_hash="b" * 32), mask=True)
    assert hashed[1] == "north/samwell.tarly" and hashed[hashed.index("-hashes") + 1] == "********"
    record = gpoabuse.gpo_change_record(_gpo(), "TASK_A1B2")
    assert record["kind"] == "gpo_scheduled_task" and record["reverted"] is False
    assert record["object"] == f"{DOMAIN}\\Policies\\{GPO}\\Machine\\Preferences\\ScheduledTasks\\ScheduledTasks.xml"
    assert record["revert_hint"].endswith("--cleanup")
    assert _gpo().action_class() is ActionClass.intrusive


def test_what_the_gpo_request_refuses():
    _gpo()
    refused = 0
    for bad in ({"command": None},                   # never the tool's default: a public password
                {"gpo_id": None}, {"gpo_id": "not-a-guid"},
                {"gpo_id": None, "gpo_name": "Default Domain Policy", "gpo_id2": 1} if False else {"gpo_name": "x"},
                {"command": "calc`whoami`"}, {"command": "a\nb"}, {"password": None},
                {"operation": "cleanup"}, {"taskname": "a/b"}, {"description": "two\nlines"},
                {"force": True}, {"ccache_b64": "BUckSQ=="}):
        with pytest.raises(ValidationError):
            _gpo(**bad)
        refused += 1
    assert refused == 12
    gpoabuse.GpoAbuseRequest(**{**_gpo().model_dump(), "operation": "cleanup", "command": None})   # cleanup is fine


def test_the_gpo_parsers_read_the_tools_own_lines():
    assert gpoabuse.parse_gpo_add(GPO_ADD_OUT) == {"operation": "add", "created": True, "task": "TASK_A1B2", "error": None}
    exists = gpoabuse.parse_gpo_add("[x] The GPO already includes a ScheduledTasks.xml.\n[x] Use -f to append to ScheduledTasks.xml\n")
    assert exists["created"] is False and "does not force" in exists["error"]
    rights = gpoabuse.parse_gpo_add("[x] This user doesn't seem to have the necessary rights\n")
    assert "necessary rights" in rights["error"]
    assert gpoabuse.parse_gpo_add("[x] An error occurred. Use -vv for more details\n")["created"] is False
    ok = gpoabuse.parse_gpo_cleanup("[*] Deleted north/Policies/{x}/Machine/Preferences/ScheduledTasks/ScheduledTasks.xml\n[+] cleanup successful\n")
    assert ok == {"operation": "cleanup", "removed": True, "error": None}
    assert "XML delete failed" in gpoabuse.parse_gpo_cleanup("[x] XML delete failed: STATUS_OBJECT_NAME_NOT_FOUND\n")["error"]


# -- the runner jobs: the real coroutines, the tools' output and files faked -------------------------
class _Proc:
    returncode = 0

    def __init__(self, text: str):
        self._out = text.encode("utf-8")

    async def communicate(self):
        return self._out, b""


def _runner(settings, monkeypatch, answer):
    import turboharness.runner as runner_module

    async def fake_exec(*argv, **kwargs):
        from pathlib import Path
        return _Proc(answer(list(argv), Path(kwargs["cwd"])))

    monkeypatch.setattr(runner_module.asyncio, "create_subprocess_exec", fake_exec)
    locked = {"locked": True, "selected": "10.213.77.0/24", "interface": "eth1", "problem": "", "generation": 1}

    async def gate():
        return locked

    async def table():
        return [{"dst": "10.213.77.0/24", "dev": "eth1"}]

    return create_runner_app(settings, gate=gate, routes=table)


def _finish(c, path, body):
    posted = c.post(path, json=body)
    assert posted.status_code == 200, posted.text
    for _ in range(200):
        state = c.get(f"/jobs/{posted.json()['id']}").json()
        if state["status"] != "running":
            break
    return state


def _write_dns(argv, cwd):
    assert argv[0] == "adidnsdump.py" and argv[argv.index("-p") + 1] == LOGIN
    (cwd / Path(argv[argv.index("--outfile") + 1]).name).write_text(DNS_OUT, encoding="utf-8")
    return "[-] Connecting to host...\n[-] Binding to host\n[+] Bind OK\n[+] Found 4 records, saving to records.csv\n"


def test_the_runner_reads_the_file_the_tool_wrote(settings, monkeypatch):
    with TestClient(_runner(settings, monkeypatch, _write_dns)) as c:
        state = _finish(c, "/dns_records", {"dc_ip": DC, "domain": DOMAIN, "username": "jon.snow",
                                            "password": LOGIN, "resolve": True})
    assert state["status"] == "done", state.get("stderr")
    assert state["dns_records"]["count"] == 4 and state["dns_records"]["records"][0]["name"] == "winterfell"
    assert LOGIN not in " ".join(state["argv"])                       # the job's command is masked
    assert state["argv"][-1] == "-r"


def test_the_runner_fails_a_dns_job_where_no_file_came(settings, monkeypatch):
    def refused(argv, cwd):
        return "[!] Could not bind with specified credentials: SESSION_ERROR\n"
    with TestClient(_runner(settings, monkeypatch, refused)) as c:
        state = _finish(c, "/dns_records", {"dc_ip": DC, "domain": DOMAIN, "username": "jon.snow",
                                            "password": LOGIN})
    assert state["status"] == "failed" and "Could not bind" in state["stderr"]


def test_the_runner_leaves_the_gpo_write_in_place_and_names_its_inverse(settings, monkeypatch):
    seen: list = []

    def add(argv, cwd):
        seen.append(argv)
        return GPO_ADD_OUT
    with TestClient(_runner(settings, monkeypatch, add)) as c:
        state = _finish(c, "/gpo_abuse", {"operation": "add", "dc_ip": DC, "domain": DOMAIN,
                                          "username": "samwell.tarly", "password": LOGIN, "gpo_id": GPO,
                                          "command": COMMAND})
    assert state["status"] == "done", state.get("stderr")
    (argv,) = seen
    assert argv[0] == "pygpoabuse" and argv[1].endswith(":" + LOGIN) and "-f" not in argv and "--cleanup" not in argv
    got = state["gpo_abuse"]
    assert got["created"] and got["task"] == "TASK_A1B2" and got["left_open"]
    assert got["change"]["reverted"] is False and got["manual_revert"].endswith("--cleanup")
    assert LOGIN not in " ".join(state["argv"]) and LOGIN not in str(got)


def test_the_runner_fails_a_gpo_job_on_the_tools_exit_zero_failure(settings, monkeypatch):
    def refused(argv, cwd):
        return "[x] The GPO already includes a ScheduledTasks.xml.\n[x] Use -f to append to ScheduledTasks.xml\n"
    with TestClient(_runner(settings, monkeypatch, refused)) as c:
        state = _finish(c, "/gpo_abuse", {"operation": "add", "dc_ip": DC, "domain": DOMAIN,
                                          "username": "samwell.tarly", "password": LOGIN, "gpo_id": GPO,
                                          "command": COMMAND})
    assert state["status"] == "failed" and "does not force" in state["stderr"]


# -- through the stack ------------------------------------------------------------------------------
def _h(c):
    return {"X-Operator-Token": c.token}


def _login(c, account="jon.snow") -> str:
    return c.post("/api/loot", json={"kind": "password", "value": LOGIN, "account": account,
                                     "realm": DOMAIN}, headers=_h(c)).json()["id"]


def test_through_the_stack(settings, runner):
    async def dns_answer(request):
        return dnsrecords.parse_dns_records(DNS_OUT)

    async def gpo_answer(request):
        out = gpoabuse.parse_gpo(request, GPO_ADD_OUT if request.operation.value == "add"
                                 else "[*] Deleted x\n[+] cleanup successful\n")
        if request.operation.value == "add" and out["created"]:
            out["manual_revert"] = gpoabuse.cleanup_command(request)
            out["change"] = gpoabuse.gpo_change_record(request, out["task"])
            out["left_open"] = True
        return out
    runner.run_dns_records, runner.run_gpo_abuse = dns_answer, gpo_answer
    with client(settings, runner) as c:
        sign_in(c)
        c.harness.loot.unlock(PASSPHRASE)
        read = c.post("/api/dns_records", json={"dc_ip": DC, "domain": DOMAIN, "username": "jon.snow",
                                                "credential_id": _login(c)}, headers=_h(c)).json()
        assert read["status"] == "pending_approval" and read["action_class"] == "auth_traverse"
        c.post(f"/api/plans/{read['id']}/approve", headers=_h(c))
        settle(c, read["id"])
        done = c.get(f"/api/plans/{read['id']}").json()
        assert done["status"] == "done", done.get("note")
        assert done["steps"][0]["result"]["count"] == 4 and done["steps"][0]["result"]["records"][1]["name"] == "@"
        assert "came_back_empty" not in done["steps"][0]["result"]
        (csv,) = list(Path(c.harness.dir).rglob("dns_records.csv"))
        assert "A,winterfell,192.168.56.11" in csv.read_text(encoding="utf-8")

        made = c.post("/api/gpo_abuse", json={"operation": "add", "dc_ip": DC, "domain": DOMAIN,
                                              "username": "samwell.tarly", "credential_id": _login(c, "samwell.tarly"),
                                              "gpo_id": GUID, "command": COMMAND}, headers=_h(c))
        assert made.status_code == 200, made.text
        plan = made.json()
        assert plan["status"] in ("pending_approval", "approved") and plan["action_class"] == "intrusive"
        assert "********" in plan["steps"][0]["command"] and LOGIN not in str(plan) and COMMAND in str(plan)
        c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
        settle(c, plan["id"])
        written = c.get(f"/api/plans/{plan['id']}").json()
        assert written["status"] == "done", written.get("note")
        got = written["steps"][0]["result"]
        assert got["created"] and got["left_open"] and got["task"] == "TASK_A1B2" and got["gpo"] == GUID
        assert "Changed, and left so on purpose" in written["note"] and "operation cleanup" in written["note"]
        assert "NOT" in written["note"] and COMMAND in written["note"]        # what cleanup does not undo, named
        evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
        state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
        assert LOGIN not in evidence + state + str(written)

        clean = c.post("/api/gpo_abuse", json={"operation": "cleanup", "dc_ip": DC, "domain": DOMAIN,
                                               "username": "samwell.tarly", "credential_id": _login(c, "samwell.tarly"),
                                               "gpo_id": GUID}, headers=_h(c)).json()
        c.post(f"/api/plans/{clean['id']}/approve", headers=_h(c))
        settle(c, clean["id"])
        cleared = c.get(f"/api/plans/{clean['id']}").json()
        assert cleared["steps"][0]["result"]["removed"] and "NOT undone" in cleared["note"]

        # a GPO write never exists without a command, and neither accepts a made-up field
        assert c.post("/api/gpo_abuse", json={"operation": "add", "dc_ip": DC, "domain": DOMAIN,
                                              "username": "a", "credential_id": "x", "gpo_id": GUID},
                      headers=_h(c)).status_code == 422
        assert c.post("/api/gpo_abuse", json={"operation": "add", "dc_ip": DC, "domain": DOMAIN, "username": "a",
                                              "credential_id": "x", "gpo_id": GUID, "command": "whoami", "force": True},
                      headers=_h(c)).status_code == 422
        outside = c.post("/api/dns_records", json={"dc_ip": "192.0.2.9", "domain": DOMAIN, "username": "jon.snow",
                                                   "credential_id": _login(c)}, headers=_h(c)).json()
        assert outside["status"] in ("blocked", "pending_approval") and "scope" in outside
        asked = call(c, mcp_session(c), "gpo_abuse", {"operation": "add", "dc_ip": DC, "domain": DOMAIN,
                                                      "username": "samwell.tarly", "gpo_id": GUID,
                                                      "credential_id": _login(c, "samwell.tarly"), "command": COMMAND})
        assert asked.get("plan_id") and asked.get("status") == "pending_approval", asked
        bad = call(c, mcp_session(c), "dns_records", {"dc_ip": DC, "domain": DOMAIN, "username": "jon.snow",
                                                      "credential_id": "nope"})
        assert "error" in bad and FakeRunner
