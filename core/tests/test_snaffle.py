"""tools/snaffle.py and the runner's job, then the plan end to end.

The result lines in the fixtures are pysnaffler's own format, read from its source (v0.0.4,
cmd/proxy... / pysnaffler/scanner.py, SnafflerResult.to_line) and from asysocks' scanner that
writes them: nine tab-separated columns, then the text around the match, ending in CRLF. No SMB
server was available to this file: what a real share yields, and what a refused Windows login
writes to the error file, are for the lab.
"""

from __future__ import annotations

import base64
import hashlib
import json
import datetime
import time
import sys
from pathlib import Path
from urllib.parse import unquote, urlparse

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

# importing the API makes every acting tool available
from turboharness.api import app as _app  # noqa: F401
import turboharness.runner as runner_module
from turboharness.policy.scope import ActionClass
from turboharness.runner import create_runner_app
from turboharness.tools import snaffle, tickets
from turboharness.workers import CROW_NEVER

from test_api import PASSPHRASE, call, client, mcp_session, sign_in
from test_mission import settle

HOSTS = ["10.213.77.10", "10.213.77.11"]
PY_, TOOL = "/opt/impacket/bin/python", "/app/src/turboharness/shareclass.py"   # CORVUS's own classifier, on impacket's python
NAMED = ["SYSVOL", "NETLOGON", "ADMIN$", "C$", "file server's share"]   # shares a plan names: a dollar and a space in them
B = chr(92)  # a backslash, spelled once
STAMP = "2026-01-06T11:42:59.123456"
WHEN = "2025-01-01T00:00:00"


def _line(kind: str, triage: str, rule: str, size: str, unc: str, context: str = "") -> str:
    """A line as the tool writes it: time, kind, triage, rule, the literal R, size, size human,
    last write, the UNC path, the text around the match."""
    human = f"{int(size) // 1024} KB" if size.isdigit() and int(size) >= 1024 else f"{size} B"
    return f"{STAMP}\t{kind}\t{triage}\t{rule}\tR\t{size}\t{human}\t{WHEN}\t{unc}\t{context}\r\n"


SCRIPT = B * 2 + "10.213.77.10" + B + "SYSVOL" + B + "scripts" + B + "reset.ps1"
KEEP = B * 2 + "10.213.77.11" + B + "Users" + B + "admin" + B + "vault.kdbx"
CONTEXT = '$pass = "Sn@ffled-Pass-99"' + B + "r"

LINES = [
    _line("[File]", "Red", "PasswordInScript", "120", SCRIPT, CONTEXT),
    _line("[File]", "Black", "KeePassFile", "2048", KEEP),
    _line("[File]", "Yellow", "InterestingName", "10", B * 2 + "10.213.77.10" + B + "C$" + B + "notes.txt"),
    _line("[Share]", "Green", "ShareNameMatch", "0", B * 2 + "10.213.77.10" + B + "Users$"),
    _line("[Dir]", "Black", "BackupDir", "0", B * 2 + "10.213.99.5" + B + "backups"),  # not a host that was asked for
]


# Two lines the tool the plan ran then really wrote (2026-12-11, on the lab's share server): a
# connection string in a
# web.config and a keystore by its extension. Never edit these by hand.
REAL_LINES = [
    "2026-12-11T18:11:16.810246\t[File]\tYellow\tKeepDbConnStringPw\tR\t63\t63.0B\t"
    "2026-12-11T18:09:30.126642\t\\\\172.31.0.2\\scripts\\web.config\t"
    'connectionString="Server=dc01;User Id=sa;Password=Sql-Pass-9;"\\n\r\n',
    "2026-12-11T18:11:16.816919\t[File]\tBlack\tKeepPassMgrsByExtension\tR\t300\t300.0B\t"
    "2026-12-11T18:09:30.130642\t\\\\172.31.0.2\\Users\\admin\\vault.kdbx\t\r\n",
]


def _req(**login) -> snaffle.SnaffleRequest:
    base = dict(hosts=list(HOSTS), username="jdoe", domain="corp.example", password="P@ss:w/d%41 x")
    base.update(login)
    return snaffle.SnaffleRequest(**base)


# -- the command line -------------------------------------------------------------------------------


def test_one_run_for_all_the_hosts_with_results_and_downloads_in_the_workspace():
    argv = snaffle.build_argv(_req(), out_dir="/ws/out", base="/ws/dl")
    assert argv[:2] == [PY_, TOOL]
    assert argv[-len(HOSTS):] == HOSTS
    assert "-k" not in argv and "-d" not in argv and "-l" not in argv  # nothing kept, no dry run, no file list
    assert argv[argv.index("-o") + 1] == "/ws/out" and argv[argv.index("-b") + 1] == "/ws/dl"
    assert "-e" in argv and "--no-progress" in argv
    # without --chars-*-match the last column (the text around a match) is empty: ask for a bounded piece of it
    assert argv[argv.index("--chars-before-match") + 1] == str(snaffle.CONTEXT_CHARS)
    shown = snaffle.render_command(_req())
    assert shown.startswith(f"{PY_} {TOOL} --no-progress -e ") and shown.endswith(f"********@{HOSTS[0]} {HOSTS[0]} {HOSTS[1]}")
    assert "P@ss" not in shown
    assert snaffle.ACTION_CLASS is ActionClass.auth_traverse


def test_the_shares_can_be_named_and_otherwise_the_hosts_own_lists_are_walked():
    argv = snaffle.build_argv(_req(shares=NAMED), out_dir="/ws/out", base="/ws/dl")
    # one argument, comma-separated as the classifier takes it, among the options and before the URL
    assert argv[argv.index("--shares") + 1] == "SYSVOL,NETLOGON,ADMIN$,C$,file server's share"
    assert argv.index("--shares") < argv.index("-b") < argv.index(_req(shares=NAMED).url())
    assert "--shares" not in snaffle.build_argv(_req(), out_dir="/ws/out", base="/ws/dl")
    spec = snaffle.SnaffleSpec(hosts=HOSTS, username="jdoe", credential_id="loot-1", shares=[" sysvol ", "C$"])
    assert spec.shares == ["sysvol", "C$"] and spec.to_request(password="x").shares == ["sysvol", "C$"]
    assert snaffle.SnaffleSpec(hosts=HOSTS, username="jdoe", credential_id="loot-1").shares is None
    # the command line joins the names with commas, and the shell-free argv still has them whole
    shown = snaffle.render_command(_req(shares=NAMED))
    assert "--shares SYSVOL,NETLOGON,ADMIN$,C$,file server's share -b " in shown
    # what a share cannot be called here
    too_many = ["s%d" % n for n in range(snaffle.MAX_SHARES + 1)]
    for bad in ([], ["a,b"], ["a" + B], ["a/b"], ["a\tb"], ["a\nb"], ["-x"], ["SYSVOL", "sysvol"], ["x" * 81], too_many):
        with pytest.raises(ValidationError) as refused:
            snaffle.SnaffleSpec(hosts=HOSTS, username="jdoe", credential_id="loot-1", shares=bad)
        assert ("shares",) in [tuple(err["loc"][:1]) for err in refused.value.errors()], bad
    with pytest.raises(ValidationError):
        snaffle.SnaffleRequest(hosts=HOSTS, username="jdoe", password="x", shares=["a" + B])


def test_the_login_is_one_percent_encoded_field_that_asyauth_decodes_whole():
    """asyauth runs every part of the URL through urllib.parse.unquote (0.0.26), so the password is
    quoted with nothing left safe: every character it may hold comes back as it went in."""
    url = _req().url()
    parts = urlparse(url)
    assert parts.scheme == "smb2+ntlm-password" and parts.hostname == HOSTS[0]
    assert unquote(parts.username) == "corp.example" + B + "jdoe"
    assert unquote(parts.password) == "P@ss:w/d%41 x"
    nt = _req(password=None, nt_hash="ab" * 16)
    assert nt.url() == f"smb2+ntlm-nt://corp.example{jdoe_separator()}jdoe:{'ab' * 16}@{HOSTS[0]}"
    assert nt.url(mask=True).count("********") == 1 and "ab" * 16 not in nt.url(mask=True)
    local = snaffle.SnaffleRequest(hosts=HOSTS, username="administrator", password="Local-1").url()
    assert local.startswith("smb2+ntlm-password://administrator:")
    assert snaffle._SAFE_ARG.match("ab" * 16)  # the hash form is a structural argument; the URL never is checked


def jdoe_separator() -> str:
    return B


def test_the_login_rules():
    with pytest.raises(ValidationError, match="exactly one of"):
        snaffle.SnaffleRequest(hosts=HOSTS, username="jdoe")
    with pytest.raises(ValidationError, match="each host once"):
        snaffle.SnaffleRequest(hosts=[HOSTS[0], HOSTS[0]], username="jdoe", password="x")
    with pytest.raises(ValidationError, match="min_triage"):
        snaffle.SnaffleSpec(hosts=HOSTS, username="jdoe", credential_id="loot-1", min_triage="purple")
    with pytest.raises(ValidationError, match="IP address"):
        snaffle.SnaffleSpec(hosts=["ws01.corp.example"], username="jdoe", credential_id="loot-1")
    with pytest.raises(ValidationError):
        snaffle.SnaffleSpec(hosts=[f"10.213.77.{n}" for n in range(20)], username="jdoe", credential_id="loot-1")
    # the request model decides which kinds of secret the tool takes: a key or a ticket is not one
    with pytest.raises(ValidationError):
        snaffle.SnaffleSpec(hosts=HOSTS, username="jdoe", credential_id="loot-1").to_request(aes_key="cd" * 32)
    with pytest.raises(ValidationError):
        snaffle.SnaffleSpec(hosts=HOSTS, username="jdoe", credential_id="loot-1").to_request(
            use_ccache=True, ccache_b64="BIQIBAA==")


# -- reading what the share classifier writes ---------------------------------------------------------


def test_a_result_line_is_read_by_what_it_says():
    hit = snaffle.parse_line(LINES[0])
    assert (hit["kind"], hit["triage"], hit["rule"], hit["host"], hit["share"], hit["path"]) == (
        "file", "Red", "PasswordInScript", "10.213.77.10", "SYSVOL", "scripts" + B + "reset.ps1")
    assert hit["size"] == "120" and hit["last_write"] == WHEN and hit["manual_pull"] is False
    assert hit["context"] == '$pass = "Sn@ffled-Pass-99"'  # the tool's `\r` became a space
    keep = snaffle.parse_line(LINES[1])
    assert keep["triage"] == "Black" and keep["manual_pull"] is True and keep["context"] == ""
    assert snaffle.parse_line(LINES[3])["kind"] == "share" and snaffle.parse_line(LINES[4])["kind"] == "dir"
    assert snaffle.parse_line("Snaffler\tTotal files downloaded: 3\r\n") is None
    assert snaffle.parse_line(STAMP + "\t[File]\tUrgent\tR\tR\t1\t1 B\t\t\\\\h\\s\\f\t\r\n") is None  # no such triage
    assert snaffle.parse_line(STAMP + "\t[File]\tRed\tR\t1\t1 B\t\t\tshare-only\t\r\n") is None         # not a UNC path


def test_the_hits_are_split_into_metadata_and_sealed_text():
    out = snaffle.collect(LINES, hosts=set(HOSTS), min_triage="yellow", max_hits=300)
    assert [(h["host"], h["triage"]) for h in out["hits"]] == [
        ("10.213.77.10", "Red"), ("10.213.77.11", "Black"), ("10.213.77.10", "Yellow")]
    assert out["counts"] == {"Black": 2, "Red": 1, "Yellow": 1, "Green": 1, "Gray": 0}  # counted, kept or not
    assert out["total"] == 5 and out["eligible"] == 3 and out["truncated"] is False
    # no text of the share travels with a hit
    assert "Sn@ffled" not in json.dumps(out["hits"])
    script = out["records"][0]
    assert script["kind"] == "file" and "Sn@ffled-Pass-99" in script["value"] and script["label"] == SCRIPT
    assert script["tags"] == ["triage:red", "snaffle"] and script["meta"]["rule"] == "PasswordInScript"
    assert script["valid"] is False and script["found_on"] == ["10.213.77.10"]
    keystore = out["records"][1]
    assert keystore["kind"] == "file" and keystore["value"] == "" and "manual_pull" in keystore["tags"]
    assert out["records"][2]["kind"] == "file" and out["records"][2]["tags"] == ["triage:yellow", "snaffle"]
    # the lowest triage asked for is honoured, and a cut-off run says so
    red = snaffle.collect(LINES, hosts=set(HOSTS), min_triage="red", max_hits=300)
    assert [h["triage"] for h in red["hits"]] == ["Red", "Black"] and red["counts"]["Yellow"] == 1
    cut = snaffle.collect(LINES, hosts=set(HOSTS), min_triage="yellow", max_hits=1)
    assert len(cut["hits"]) == 1 and cut["eligible"] == 3 and cut["truncated"] is True


def test_the_lines_the_tool_really_wrote_are_read_as_the_tool_meant_them():
    out = snaffle.collect(REAL_LINES, hosts={"172.31.0.2"}, min_triage="yellow", max_hits=300)
    config, keystore = out["hits"]
    assert (config["triage"], config["rule"], config["size"], config["share"], config["path"]) == (
        "Yellow", "KeepDbConnStringPw", "63", "scripts", "web.config")
    assert config["last_write"] == "2026-12-11T18:09:30.126642" and config["host"] == "172.31.0.2"
    assert keystore["triage"] == "Black" and keystore["manual_pull"] is True and keystore["size"] == "300"
    assert out["records"][0]["value"] == 'connectionString="Server=dc01;User Id=sa;Password=Sql-Pass-9;"'
    assert out["records"][1]["value"] == "" and out["counts"] == {"Black": 1, "Red": 0, "Yellow": 1, "Green": 0, "Gray": 0}


def test_the_two_files_are_found_under_the_directory_the_tool_was_given(tmp_path: Path):
    out = tmp_path / "out"
    out.mkdir()
    # newline="": the tool's own line ends (CRLF) reach the reader as they are on any system
    with open(out / "Snaffler_20260106_114259.tsv", "w", encoding="utf-8", newline="") as handle:
        handle.write("".join(LINES))
    with open(out / "Snaffler_error_20260106_114259.tsv", "w", encoding="utf-8", newline="") as handle:
        handle.write("10.213.77.10\tSMBConnectionError: logon failure\r\n")
    (out / "unrelated.txt").write_text("not a result", encoding="utf-8")
    lines, errors = snaffle.read_results(out)
    assert len(lines) == 5 and errors == ["10.213.77.10\tSMBConnectionError: logon failure"]
    assert snaffle.read_results(tmp_path / "nowhere") == ([], [])


# -- through the real runner app --------------------------------------------------------------------


class _Proc:
    def __init__(self, stdout: str, returncode: int = 0, stderr: str = ""):
        self.returncode = returncode
        self._out, self._err = stdout.encode("utf-8"), stderr.encode("utf-8")

    async def communicate(self):
        return self._out, self._err


def _runner(settings, monkeypatch, answer):
    """The runner app with the share classifier replaced by `answer(out_dir) -> _Proc`, which writes what the
    tool would have written under the directory it was given."""
    spawns: list[dict] = []

    async def fake_exec(*argv, **kwargs):
        workdir = Path(kwargs["cwd"])
        out_dir = Path(argv[argv.index("-o") + 1])
        assert out_dir == workdir / "out" and Path(argv[argv.index("-b") + 1]) == workdir / "dl"
        env = kwargs.get("env") or {}
        cache = env.get("KRB5CCNAME")
        spawns.append({"argv": list(argv), "cwd": str(workdir), "env": env,
                       "ticket_head": Path(cache).read_bytes()[:2].hex() if cache and Path(cache).is_file() else None,
                       "ticket_mode": oct(Path(cache).stat().st_mode & 0o777) if cache and Path(cache).is_file() else None})
        return answer(out_dir)

    monkeypatch.setattr(runner_module.asyncio, "create_subprocess_exec", fake_exec)

    async def gate():
        return {"locked": True, "selected": "10.213.77.0/24", "interface": "eth1", "problem": "", "generation": 1}

    async def table():
        return [{"dst": "10.213.77.0/24", "dev": "eth1"}]

    return TestClient(create_runner_app(settings, gate=gate, routes=table)), spawns


def _ran(c, body, status=200):
    with c:
        created = c.post("/snaffle", json=body)
        assert created.status_code == status, created.text
        if status != 200:
            return None
        for _ in range(200):
            state = c.get(f"/jobs/{created.json()['id']}").json()
            if state["status"] != "running":
                return state
    raise AssertionError("the job did not end")


def _wrote(proc: _Proc, *, results="".join(LINES), errors: str = ""):
    def answer(out_dir: Path) -> _Proc:
        out_dir.mkdir()
        with open(out_dir / "Snaffler_20260106_114259.tsv", "w", encoding="utf-8", newline="") as handle:
            handle.write(results)
        if errors:
            with open(out_dir / "Snaffler_error_20260106_114259.tsv", "w", encoding="utf-8", newline="") as handle:
                handle.write(errors)
        return proc
    return answer


def test_the_job_hands_back_the_hits_and_the_text_around_each_match_and_nothing_else(settings, monkeypatch):
    c, spawns = _runner(settings, monkeypatch, _wrote(_Proc("Total files downloaded: 1 Totaling 1 KB Skipped 0 files\n")))
    state = _ran(c, _req().model_dump(mode="json"))
    assert state["status"] == "done", state.get("stderr")
    result = state["snaffle"]
    assert [h["triage"] for h in result["hits"]] == ["Red", "Black", "Yellow"] and result["total"] == 5
    assert result["counts"] == {"Black": 2, "Red": 1, "Yellow": 1, "Green": 1, "Gray": 0} and result["truncated"] is False
    assert result["records"][0]["value"] == '$pass = "Sn@ffled-Pass-99"' and result["records"][0]["kind"] == "file"
    assert result["stats"] == "Total files downloaded: 1 Totaling 1 KB Skipped 0 files"
    assert "P@ss" not in str(state)  # the login is on the command line the job ran, never in what it says
    (spawn,) = spawns
    assert spawn["argv"][-3:] == ["smb2+ntlm-password://corp.example" + B + "jdoe:P%40ss%3Aw%2Fd%2541%20x@" + HOSTS[0], *HOSTS]
    assert not Path(spawn["cwd"]).exists()  # the workspace, with what the tool downloaded, is shredded


def test_the_job_passes_the_named_shares_to_the_classifier_and_refuses_what_is_not_a_name(settings, monkeypatch):
    c, spawns = _runner(settings, monkeypatch, _wrote(_Proc("Total files downloaded: 0\n")))
    _ran(c, _req(shares=["SYSVOL", "ADMIN$"]).model_dump(mode="json"))
    (spawn,) = spawns
    argv = spawn["argv"]
    assert argv[argv.index("--shares") + 1] == "SYSVOL,ADMIN$" and argv[-len(HOSTS):] == HOSTS
    _ran(c, _req().model_dump(mode="json") | {"shares": ["a,b"]}, status=422)   # refused by the runner app too
    assert len(spawns) == 1


def test_a_refused_login_fails_the_job_with_the_tools_reason_and_no_login(settings, monkeypatch):
    refused = "10.213.77.10\tSMBSessionError: STATUS_LOGON_FAILURE, for corp.example" + B + "jdoe:P@ss:w/d%41 x"
    c, _ = _runner(settings, monkeypatch, _wrote(_Proc("Total files downloaded: 0\n"), results="", errors=refused + "\r\n"))
    state = _ran(c, _req().model_dump(mode="json"))
    assert state["status"] == "failed" and "STATUS_LOGON_FAILURE" in state["stderr"]
    assert "P@ss" not in str(state) and "********" in state["stderr"] and state["snaffle"] == {}


def test_a_run_that_died_says_why_and_nothing_found_is_just_that(settings, monkeypatch):
    c, _ = _runner(settings, monkeypatch, lambda out_dir: _Proc("", 1, "Traceback ... URL: smb2+ntlm-nt://corp.example" + B + "jdoe:" + "ab" * 16 + "@10\n"))
    state = _ran(c, _req(password=None, nt_hash="ab" * 16).model_dump(mode="json"))
    assert state["status"] == "failed" and "ab" * 16 not in str(state) and "********" in state["stderr"]
    c, _ = _runner(settings, monkeypatch, _wrote(_Proc("Total files downloaded: 0\n"), results=""))
    state = _ran(c, _req().model_dump(mode="json"))
    assert state["status"] == "done" and state["snaffle"]["hits"] == [] and state["snaffle"]["total"] == 0


def test_every_host_must_be_allowed_outright(settings, monkeypatch):
    c, _ = _runner(settings, monkeypatch, _wrote(_Proc("")))
    body = _req().model_dump(mode="json")
    _ran(c, {**body, "hosts": ["10.9.9.9"]}, status=403)  # an authenticated read: allowed, or not run
    _ran(c, {**body, "password": None, "nt_hash": "ab" * 16, "hosts": ["10.213.77.10"]}, status=200)


# -- as a plan, end to end ---------------------------------------------------------------------------

LOGIN = "Admin-P@ss-1"


def _ready(c) -> str:
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    return c.post("/api/loot", json={"kind": "password", "value": LOGIN, "account": "jdoe",
                                     "realm": "corp.example"}, headers=_h(c)).json()["id"]


def _h(c):
    return {"X-Operator-Token": c.token}


def _run(c, **body) -> dict:
    """Run a plan on a client that is NOT held open. That is right only for a plan whose run never
    really awaits (the FakeRunner's run_* returns at once). A plan whose run does (a thread
    hand-off, a real runner) is CANCELLED that way: a TestClient used outside `with` stops the
    app after every response, and the app's loop, on stopping, cancels every task still on it,
    the plan's among them. For such a plan hold the client open for its life:
    `with client(settings, runner) as c:` around approve and settle (test_the_plan_ties_each_hit...)."""
    created = c.post("/api/snaffle", json=body, headers=_h(c))
    assert created.status_code == 200, created.text
    plan = created.json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    return c.get(f"/api/plans/{plan['id']}").json()


def _everywhere(c, done: dict) -> str:
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    return evidence + state + str(done)


def test_the_plan_keeps_the_hits_metadata_and_seals_the_text_in_the_depot(settings, runner):
    c = client(settings, runner)
    credential = _ready(c)
    plan = c.post("/api/snaffle", json={"hosts": HOSTS, "username": "jdoe", "domain": "corp.example",
                                        "credential_id": credential}, headers=_h(c)).json()
    assert plan["kind"] == "snaffle" and plan["action_class"] == "auth_traverse" and plan["status"] == "pending_approval"
    assert plan["targets"] == ["10.213.77.10/32", "10.213.77.11/32"]
    assert plan["steps"][0]["command"].startswith(f"{PY_} {TOOL} --no-progress -e ")
    assert LOGIN not in str(plan) and runner.snaffles == []

    done = _run(c, hosts=HOSTS, username="jdoe", domain="corp.example", credential_id=credential)
    assert done["status"] == "done", done["steps"][0].get("error")
    request = runner.snaffles[-1]
    assert request.password == LOGIN and request.hosts == HOSTS and request.min_triage == "yellow"
    result = done["steps"][0]["result"]
    assert result["hits"] == 4 and result["counts"] == {"Red": 2, "Black": 2} and result["hosts"] == HOSTS
    red = next(f for f in result["files"] if f["triage"] == "Red")
    assert (red["host"], red["share"], red["path"], red["rule"], red["manual_pull"]) == (
        "10.213.77.10", "SYSVOL", "scripts" + B + "reset.ps1", "PasswordInScript", False)
    stored = [i for i in c.harness.loot.items.values() if i.kind.value in ("file", "share") and "snaffle" in i.tags]
    assert len(stored) == 4
    (script,) = [i for i in stored if i.label.endswith("reset.ps1") and i.found_on == ["10.213.77.10"]]
    assert script.kind.value == "file" and "triage:red" in script.tags and script.meta["triage"] == "Red"
    assert script.sources[-1].tool == "shareclass.py" and script.sources[-1].origin == f"snaffle:{done['id']}"
    assert red["loot_id"] == script.id
    assert c.harness.loot.reveal([script.id], "t")[0]["value"] == '$pass = "Sn@ffled-Pass-99"'
    # the login and the share's text are nowhere but the depot
    for secret in (LOGIN, "Sn@ffled-Pass-99"):
        assert secret not in _everywhere(c, done)
    artifact = json.loads((c.harness.dir / "raw" / done["id"] / "snaffle.json").read_text(encoding="utf-8"))
    assert artifact["hits"] == 4 and "records" not in artifact and "Sn@ffled" not in json.dumps(artifact)


def test_the_plan_can_name_the_shares_and_what_it_named_is_on_record(settings, runner):
    c = client(settings, runner)
    credential = _ready(c)
    body = {"hosts": HOSTS, "username": "jdoe", "domain": "corp.example", "credential_id": credential, "shares": NAMED}
    plan = c.post("/api/snaffle", json=body, headers=_h(c)).json()
    # the operator approves a command that says which shares will be walked
    assert "--shares SYSVOL,NETLOGON,ADMIN$,C$,file server's share -b " in plan["steps"][0]["command"]
    done = _run(c, **body)
    assert done["status"] == "done", done["steps"][0].get("error")
    assert runner.snaffles[-1].shares == NAMED
    created = [row for row in c.harness.evidence.read() if row["kind"] == "plan_created"][-1]["payload"]
    assert created["shares"] == NAMED
    refused = c.post("/api/snaffle", json={**body, "shares": ["a,b"]}, headers=_h(c))
    assert refused.status_code == 422 and "shares" in refused.json()["detail"]


def test_the_plan_refuses_what_the_tool_cannot_log_in_with(settings, runner):
    c = client(settings, runner)
    credential = _ready(c)
    refused = c.post("/api/snaffle", json={"hosts": HOSTS, "username": "jdoe", "domain": "corp.example",
                                           "credential_id": credential, "min_triage": "purple"}, headers=_h(c))
    assert refused.status_code == 422 and "min_triage" in refused.json()["detail"]
    # a key or a ticket is not a login this tool takes: said when the plan is made, not when it runs
    key = c.post("/api/loot", json={"kind": "key", "value": "cd" * 32, "account": "jdoe", "realm": "corp.example",
                                    "hash_type": "aes256"}, headers=_h(c)).json()["id"]
    refused = c.post("/api/snaffle", json={"hosts": HOSTS, "username": "jdoe", "domain": "corp.example",
                                           "credential_id": key}, headers=_h(c))
    assert refused.status_code == 422 and refused.json()["detail"]


def test_the_assistant_proposes_it_and_reads_the_playbook(settings, runner):
    with client(settings, runner) as c:
        credential = _ready(c)
        session = mcp_session(c)
        asked = call(c, session, "snaffle", {"hosts": HOSTS, "username": "jdoe", "domain": "corp.example",
                                             "credential_id": credential})
        assert asked["plan_id"] and asked["status"] == "pending_approval" and LOGIN not in str(asked)
        named = call(c, session, "snaffle", {"hosts": HOSTS, "username": "jdoe", "domain": "corp.example",
                                              "credential_id": credential, "shares": ["SYSVOL", "NETLOGON"]})
        assert "--shares SYSVOL,NETLOGON " in c.harness.store.plans[named["plan_id"]].steps[0].command
        bad = call(c, session, "snaffle", {"hosts": HOSTS, "username": "jdoe", "domain": "corp.example",
                                           "credential_id": credential, "shares": ["a" + B]})
        assert "shares" in bad["error"] and "loot-" not in bad["error"].replace(credential, "")
        entry = call(c, session, "playbook", {"id": "snaffle"})
        assert "loot_list" in " ".join(entry["tradecraft"]["chain"]) and any("instructions" in line for line in entry["tradecraft"]["cautions"])


# -- workers triage the hits, on the engagement's own model only ---------------------------------------


def _file_item(h) -> str:
    """A snaffle hit in the depot: a file item whose sealed value is the text around a match."""
    h.loot.unlock(PASSPHRASE)
    return h.loot.add_records(
        [{"kind": "file", "value": 'connectionString="User Id=sa;Password=Sql-Pass-9;"', "label": r"\\10.213.77.10\scripts\web.config",
          "found_on": ["10.213.77.10"], "tags": ["triage:yellow", "snaffle"], "meta": {"triage": "Yellow", "rule": "KeepDbConnStringPw"},
          "valid": False}],
        origin="snaffle:plan-x", tool="shareclass.py", with_ids=True,
    )["ids"][0]


def test_a_lease_says_whether_its_crow_runs_on_the_local_model():
    from turboharness.murder import CrowLease, CrowTokenRegistry

    tools = {"loot_list", "snaffle_triage_read"}
    tasks = [{"name": "triage-10", "brief": "triage", "addresses": ["10.213.77.10/32"], "tools": sorted(tools)}]
    assert CrowTokenRegistry().mint_murder(tasks, tools)[3][0].local_verified is False  # the default: not local
    assert CrowTokenRegistry().mint_murder(tasks, tools, local_verified=True)[3][0].local_verified is True
    assert CrowLease(crow_id="c", murder_id="m", name="n", addresses=(), tools=frozenset(), created_at="x").local_verified is False


def test_only_a_crow_on_the_verified_local_model_reads_the_text_of_a_share(settings, runner):
    import asyncio
    import contextlib

    from turboharness.murder import CrowLease, bind_crow, unbind_crow
    from turboharness.mcp_server import build_mcp
    from turboharness.service import Harness

    h = Harness(settings, runner=runner)
    mcp = build_mcp(h)
    file_id = _file_item(h)
    password = h.loot.add_manual("password", "Sup3r:Secret!", account="svc_sql", realm="corp.example")["id"]
    tools = ("loot_list", "snaffle_triage_read")

    @contextlib.contextmanager
    def as_crow(lease_):
        token = bind_crow(lease_)
        try:
            yield
        finally:
            unbind_crow(token)

    def crow(local: bool, name: str, arguments: dict) -> dict:
        lease = CrowLease(crow_id=f"crow-{int(local)}", murder_id="murder-1", name="triage", addresses=(),
                          tools=frozenset(tools), created_at="2026-12-11T00:00:00+00:00", local_verified=local)
        with as_crow(lease):
            return unpack(asyncio.run(mcp.call_tool(name, arguments)))

    def unpack(res) -> dict:
        if isinstance(res, dict):
            return res
        if getattr(res, "structured_content", None) is not None:
            return res.structured_content
        return json.loads(res.content[0].text)

    # on any other model the text stays in the depot: the crow works from loot_list's metadata
    remote = crow(False, "snaffle_triage_read", {"loot_ids": [file_id]})
    assert "not the engagement's verified local one" in remote["error"] and "Sql-Pass-9" not in str(remote)
    assert crow(False, "loot_list", {"kind": "file"})["matching"] == 1
    # on the engagement's own model it reads the file's text, and nothing but file items
    local = crow(True, "snaffle_triage_read", {"loot_ids": [file_id]})
    assert "Sql-Pass-9" in local["items"][0]["value"] and local["items"][0]["loot_id"] == file_id
    refused = crow(True, "snaffle_triage_read", {"loot_ids": [password]})
    assert "is a password, not one of: file" in refused["error"]
    # and a crow is never given the tool that reveals everything, whatever its model: no task may name it
    assert "loot_get" in CROW_NEVER and "snaffle_triage_read" not in CROW_NEVER
    assert CROW_NEVER["loot_get"] and CrowLease(crow_id="c", murder_id="m", name="n", addresses=(), tools=frozenset({"loot_get"}),
                                               created_at="x", local_verified=True).allows_tool("loot_get") is False
    (read,) = [row for row in h.evidence.read() if row["kind"] == "loot_read"]
    assert read["payload"] == {"items": [file_id]} and read["operator"] == "crow:crow-1"


def test_the_nudge_after_snaffle_points_at_the_hits_and_the_triage(settings, runner):
    """After a snaffle plan the assistant is told what was kept, where to read it, how to triage it
    (workers only on the local model), and that only a named account and password is worth a spray."""
    import asyncio

    from test_mission import _Assistant, _nudges

    assistant = _Assistant()
    c, proposer = _nudges(settings, runner, assistant)
    credential = c.post("/api/loot", json={"kind": "password", "value": LOGIN, "account": "jdoe",
                                           "realm": "corp.example"}, headers=_h(c)).json()["id"]

    def said(plan_id: str) -> str:
        proposer._finished[:] = [plan_id]
        count = len(assistant.sent)
        assert asyncio.run(proposer.round()), proposer.last
        return assistant.sent[count]["text"]

    done = _run(c, hosts=HOSTS, username="jdoe", domain="corp.example", credential_id=credential)
    text = said(done["id"])
    assert "snaffle kept 4 hits from the shares of 10.213.77.10, 10.213.77.11 (2 black, 2 red)" in text
    assert "loot_list with kind=file" in text and "procedure snaffle-triage" in text
    assert "engagement's local model" in text and "worth a spray, with that one account" in text
    assert LOGIN not in text and "Sn@ffled-Pass-99" not in text
    with client(settings, runner) as other:  # the MCP session needs the client's own event loop
        entry = call(other, mcp_session(other), "procedure", {"id": "snaffle-triage"})
    assert "murder_dispatch" in entry["tools"] and any("<<data>>" in line for line in entry["cautions"])


# -- Kerberos: an AES key or a ticket logs in with the domain controller and each host's DNS name ----------------

DC = "10.213.77.30"          # inside the demo's scope, and not one of its exclusions
NAMES = {"10.213.77.10": "fs01.corp.example", "10.213.77.11": "fs02.corp.example"}
KEY128, KEY256 = "cd" * 16, "cd" * 32
TICKET = tickets.STAND_IN          # a cache's first bytes and a marker: what a plan is previewed with
import base64 as _base64
DEPOT_TICKET = _base64.b64encode(b"\x05\x04" + bytes(range(256)) * 3).decode("ascii")


def _kerberos(**login) -> snaffle.SnaffleRequest:
    base = dict(hosts=list(HOSTS), username="jdoe", domain="corp.example", domain_controller=DC, hostnames=dict(NAMES))
    base.update(login)
    return snaffle.SnaffleRequest(**base)


def test_a_key_or_a_ticket_logs_in_with_kerberos_and_the_command_line_names_the_controller_and_each_host():
    key = _kerberos(aes_key=KEY128)
    account = "corp.example" + B + "jdoe"
    assert key.kerberos() and key.url() == f"smb2+kerberos+aes128://{account}:{KEY128}@{HOSTS[0]}"
    assert key.url(mask=True) == f"smb2+kerberos+aes128://{account}:********@{HOSTS[0]}"
    assert _kerberos(aes_key=KEY256).url(mask=True).startswith("smb2+kerberos+aes256://")
    ticket = _kerberos(use_ccache=True, ccache_b64=TICKET)
    assert ticket.kerberos() and ticket.url() == f"smb2+kerberos+ccache://{account}@{HOSTS[0]}"
    assert ticket.url(mask=True) == ticket.url() and TICKET not in ticket.url()      # a ticket rides no URL
    for req in (key, _kerberos(aes_key=KEY256), ticket):
        argv = snaffle.build_argv(req, out_dir="/ws/out", base="/ws/dl")
        where = argv.index("--dc")
        assert argv[where:where + 4] == ["--dc", DC, "--hostnames", req.named()]
        assert argv[-len(HOSTS):] == HOSTS and argv.index("--hostnames") < argv.index("-b") < argv.index(req.url())
        shown = snaffle.render_command(req)
        assert f"--dc {DC} --hostnames " in shown
        assert KEY128 not in shown and KEY256 not in shown and TICKET not in shown
    assert key.named() == "10.213.77.10=fs01.corp.example,10.213.77.11=fs02.corp.example"
    assert key.login_secrets() == {KEY128} and ticket.login_secrets() == {TICKET.lower()}
    # NTLM, as before: no controller and no names on the command line
    plain = snaffle.build_argv(_req(), out_dir="/ws/out", base="/ws/dl")
    assert "--dc" not in plain and "--hostnames" not in plain and _req().url().startswith("smb2+ntlm-password://")


def test_what_a_kerberos_login_is_refused_for_and_that_ntlm_refuses_the_kerberos_fields():
    with pytest.raises(ValidationError, match="exactly one of"):
        _kerberos(password="x", aes_key=KEY128)
    with pytest.raises(ValidationError, match="AES-128"):
        _kerberos(aes_key="cd" * 15)
    with pytest.raises(ValidationError, match="use_ccache without a ticket"):
        _kerberos(use_ccache=True)
    given = _kerberos(ccache_b64=TICKET)
    assert given.use_ccache is True and given.kerberos()       # a ticket given is the login, whatever use_ccache was
    # no domain: there is no local account in Kerberos
    with pytest.raises(ValidationError, match="no local account in Kerberos"):
        snaffle.SnaffleRequest(hosts=HOSTS, username="jdoe", aes_key=KEY128, domain_controller=DC, hostnames=dict(NAMES))
    # the controller: its address, because the runner resolves no name
    with pytest.raises(ValidationError, match="needs domain_controller"):
        _kerberos(aes_key=KEY128, domain_controller=None)
    with pytest.raises(ValidationError, match="IP address"):
        _kerberos(aes_key=KEY128, domain_controller="dc01.corp.example")
    # the names: every host's, and each a DNS name and nothing else
    with pytest.raises(ValidationError, match=r"missing: 10\.213\.77\.11"):
        _kerberos(aes_key=KEY128, hostnames={"10.213.77.10": "fs01.corp.example"})
    with pytest.raises(ValidationError, match="name at least one host"):
        _kerberos(aes_key=KEY128, hostnames={})
    with pytest.raises(ValidationError, match="DNS name"):
        _kerberos(aes_key=KEY128, hostnames={**NAMES, "10.213.77.11": "10.0.0.9"})
    with pytest.raises(ValidationError, match="DNS name"):
        _kerberos(aes_key=KEY128, hostnames={**NAMES, "10.213.77.11": "fs02"})
    with pytest.raises(ValidationError, match="not among the hosts"):
        _kerberos(aes_key=KEY128, hostnames={**NAMES, "10.213.77.99": "fs99.corp.example"})
    # NTLM refuses both: a password or a hash is never a Kerberos login in this harness
    for login in ({"password": "x"}, {"nt_hash": "ab" * 16}):
        with pytest.raises(ValidationError, match="go with a Kerberos login"):
            _kerberos(**login)
    assert _req().kerberos() is False


def test_the_spec_names_a_login_or_a_ticket_and_passes_the_kerberos_fields_through():
    plain = snaffle.SnaffleSpec(hosts=HOSTS, username="jdoe", credential_id="loot-1", domain="corp.example")
    assert plain.credential_id == "loot-1" and plain.ticket_id is None
    request = plain.to_request(password="x")
    assert request.password == "x" and request.kerberos() is False and request.hostnames is None
    keyed = snaffle.SnaffleSpec(hosts=HOSTS, username="jdoe", credential_id="loot-2", domain="corp.example",
                                domain_controller=DC, hostnames=dict(NAMES))
    request = keyed.to_request(aes_key=KEY256)
    assert request.aes_key == KEY256 and request.kerberos() and request.named().startswith("10.213.77.10=fs01")
    with_ticket = snaffle.SnaffleSpec(hosts=HOSTS, username="jdoe", ticket_id="loot-3", domain="corp.example",
                                      domain_controller=DC, hostnames=dict(NAMES))
    request = with_ticket.to_request(ccache_b64=TICKET)      # the engine reveals ccache_b64 for a ticket
    assert request.use_ccache and request.ccache_b64 == TICKET and request.kerberos()
    for both in ({"credential_id": "a", "ticket_id": "b"}, {}):
        with pytest.raises(ValidationError, match="exactly one login"):
            snaffle.SnaffleSpec(hosts=HOSTS, username="jdoe", domain="corp.example", **both)
    for lacking in ({}, {"domain_controller": DC}, {"hostnames": {"10.213.77.10": "fs01.corp.example"}}):
        with pytest.raises(ValidationError, match="a Kerberos ticket needs domain_controller"):
            snaffle.SnaffleSpec(hosts=HOSTS, username="jdoe", ticket_id="loot-3", domain="corp.example", **lacking)
    with pytest.raises(ValidationError, match="the account's domain"):
        snaffle.SnaffleSpec(hosts=HOSTS, username="jdoe", ticket_id="loot-3", domain_controller=DC, hostnames=dict(NAMES))


def test_the_job_takes_a_key_or_a_ticket_and_checks_the_domain_controller_too(settings, monkeypatch):
    c, spawns = _runner(settings, monkeypatch, _wrote(_Proc("Total files downloaded: 0\n")))
    ticket = _kerberos(use_ccache=True, ccache_b64=DEPOT_TICKET)
    state = _ran(c, ticket.model_dump(mode="json"))
    assert state["status"] == "done", state.get("stderr")
    (spawn,) = spawns
    argv = spawn["argv"]
    assert argv[argv.index("--dc") + 1] == DC and "--hostnames" in argv and DEPOT_TICKET not in " ".join(argv)
    # the ticket is written into the job's workspace, for this job alone, where KRB5CCNAME names it
    assert Path(spawn["env"]["KRB5CCNAME"]) == Path(spawn["cwd"]) / "krb5ccache"
    assert spawn["ticket_head"] == "0504" and not Path(spawn["cwd"]).exists()
    if sys.platform != "win32":                 # (Windows keeps the mode a file is made with)
        assert spawn["ticket_mode"] == "0o600"
    assert DEPOT_TICKET not in str(state) and KEY128 not in str(state)
    key = _kerberos(aes_key=KEY128)
    state_key = _ran(c, key.model_dump(mode="json"))
    second = spawns[-1]
    assert second["argv"][second["argv"].index("--dc") + 1] == DC and "KRB5CCNAME" not in second["env"]
    # the process is given the key, as it is given a password; the job's own record of its
    # command carries stars
    masked = "smb2+kerberos+aes128://corp.example" + B + "jdoe:********@" + HOSTS[0]
    assert ("smb2+kerberos+aes128://corp.example" + B + "jdoe:" + KEY128 + "@" + HOSTS[0]) in second["argv"]
    assert masked in state_key["argv"] and KEY128 not in str(state_key)
    # the KDC is checked like a host: outside what was signed off, nothing is sent
    _ran(c, {**ticket.model_dump(mode="json"), "domain_controller": "10.9.9.9"}, status=403)
    _ran(c, {**ticket.model_dump(mode="json"), "domain_controller": "dc01"}, status=422)
    assert len(spawns) == 2


def _ticket_in_depot(c) -> str:
    return c.post("/api/loot", json={"kind": "ticket", "value": DEPOT_TICKET, "account": "jdoe",
                                     "realm": "corp.example"}, headers=_h(c)).json()["id"]


def test_the_plan_takes_a_ticket_or_a_key_with_the_controller_and_the_names(settings, runner):
    c = client(settings, runner)
    password = _ready(c)
    ticket = _ticket_in_depot(c)
    key = c.post("/api/loot", json={"kind": "key", "value": KEY256, "account": "jdoe", "realm": "corp.example",
                                    "hash_type": "aes256"}, headers=_h(c)).json()["id"]
    body = {"hosts": HOSTS, "username": "jdoe", "domain": "corp.example", "domain_controller": DC, "hostnames": NAMES}
    # a ticket: the plan is made, its command shows the controller and the names, and no ticket
    plan = c.post("/api/snaffle", json={**body, "ticket_id": ticket}, headers=_h(c)).json()
    assert plan["status"] == "pending_approval" and f"--dc {DC} --hostnames " in plan["steps"][0]["command"]
    assert "smb2+kerberos+ccache://corp.example" + B + "jdoe@" in plan["steps"][0]["command"]
    assert DEPOT_TICKET not in str(plan) and TICKET not in str(plan)
    made = [row for row in c.harness.evidence.read() if row["kind"] == "plan_created"][-1]["payload"]
    assert made["kerberos"] is True and made["ticket_id"] == ticket
    assert made["domain_controller"] == DC and made["hostnames"] == NAMES and made["credential_id"] is None
    # an AES key from the depot is a Kerberos login too
    plan = c.post("/api/snaffle", json={**body, "credential_id": key}, headers=_h(c)).json()
    assert plan["status"] == "pending_approval" and "smb2+kerberos+aes128://corp.example" + B + "jdoe:********@" in plan["steps"][0]["command"]
    assert KEY256 not in str(plan)
    # ... and is refused at the making of the plan, by name, without the controller and the names
    for lacking, words in (({"credential_id": key}, "domain_controller"),
                          ({"credential_id": key, "domain_controller": DC}, "hostnames"),
                          ({"credential_id": key, "hostnames": NAMES}, "domain_controller"),
                          ({"credential_id": key, "hostnames": {"10.213.77.10": "fs01.corp.example"}}, "domain_controller"),
                          ({"credential_id": key, "domain_controller": DC, "hostnames": {"10.213.77.10": "fs01.corp.example"}},
                           "hostnames")):
        refused = c.post("/api/snaffle", json={"hosts": HOSTS, "username": "jdoe", "domain": "corp.example", **lacking},
                         headers=_h(c))
        assert refused.status_code == 422 and words in refused.json()["detail"], lacking
        assert KEY256 not in refused.text
    # a password is an NTLM login: the controller and the names are refused with it
    refused = c.post("/api/snaffle", json={**body, "credential_id": password}, headers=_h(c))
    assert refused.status_code == 422 and "Kerberos login" in refused.json()["detail"]
    # a host by its DNS name is not a target: scope and egress are checked on addresses, so the
    # plan takes an address and the name beside it
    refused = c.post("/api/snaffle", json={"hosts": ["fs01.corp.example"], "username": "jdoe", "ticket_id": ticket,
                                           "domain": "corp.example", "domain_controller": DC,
                                           "hostnames": {"fs01.corp.example": "fs01.corp.example"}}, headers=_h(c))
    assert refused.status_code == 422 and "IP address" in refused.json()["detail"]
    # both or neither: refused
    for both in ({"credential_id": password, "ticket_id": ticket}, {}):
        assert c.post("/api/snaffle", json={**body, **both}, headers=_h(c)).status_code == 422


def test_the_assistant_names_a_login_or_a_ticket(settings, runner):
    with client(settings, runner) as c:
        password = _ready(c)
        session = mcp_session(c)
        base = {"hosts": HOSTS, "username": "jdoe", "domain": "corp.example", "domain_controller": DC, "hostnames": NAMES}
        assert "exactly one login" in call(c, session, "snaffle", base)["error"]
        with_key = call(c, session, "snaffle", {**base, "credential_id": password})     # a password: NTLM
        assert "Kerberos login" in with_key["error"] and with_key.get("plan_id") is None
        ticket = _ticket_in_depot(c)
        asked = call(c, session, "snaffle", {**base, "ticket_id": ticket})
        assert asked["plan_id"] and f"--dc {DC} --hostnames " in c.harness.store.plans[asked["plan_id"]].steps[0].command
        lacking = call(c, session, "snaffle", {"hosts": HOSTS, "username": "jdoe", "domain": "corp.example",
                                               "ticket_id": ticket})
        assert "domain_controller" in lacking["error"] and lacking.get("plan_id") is None


# -- NFS: a plan with no login, what AUTH_SYS asserts on its command line ----------------------------------------

NFS = {"hosts": list(HOSTS), "protocol": "nfs"}


def _nfs(**more) -> snaffle.SnaffleRequest:
    return snaffle.SnaffleRequest(**{**NFS, **more})


def test_nfs_is_a_plan_without_a_login_and_its_command_line_says_what_auth_sys_asserts():
    asked = _nfs()
    assert asked.url() == "nfs://10.213.77.10/?privport=1&uid=0&gid=0" and asked.url(mask=True) == asked.url()
    assert asked.action_class() is ActionClass.auth_traverse and asked.kerberos() is False
    assert asked.login_secrets() == set() and asked.username is None
    asked = _nfs(nfs_uid=1000, nfs_gid=1001, nfs_gids=[7, 8], nfs_privport=False, shares=["/srv/Users"])
    assert asked.url() == "nfs://10.213.77.10/?privport=0&uid=1000&gid=1001&gids=7,8"
    argv = snaffle.build_argv(asked, out_dir="/ws/out", base="/ws/dl")
    assert argv[argv.index("--shares") + 1] == "/srv/Users"
    assert "--dc" not in argv and "--hostnames" not in argv and argv[-len(HOSTS) - 1:-len(HOSTS)] == [asked.url()]
    shown = snaffle.render_command(asked)
    assert asked.url() in shown and "smb2" not in shown and "/ws" not in shown
    # SMB is what it was
    assert snaffle.ACTION_CLASS is ActionClass.auth_traverse and _req().action_class() is ActionClass.auth_traverse
    assert _req().url().startswith("smb2+ntlm-password://")


def test_nfs_refuses_every_login_and_smb_refuses_the_nfs_fields():
    for fields in ({"password": "x"}, {"nt_hash": "ab" * 16}, {"aes_key": KEY128},
                   {"use_ccache": True, "ccache_b64": TICKET}, {"domain": "corp.example"},
                   {"domain_controller": DC}, {"hostnames": dict(NAMES)}):
        with pytest.raises(ValidationError, match="NFS takes no login here|go with a Kerberos login over SMB"):
            _nfs(**fields)
    for fields in ({"nfs_uid": 1}, {"nfs_gid": 1}, {"nfs_gids": [1]}, {"nfs_privport": False}):
        with pytest.raises(ValidationError, match="go with protocol nfs"):
            _req(**fields)
    with pytest.raises(ValidationError, match="a path is an NFS export"):
        _req(shares=["/srv/Users"])
    with pytest.raises(ValidationError, match="the exports' paths"):
        _nfs(shares=["Users"])
    with pytest.raises(ValidationError, match="username: the account the login is for"):
        snaffle.SnaffleRequest(hosts=HOSTS)               # SMB, and no account named
    with pytest.raises(ValidationError, match="0 to 4294967295"):
        _nfs(nfs_uid=-1)
    with pytest.raises(ValidationError, match="at most 16"):
        _nfs(nfs_gids=list(range(1, 18)))                  # seventeen: one too many to assert
    with pytest.raises(ValidationError, match="smb or nfs"):
        _nfs(protocol="ftp")
    # the left-out gids: None from the API, a list on the model
    assert _nfs(nfs_gids=None).nfs_gids == [] and _nfs().url().endswith("uid=0&gid=0")


def test_the_nfs_spec_names_no_login_and_passes_what_auth_sys_asserts_through():
    spec = snaffle.SnaffleSpec(hosts=HOSTS, protocol="nfs")
    assert spec.credential_id is None and spec.ticket_id is None and spec.username is None
    assert spec.action_class() is ActionClass.auth_traverse
    request = spec.to_request()
    assert request.protocol == "nfs" and request.password is None and request.nfs_privport is True
    assert request.url() == "nfs://10.213.77.10/?privport=1&uid=0&gid=0"
    given = snaffle.SnaffleSpec(hosts=HOSTS, protocol="nfs", nfs_uid=1000, nfs_gid=1001, nfs_gids=[7])
    assert given.to_request().url() == "nfs://10.213.77.10/?privport=1&uid=1000&gid=1001&gids=7"
    with pytest.raises(ValidationError, match="NFS takes no login here"):
        spec.to_request(password="x")                      # the engine would reveal nothing for it
    with pytest.raises(ValidationError, match="NFS takes no login here"):
        snaffle.SnaffleSpec(hosts=HOSTS, protocol="nfs", credential_id="loot-1")
    with pytest.raises(ValidationError, match="NFS takes no login here"):
        snaffle.SnaffleSpec(hosts=HOSTS, protocol="nfs", ticket_id="loot-2", domain_controller=DC, hostnames=dict(NAMES))


def test_an_nfs_line_is_read_as_the_path_it_is_and_the_plan_keeps_its_hits():
    BS = chr(92)
    stamp = "2026-12-12T08:26:55.542519"
    line = "\t".join([stamp, "[File]", "Yellow", "KeepDbConnStringPw", "R", "63", "63.0B", "2026-12-12T08:19:57",
                      "10.213.77.10:/srv/byname/scripts" + BS + "web.config", 'connectionString="Server=dc01;Password=X;"'])
    hit = snaffle.parse_line(line + "\r\n")
    assert (hit["host"], hit["share"], hit["path"], hit["triage"], hit["manual_pull"]) == (
        "10.213.77.10", "/srv/byname/scripts", "web.config", "Yellow", False)
    share = snaffle.parse_line("\t".join([stamp, "[Share]", "Green", "ReadableShare", "R", "0", "", "",
                                          "10.213.77.11:/srv/ADMIN$", ""]))
    assert (share["kind"], share["share"], share["path"]) == ("share", "/srv/ADMIN$", "")
    keystore = snaffle.parse_line("\t".join([stamp, "[File]", "Black", "KeepPassMgrsByExtension", "R", "1", "1.0B", "",
                                            "10.213.77.10:/srv/Users" + BS + "admin" + BS + "vault.kdbx", ""]))
    assert keystore["manual_pull"] is True and keystore["share"] == "/srv/Users"
    assert snaffle.parse_line("\t".join([stamp, "[Share]", "Green", "ReadableShare", "R", "0", "", "",
                                        "share-only-without-a-host", ""])) is None
    kept = snaffle.collect([line], hosts=set(HOSTS), min_triage="yellow", max_hits=300)
    assert kept["total"] == 1 and kept["hits"][0]["share"] == "/srv/byname/scripts"
    assert kept["records"][0]["label"].endswith("web.config") and "Password=X" in kept["records"][0]["value"]


def test_the_nfs_job_is_gated_as_the_smb_plan_is_and_gets_the_url_and_the_hosts(settings, monkeypatch):
    c, spawns = _runner(settings, monkeypatch, _wrote(_Proc("Total files downloaded: 0\n")))
    state = _ran(c, _nfs().model_dump(mode="json"))
    assert state["status"] == "done", state.get("stderr")
    (spawn,) = spawns
    argv = spawn["argv"]
    assert argv[-len(HOSTS) - 1:-len(HOSTS)] == ["nfs://10.213.77.10/?privport=1&uid=0&gid=0"]
    assert "--dc" not in argv and "KRB5CCNAME" not in spawn["env"]
    assert "nfs://10.213.77.10/?privport=1&uid=0&gid=0" in state["argv"]
    # gated exactly as the SMB plan is: an authenticated read must be allowed outright, so a host
    # outside what was signed off sends nothing, over NFS as over SMB (same data, same gate)
    _ran(c, {**NFS, "hosts": ["10.9.9.9"]}, status=403)
    assert _nfs().action_class() is _req().action_class() is snaffle.NFS_ACTION_CLASS is snaffle.ACTION_CLASS
    # a login with it is refused before anything runs
    _ran(c, {**NFS, "password": "x"}, status=422)
    _ran(c, {**NFS, "domain": "corp.example", "username": "jdoe"}, status=422)
    assert len(spawns) == 1


def test_the_plan_and_the_assistant_take_nfs_with_no_login(settings, runner):
    c = client(settings, runner)
    body = {"hosts": HOSTS, "protocol": "nfs", "nfs_uid": 1000, "nfs_gid": 1001, "nfs_gids": [7], "min_triage": "red"}
    _ready(c)                                             # the operator signs in; no login is named for the plan
    plan = c.post("/api/snaffle", json=body, headers=_h(c)).json()
    assert plan["status"] == "pending_approval" and plan["action_class"] == "auth_traverse"
    assert "nfs://10.213.77.10/?privport=1&uid=1000&gid=1001&gids=7" in plan["steps"][0]["command"]
    made = [row for row in c.harness.evidence.read() if row["kind"] == "plan_created"][-1]["payload"]
    assert made["protocol"] == "nfs" and made["nfs"] == {"uid": 1000, "gid": 1001, "gids": [7], "privport": True}
    assert made["kerberos"] is False and made["credential_id"] is None and made["ticket_id"] is None
    done = c.post("/api/snaffle", json=body, headers=_h(c)).json()
    if True:
        c.post(f"/api/plans/{done['id']}/approve", headers=_h(c))
        settle(c, done["id"])
        finished = c.get(f"/api/plans/{done['id']}").json()
        assert finished["status"] == "done", finished["steps"][0].get("error")
        asked = runner.snaffles[-1]
        assert asked.protocol == "nfs" and asked.nfs_uid == 1000 and asked.nfs_privport is True and asked.password is None
    # a login with NFS, or an SMB plan with an NFS field: refused when the plan is made
    for bad in ({"protocol": "nfs", "credential_id": "loot-1"}, {"protocol": "ftp"},
                {"nfs_uid": 5}, {"protocol": "nfs", "shares": ["Users"]}, {"protocol": "nfs", "nfs_uid": -1}):
        refused = c.post("/api/snaffle", json={"hosts": HOSTS, **bad}, headers=_h(c))
        assert refused.status_code == 422, bad
    with client(settings, runner) as c:
        session = mcp_session(c)
        asked = call(c, session, "snaffle", {"hosts": HOSTS, "protocol": "nfs"})
        assert asked.get("plan_id"), asked
        made = c.harness.store.plans[asked["plan_id"]]
        assert made.action_class.value == "auth_traverse" and "nfs://10.213.77.10/" in made.steps[0].command
        with_login = call(c, session, "snaffle", {"hosts": HOSTS, "protocol": "nfs", "credential_id": "loot-1"})
        assert "takes no login" in with_login["error"] and with_login.get("plan_id") is None


# -- keeping the files a rule hit: the plan, the job, and the depot ---------------------------------------------

def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


HIT_ONE = "\\\\" + HOSTS[0] + B + "SYSVOL" + B + "scripts" + B + "reset.ps1"
HIT_TWO = "\\\\" + HOSTS[0] + B + "Users" + B + "admin" + B + "vault.kdbx"
WHY_ROOM = "the disk has 1.0GiB free and keeps 2.0GiB in reserve, and the file is 300.0B"


class _Kept:
    """An answer that writes what the classifier writes with -m: its result file (three hits), its
    kept-files file, and the kept files under the directory the command line names after -m --
    the job's hold, which is not the workspace."""

    def __init__(self, rows: list, files: dict, malformed: bool = False, proc=None) -> None:
        self.rows, self.files, self.malformed, self.proc, self.spawns, self.hold = rows, files, malformed, proc, None, None

    def __call__(self, out_dir: Path) -> _Proc:
        _wrote(self.proc or _Proc(""), results="".join(LINES) if self.proc is None else "")(out_dir)
        argv = self.spawns[-1]["argv"]
        self.hold = Path(argv[argv.index("-m") + 1])
        for rel_path, data in self.files.items():
            target = self.hold / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        with open(out_dir / "Snaffler_files_20260106_114259.tsv", "w", encoding="utf-8", newline="") as handle:
            for row in self.rows:
                handle.write("\t".join(row) + "\r\n")
            if self.malformed:
                handle.write("KEPT\tonly-three\tcolumns\r\n")      # not a row: left out
        return self.proc or _Proc("Total files downloaded: 1 Totaling 1 B Skipped 1 files because of size constraints\n")


def _run_in(c, body: dict) -> dict:
    """Start a job and wait for it without leaving the client's context: the runner's background
    work (the shredding of a hold) runs on the app's own loop, which lives as long as the context."""
    created = c.post("/snaffle", json=body)
    assert created.status_code == 200, created.text
    for _ in range(400):
        state = c.get(f"/jobs/{created.json()['id']}").json()
        if state["status"] != "running":
            return state
    raise AssertionError("the job did not end")


def _within(seconds: float, still_there) -> bool:
    """Whether `still_there()` came false within `seconds`."""
    for _ in range(int(seconds / 0.05)):
        if not still_there():
            return True
        time.sleep(0.05)
    return not still_there()


def test_the_job_holds_what_was_kept_returns_metadata_only_and_serves_each_file_by_its_id(settings, monkeypatch, tmp_path):
    content = b'$pass = "Sn@ffled-Pass-99"\r\n' + b"x" * (300 * 1024)      # far past any limit there was
    under = "10.213.77.10/SYSVOL/scripts/reset.ps1"
    second = "10.213.77.10/s/changed.kdbx"
    row = "\\\\" + HOSTS[0] + B + "s" + B
    answer = _Kept(rows=[
        ("KEPT", HIT_ONE, "25", "0", "PasswordInScript", under, digest(content), ""),   # the listing said 25
        ("NO ROOM", KEEP, "300", "0", "KeePassFile", "", "", WHY_ROOM),
        ("TOO BIG", row + "big.vmdk", "999", "100", "KeePassFile", "", "", "over the size limit: 999.0B, the limit is 100.0B"),
        ("KEPT", row + "gone.kdbx", "5", "0", "R", "10.213.77.10/s/gone.kdbx", "0" * 64, ""),
        ("KEPT", row + "escape.kdbx", "5", "0", "R", "../../escape.kdbx", "0" * 64, ""),
        ("KEPT", row + "absolute.kdbx", "5", "0", "R", "/etc/passwd", "0" * 64, ""),
        ("LIMIT", row + "over.kdbx", "5", "0", "R", "", "", "over the count: at most 7 files are kept"),
        ("UNREADABLE", row + "locked.kdbx", "5", "0", "R", "", "", "STATUS_SHARING_VIOLATION"),
        ("NOT WRITTEN", row + "full.kdbx", "5", "0", "R", "", "", "the disk filled after 4.0KiB"),
        ("KEPT", row + "changed.kdbx", "5", "0", "KeePassFile", second, "f" * 64, ""),
    ], files={under: content, second: b"other"}, malformed=True)
    monkeypatch.setattr(runner_module, "FILE_HOLD_DIR", tmp_path / "holds")
    c, spawns = _runner(settings, monkeypatch, answer)
    answer.spawns = spawns
    with c:
        state = _run_in(c, _req(keep_files=True, keep_max_files=7).model_dump(mode="json"))
        assert state["status"] == "done", state.get("stderr")
        result = state["snaffle"]
        (spawn,) = spawns
        hold = answer.hold
        # the hold is not the workspace: the workspace is shredded with the job, the hold stays
        assert hold == tmp_path / "holds" / state["id"] and hold.is_dir() and not Path(spawn["cwd"]).exists()
        assert result["job_id"] == state["id"]
        # what comes back is metadata: two files (the ones where their rows say), and not a byte
        first, changed = result["files"]
        assert first == {"id": "f1", "status": "kept", "host": "10.213.77.10", "share": "SYSVOL", "path": "scripts" + B + "reset.ps1",
                         "unc": HIT_ONE, "name": "reset.ps1", "size": len(content), "listed": 25, "sha256": digest(content),
                         "rules": "PasswordInScript", "mime": ""}
        assert (changed["id"], changed["share"], changed["path"], changed["size"], changed["sha256"], changed["rules"]) == (
            "f2", "s", "changed.kdbx", 5, "f" * 64, "KeePassFile")
        # not a byte of the file rides the state: only the text around the match (the record's, as ever)
        assert "x" * 100 not in str(state) and "b64" not in str(state) and "P@ss" not in str(state)
        # each hit is told what became of its file, and a kept one by which id to fetch it
        hits = result["hits"]
        hit_one, hit_keep = hits[0], next(hit for hit in hits if hit["unc"] == KEEP)
        assert hit_one["file_kept"] is True and hit_one["file_why"] == "" and hit_one["file_id"] == "f1"
        assert hit_keep["file_kept"] is False and hit_keep["file_why"] == WHY_ROOM and "file_id" not in hit_keep
        assert len(hits) == 3 and all("file_kept" not in hit for hit in hits if hit["unc"] not in (HIT_ONE, KEEP))
        assert result["file_rows"] == 10 and result["file_counts"] == {
            "kept": 2, "no_room": 1, "too_big": 1, "limit": 1, "unreadable": 1, "not_written": 1, "not_found": 3, "changed": 0}
        # the endpoint: a file by its id, whole, with the size and the digest the job wrote down
        served = c.get(f"/jobs/{state['id']}/files/f1")
        assert served.status_code == 200 and served.content == content
        assert served.headers["content-length"] == str(len(content)) and served.headers["x-th-size"] == str(len(content))
        assert served.headers["x-th-sha256"] == digest(content) and served.headers["content-type"].startswith("application/octet-stream")
        assert c.get(f"/jobs/{state['id']}/files/f2").content == b"other"
        # and for nothing else: an id the job does not hold, another job, a job id that is no id
        for path in (f"/jobs/{state['id']}/files/f3", "/jobs/000000000000/files/f1", "/jobs/not-an-id/files/f1", "/jobs/x/files/f1"):
            assert c.get(path).status_code == 404, path
        # the release: the hold is struck off at once, and shredded behind the answer
        assert c.post(f"/jobs/{state['id']}/files/release").json() == {"released": 2}
        assert c.get(f"/jobs/{state['id']}/files/f1").status_code == 404
        assert c.post(f"/jobs/{state['id']}/files/release").json() == {"released": 0}       # saying it again is nothing
        assert c.get(f"/jobs/{state['id']}").status_code == 200                             # the job itself is still known
        assert _within(15, hold.exists)
        # a job that holds no file: no hold, no files, and nothing served
        before = sorted(p.name for p in (tmp_path / "holds").iterdir())
        plain = _run_in(c, _req().model_dump(mode="json"))
        assert plain["snaffle"].get("files") is None and c.get(f"/jobs/{plain['id']}/files/f1").status_code == 404
        assert sorted(p.name for p in (tmp_path / "holds").iterdir()) == before
        assert c.post(f"/jobs/{plain['id']}/files/release").json() == {"released": 0}


def test_a_job_that_did_not_end_done_loses_its_hold_at_once(settings, monkeypatch, tmp_path):
    monkeypatch.setattr(runner_module, "FILE_HOLD_DIR", tmp_path / "holds")
    died = _Kept(rows=[], files={"10.213.77.10/s/half.vmdk": b"half a file"},
                 proc=_Proc("", 1, "Traceback ... URL: smb2+ntlm-nt://corp.example" + B + "jdoe:" + "ab" * 16 + "@10\n"))
    c, spawns = _runner(settings, monkeypatch, died)
    died.spawns = spawns
    with c:
        state = _run_in(c, _req(keep_files=True, password=None, nt_hash="ab" * 16).model_dump(mode="json"))
        assert state["status"] == "failed" and "ab" * 16 not in str(state)
        assert c.get(f"/jobs/{state['id']}/files/f1").status_code == 404
        assert _within(15, died.hold.exists)                   # a partial file is never loot


def test_a_hold_outlives_its_job_by_an_hour_at_most_and_the_job_is_kept_with_it(settings, monkeypatch, tmp_path):
    monkeypatch.setattr(runner_module, "FILE_HOLD_DIR", tmp_path / "holds")
    monkeypatch.setattr(runner_module, "FILE_HOLD_S", 0.3)      # the hour, made a moment
    content = b"a whole file"
    kept = _Kept(rows=[("KEPT", HIT_ONE, str(len(content)), "0", "PasswordInScript", "10.213.77.10/SYSVOL/scripts/reset.ps1",
                                      digest(content), "")], files={"10.213.77.10/SYSVOL/scripts/reset.ps1": content})
    c, spawns = _runner(settings, monkeypatch, kept)
    kept.spawns = spawns
    with c:
        state = _run_in(c, _req(keep_files=True).model_dump(mode="json"))
        assert state["status"] == "done" and c.get(f"/jobs/{state['id']}/files/f1").content == content
        assert _within(15, kept.hold.exists)                    # the core neither took nor released it
        assert c.get(f"/jobs/{state['id']}/files/f1").status_code == 404
    # the job's own record stays while its hold does, whatever the retention: the core fetches by it
    old = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=600)).isoformat()
    jobs = {"a": {"id": "a", "status": "done", "finished": old}, "b": {"id": "b", "status": "done", "finished": old},
            "c": {"id": "c", "status": "running", "finished": None}}
    runner_module._expire(jobs, 60, held={"b"})
    assert sorted(jobs) == ["b", "c"]
    # at the runner's start every directory under the hold's root is an orphan, and goes
    orphan = tmp_path / "holds" / "0123456789ab"
    orphan.mkdir(parents=True)
    (orphan / "f1").write_bytes(b"left by an earlier life")
    (tmp_path / "holds" / "not-a-job.txt").write_text("not a directory", encoding="utf-8")
    c, _ = _runner(settings, monkeypatch, _wrote(_Proc("Total files downloaded: 0\n")))
    with c:
        assert _within(15, orphan.exists) and (tmp_path / "holds" / "not-a-job.txt").exists()
        # a release for a job this runner never knew shreds what lies in its name, and says zero
        leftover = tmp_path / "holds" / "000000000000"
        leftover.mkdir()
        (leftover / "f1").write_bytes(b"an orphan of an earlier runner")
        assert c.post("/jobs/000000000000/files/release").json() == {"released": 0}
        assert _within(15, leftover.exists)


def test_the_plan_ties_each_hit_to_the_file_the_depot_took(settings, runner):
    content = b'$pass = "Sn@ffled-Pass-99"\r\n'
    original = runner.run_snaffle
    fetched: list = []                   # what the engine asked the runner for, and when it let go

    class Held:
        def __init__(self, data: bytes) -> None:
            self.data, self.size, self.sha256 = data, len(data), digest(data)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc) -> bool:
            return False

        @property
        def chunks(self):
            return iter([self.data])

    async def job_file(job_id: str, file_id: str) -> Held:
        fetched.append((job_id, file_id))
        return Held({"f1": content}[file_id])

    async def release_files(job_id: str) -> int:
        fetched.append(("released", job_id))
        return 1

    runner.job_file, runner.release_files = job_file, release_files     # what the engine takes a file with

    async def run_snaffle(request) -> dict:
        base = await original(request)
        if not request.keep_files:
            return base                                    # a plan that did not ask: the hits as they are
        # what the runner's job returns: the rows as metadata, the job's own id, and each hit told
        # what became of its file. The engine's call takes the files before the ingest runs.
        base["hits"][0].update(unc=HIT_ONE, file_kept=True, file_why="", file_id="f1")
        base["hits"][1].update(unc=HIT_TWO, file_kept=False, file_why=WHY_ROOM, file_id="f2")
        base["files"] = [{"id": "f1", "status": "kept", "host": HOSTS[0], "share": "SYSVOL", "path": "scripts" + B + "reset.ps1",
                          "name": "reset.ps1", "size": len(content), "sha256": digest(content), "rules": "PasswordInScript"},
                         {"id": "f2", "status": "no_room", "host": HOSTS[1], "share": "Users", "path": "admin" + B + "vault.kdbx",
                          "name": "vault.kdbx", "size": None, "sha256": "", "rules": "KeePassFile", "why": WHY_ROOM}]
        base["job_id"] = "job-7"
        base["file_counts"] = {"kept": 1, "no_room": 1}
        base["file_rows"] = 2
        return base

    runner.run_snaffle = run_snaffle
    # HELD OPEN for the plan's life: the engine takes the kept file on a thread (a real await),
    # and on a client that is not held open the plan would end "cancelled" with nothing else
    # said (_run says why)
    with client(settings, runner) as c:
        credential = _ready(c)
        body = {"hosts": HOSTS, "username": "jdoe", "domain": "corp.example", "credential_id": credential,
                "keep_files": True, "keep_max_files": 3, "user_names": ["svc_sql", "Administrator"]}
        plan = c.post("/api/snaffle", json=body, headers=_h(c)).json()
        command = plan["steps"][0]["command"]
        assert plan["status"] == "pending_approval"
        assert "-m <hold> --keep-count 3 --users <workspace>/users.txt --user-min-len 6" in command and "-l " not in command
        made = [row for row in c.harness.evidence.read() if row["kind"] == "plan_created"][-1]["payload"]
        assert made["keep_files"] is True and made["keep_max_files"] == 3 and made["user_names"] == 2
        assert made["user_names_from_directory"] is False
        done = _run(c, **body)
        assert done["status"] == "done", done["steps"][0].get("error")
        asked = runner.snaffles[-1]
        assert asked.keep_files and asked.keep_max_files == 3 and asked.user_names == ["svc_sql", "Administrator"]
        result = done["steps"][0]["result"]
        first, second = result["files"][:2]
        # the engine took the kept file from the runner by the job's id and the file's, and let go
        assert fetched == [("job-7", "f1"), ("released", "job-7")]
        assert first["file_kept"] is True and first["file_loot_id"] and first["file_why"] == ""
        assert second["file_kept"] is False and "file_loot_id" not in second and second["file_why"] == WHY_ROOM
        assert result["kept_files"] == 1 and result["file_counts"] == {"kept": 1, "no_room": 1}
        # the depot holds the text around a match for each hit, from this ingest, and no file item: the
        # file itself was sealed by the engine's call, before, and is not this ingest's to file
        stored = [i for i in c.harness.loot.items.values() if "snaffle" in i.tags and i.sources[-1].origin.endswith(done["id"])]
        assert len(stored) == len(result["files"]) and not [i for i in stored if "kept_file" in i.tags]
        artifact = json.loads((c.harness.dir / "raw" / done["id"] / "snaffle.json").read_text(encoding="utf-8"))
        assert artifact["kept_files"] == 1 and artifact["files"][0]["file_loot_id"] == first["file_loot_id"]
        # a plan that did not ask: no file row, and the hit rows carry nothing about files
        plain = _run(c, hosts=HOSTS, username="jdoe", domain="corp.example", credential_id=credential)
        rows = plain["steps"][0]["result"]["files"]
        assert rows and all("file_kept" not in row and "file_loot_id" not in row for row in rows)
        # what is refused when the plan is made
        for bad in ({"keep_max_files": 0}, {"keep_max_files": 51}, {"user_names": ["bad" + chr(10) + "name"]}):
            refused = c.post("/api/snaffle", json={"hosts": HOSTS, "username": "jdoe", "domain": "corp.example",
                                                   "credential_id": credential, "keep_files": True, **bad}, headers=_h(c))
            assert refused.status_code == 422, bad
        # both ways of naming the accounts at once, or the directory's when none was collected
        both = c.post("/api/snaffle", json={**body, "user_names_from_directory": True}, headers=_h(c))
        assert both.status_code == 422 and "not both" in both.json()["detail"]
        no_directory = c.post("/api/snaffle", json={"hosts": HOSTS, "username": "jdoe", "domain": "corp.example",
                                                    "credential_id": credential, "user_names_from_directory": True}, headers=_h(c))
        assert no_directory.status_code == 422 and "collected directory" in no_directory.json()["detail"]
        # the assistant can ask the same way (the MCP session needs the client's own event loop)
        # the assistant can ask the same way (the MCP session needs the client's own event loop)
        asked = call(c, mcp_session(c), "snaffle", {"hosts": HOSTS, "username": "jdoe", "domain": "corp.example",
                                                    "credential_id": credential, "keep_files": True, "keep_max_files": 2,
                                                    "user_names": ["svc_sql"]})
        assert asked.get("plan_id"), asked
        assert "--keep-count 2 --users <workspace>/users.txt" in c.harness.store.plans[asked["plan_id"]].steps[0].command


def test_the_accounts_snaffler_looks_for_are_picked_from_the_collected_directory(tmp_path):
    import io
    import zipfile

    from turboharness.directory import Directory
    from turboharness.evidence.log import EvidenceLog
    from test_directory import user

    d = Directory(tmp_path, EvidenceLog(tmp_path / "evidence.jsonl", "lab"))
    rows = [
        user(1101, "svc_sql", admincount=True),            # adminCount
        user(1102, "backup_svc", pwdneverexpires=True),    # a password that never expires
        user(1103, "asrep_user", dontreqpreauth=True),     # no Kerberos pre-authentication
        user(1104, "deleg_user", unconstraineddelegation=True),
        user(1105, "ccm_admin"),                          # a service-like name (ccm, adm)
        user(1106, "adsync"),                             # six characters: kept
        user(1107, "adm"),                                # picked by name, three characters: too short
        user(1108, "plain_user"),                         # nothing marks it
        user(1109, "xsql"),                               # picked by name, four characters: too short
    ]
    body = json.dumps({"data": rows, "meta": {"type": "users", "count": len(rows), "version": 6}})
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("20261208101000_users.json", body)
    d.import_archive(out.getvalue(), "collection.zip", "operator")
    found = d.interesting_users()
    assert found["users"] == ["adsync", "asrep_user", "backup_svc", "ccm_admin", "deleg_user", "svc_sql"]
    # `by` counts every account a test picked, before the length: four by name (adm and xsql among them)
    assert found["total"] == 6 and found["by"] == {"admincount": 1, "asrep": 1, "name": 4, "pwdnoexpire": 1, "unconstrained": 1}
    assert d.interesting_users(minimum=3)["users"][:2] == ["adm", "adsync"]
    empty = Directory(tmp_path / "second", EvidenceLog(tmp_path / "evidence.jsonl2", "lab"))
    assert empty.interesting_users() == {"users": [], "total": 0, "by": {}}


# -- a dry run, a listing and a timeout, on the plan ----------------------------------------------------------------

LISTED = [
    ("Share", "\\\\" + HOSTS[0] + B + "public", "", "", "everyone may read"),
    ("File", "\\\\" + HOSTS[0] + B + "public" + B + "notes.txt", "12", "2026-01-06T11:42:59", ""),
    ("Dir", "\\\\" + HOSTS[0] + B + "public" + B + "backup", "", "", ""),
    ("File", "\\\\" + HOSTS[0] + B + "public" + B + "backup" + B + "old.bak", "300", "2026-01-05T10:00:00", ""),
    ("Share", "10.213.77.11:/srv/Users", "", "", ""),
    ("File", "10.213.77.11:/srv/Users" + B + "a" + B + "v.vmdk", "10485761", "2026-01-04T09:00:00", ""),
]
OTHER = ("File", "\\\\" + "10.9.9.9" + B + "public" + B + "not-asked-for.txt", "1", "2026-01-04T09:00:00", "")


def test_a_plan_can_ask_for_a_dry_run_a_listing_and_a_timeout(tmp_path):
    asked = _req(dry_run=True, file_list=True, timeout_s=45)
    argv = snaffle.build_argv(asked, out_dir="/ws/out", base="/ws/dl")
    assert argv[argv.index("--timeout") + 1] == "45" and "--dry-run" in argv and "--filelist" in argv
    shown = snaffle.render_command(asked)
    assert "--chars-after-match 160 --timeout 45 --dry-run --filelist -b <workspace>/dl" in shown
    # nothing asked: the timeout is still on the command, as it stands; the other two are not
    plain = snaffle.build_argv(_req(), out_dir="/ws/out", base="/ws/dl")
    assert plain[plain.index("--timeout") + 1] == "30" and not {"--dry-run", "--filelist"} & set(plain)
    # a dry run opens no file: nothing to keep, no text for an account name
    for bad in ({"keep_files": True}, {"user_names": ["svc_sql"]}):
        with pytest.raises(ValidationError, match="dry_run opens no file"):
            _req(dry_run=True, **bad)
        with pytest.raises(ValidationError, match="dry_run opens no file"):
            snaffle.SnaffleSpec(hosts=HOSTS, username="jdoe", credential_id="loot-1", dry_run=True, **bad)
    assert _req(dry_run=True, file_list=True).dry_run and _req(file_list=True).dry_run is False
    # the timeout's bounds
    assert _req(timeout_s=5).timeout_s == 5 and _req(timeout_s=600).timeout_s == 600 and _req().timeout_s == 30
    for outside in (4, 601, 0, -1):
        with pytest.raises(ValidationError):
            _req(timeout_s=outside)
    # the spec keeps the three and passes them through
    spec = snaffle.SnaffleSpec(hosts=HOSTS, username="jdoe", credential_id="loot-1", dry_run=True, file_list=True, timeout_s=90)
    request = spec.to_request(password="x")
    assert (request.dry_run, request.file_list, request.timeout_s) == (True, True, 90)
    # over NFS too: no file is opened there either, and nothing is refused for want of a login
    assert _nfs(dry_run=True, file_list=True).url().startswith("nfs://")


def test_one_row_of_the_listing_is_read_by_what_it_says(tmp_path):
    row = snaffle.parse_listing_row(LISTED[1][0] + "\t" + "\t".join(LISTED[1][1:]) + "\r\n")
    assert row == {"kind": "file", "host": HOSTS[0], "share": "public", "path": "notes.txt", "unc": LISTED[1][1],
                   "size": "12", "last_write": "2026-01-06T11:42:59", "comment": ""}
    share = snaffle.parse_listing_row("\t".join(LISTED[0]))
    assert (share["kind"], share["path"], share["comment"], share["size"]) == ("share", "", "everyone may read", "0")
    over_nfs = snaffle.parse_listing_row("\t".join(LISTED[5]))
    assert (over_nfs["host"], over_nfs["share"], over_nfs["path"], over_nfs["size"]) == (
        "10.213.77.11", "/srv/Users", "a" + B + "v.vmdk", "10485761")
    cut = snaffle.parse_listing_row("Cut\t1000000\tthe listing stopped here: it is the most one run writes")
    assert cut["kind"] == "cut" and cut["size"] == "1000000"
    # not a row: a hit line, a kept-files row, a path that is neither form, an empty line
    for not_a_row in (LINES[0], "\t".join(("KEPT", HIT_ONE, "25", "49152", "R", "a/b", "0" * 64, "")),
                      "File\tC:" + B + "windows" + B + "win.ini\t1\t2026-01-01T00:00:00\t", "", "Cut"):
        assert snaffle.parse_listing_row(not_a_row) is None
    # a row with no size or time is read with none
    bare = snaffle.parse_listing_row("File\t" + LISTED[1][1])
    assert (bare["size"], bare["last_write"], bare["comment"]) == ("0", "", "")
    # where the rows are read from: nothing there is nothing
    assert snaffle.read_listing(Path("nowhere"), {host.lower() for host in HOSTS}) == {"listing": [], "shares": {}, "rows": 0, "cut": False}


def _listing_dir(tmp_path: Path, rows: list[tuple], cut: bool = False) -> Path:
    out = tmp_path / "out"
    out.mkdir()
    with open(out / "Snaffler_filelist_20260106_114259.tsv", "w", encoding="utf-8", newline="") as handle:
        for row in rows:
            handle.write("\t".join(row) + "\r\n")
        handle.write("this is not a row\r\n")
        if cut:
            handle.write("Cut\t1000000\tthe listing stopped here: it is the most one run writes\r\n")
    return out


def test_the_listing_is_read_bounded_with_a_count_over_every_row(tmp_path):
    out = _listing_dir(tmp_path, LISTED + [OTHER], cut=True)
    hosts = {host.lower() for host in HOSTS}
    found = snaffle.read_listing(out, hosts)
    assert [row["kind"] for row in found["listing"]] == ["share", "file", "dir", "file", "share", "file"]
    assert found["listing"][1] == {"kind": "file", "host": HOSTS[0], "share": "public", "path": "notes.txt",
                                   "unc": LISTED[1][1], "size": "12", "last_write": "2026-01-06T11:42:59"}
    assert "comment" not in found["listing"][0] and "not-asked-for" not in str(found)     # the other host's row is left out
    assert found["rows"] == 6 and found["cut"] is True
    assert found["shares"] == {
        HOSTS[0] + B + "public": {"host": HOSTS[0], "share": "public", "files": 2, "folders": 1, "bytes": 312},
        "10.213.77.11:/srv/Users": {"host": "10.213.77.11", "share": "/srv/Users", "files": 1, "folders": 0, "bytes": 10485761}}
    # bounded: fewer rows come back, and every row is still counted
    short = snaffle.read_listing(out, hosts, max_rows=2)
    assert len(short["listing"]) == 2 and short["rows"] == 6 and short["cut"] is True and len(short["shares"]) == 2
    assert snaffle.LISTING_ROWS == 1000
    # the listing and the kept files' rows are not hit lines
    lines, errors = snaffle.read_results(out)
    assert lines == [] and errors == []


class _Listed:
    """An answer that writes what the classifier writes with --filelist --dry-run: its result file
    (the hits a name alone gives), its listing, and its last line."""

    def __init__(self, rows: list[tuple]) -> None:
        self.rows = rows

    def __call__(self, out_dir: Path) -> _Proc:
        _wrote(_Proc(""))(out_dir)
        with open(out_dir / "Snaffler_filelist_20260106_114259.tsv", "w", encoding="utf-8", newline="") as handle:
            for row in self.rows:
                handle.write("\t".join(row) + "\r\n")
        return _Proc("Dry run: no file was opened. Files listed: 3. Hit by name or extension: 1. Would have been read for a rule: 0\n")


def test_the_job_passes_the_three_to_the_classifier_and_returns_what_it_listed(settings, monkeypatch):
    c, spawns = _runner(settings, monkeypatch, _Listed(LISTED))
    state = _ran(c, _req(dry_run=True, file_list=True, timeout_s=20).model_dump(mode="json"))
    assert state["status"] == "done", state.get("stderr")
    argv = spawns[0]["argv"]
    assert "--dry-run" in argv and "--filelist" in argv and argv[argv.index("--timeout") + 1] == "20"
    result = state["snaffle"]
    assert result["dry_run"] is True and len(result["hits"]) == 3          # the lines it wrote are read as ever
    assert result["stats"] == "Dry run: no file was opened. Files listed: 3. Hit by name or extension: 1. Would have been read for a rule: 0"
    assert result["listed"]["rows"] == 6 and result["listed"]["cut"] is False
    assert [row["path"] for row in result["listed"]["listing"] if row["kind"] == "file" and row["host"] == HOSTS[0]] == [
        "notes.txt", "backup" + B + "old.bak"]
    assert "not-asked-for" not in str(state) and "P@ss" not in str(state) and not Path(spawns[0]["cwd"]).exists()
    # a plan that asked for none of it: the timeout alone is on the command, and no listing comes back
    c, spawns = _runner(settings, monkeypatch, _Listed(LISTED))
    state = _ran(c, _req().model_dump(mode="json"))
    assert state["snaffle"]["dry_run"] is False and "listed" not in state["snaffle"]
    assert not {"--dry-run", "--filelist"} & set(spawns[0]["argv"]) and spawns[0]["argv"][spawns[0]["argv"].index("--timeout") + 1] == "30"
    # what the runner app refuses before a job is made
    body = _req().model_dump(mode="json")
    _ran(c, {**body, "dry_run": True, "keep_files": True}, status=422)
    _ran(c, {**body, "timeout_s": 601}, status=422)
    assert len(spawns) == 1                                   # the one run above: the refusals made no job


def test_the_plan_carries_the_listing_and_says_it_was_a_dry_run(settings, runner):
    original = runner.run_snaffle

    async def run_snaffle(request) -> dict:
        base = await original(request)
        if not request.dry_run:
            return base
        base["dry_run"] = True
        base["listed"] = {"listing": [{"kind": "file", "host": HOSTS[0], "share": "public", "path": "notes.txt",
                                       "unc": LISTED[1][1], "size": "12", "last_write": "2026-01-06T11:42:59"}],
                          "shares": {HOSTS[0] + B + "public": {"host": HOSTS[0], "share": "public", "files": 1400, "folders": 12, "bytes": 9100}},
                          "rows": 1401, "cut": False}
        return base

    runner.run_snaffle = run_snaffle
    c = client(settings, runner)
    credential = _ready(c)
    body = {"hosts": HOSTS, "username": "jdoe", "domain": "corp.example", "credential_id": credential,
            "dry_run": True, "file_list": True, "timeout_s": 120}
    plan = c.post("/api/snaffle", json=body, headers=_h(c)).json()
    assert plan["status"] == "pending_approval" and plan["action_class"] == "auth_traverse"
    assert "--timeout 120 --dry-run --filelist -b <workspace>/dl" in plan["steps"][0]["command"]
    made = [row for row in c.harness.evidence.read() if row["kind"] == "plan_created"][-1]["payload"]
    assert (made["dry_run"], made["file_list"], made["timeout_s"]) == (True, True, 120)
    done = _run(c, **body)
    assert done["status"] == "done", done["steps"][0].get("error")
    asked = runner.snaffles[-1]
    assert asked.dry_run and asked.file_list and asked.timeout_s == 120
    result = done["steps"][0]["result"]
    assert result["dry_run"] is True
    assert result["listed"] == {"rows": 1401, "kept": 1, "cut": False, "shares": 1, "truncated": True}
    assert result["completeness"] == {"state": "partial", "reason": "truncated"}
    assert result["listing"] == [{"kind": "file", "host": HOSTS[0], "share": "public", "path": "notes.txt",
                                  "unc": LISTED[1][1], "size": "12", "last_write": "2026-01-06T11:42:59"}]
    assert result["listing_shares"] == [{"host": HOSTS[0], "share": "public", "files": 1400, "folders": 12, "bytes": 9100}]
    # the evidence log has the counts and not the names
    log = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    rows = [row for row in c.harness.evidence.read() if done["id"] in json.dumps(row) and "listed" in json.dumps(row)]
    assert rows and "notes.txt" not in json.dumps(rows) and all(row["payload"]["listed"]["rows"] == 1401 for row in rows)
    assert [r["payload"]["completeness"] for r in rows if r["kind"] == "step_finished"] == [result["completeness"]]
    artifact = json.loads((c.harness.dir / "raw" / done["id"] / "snaffle.json").read_text(encoding="utf-8"))
    assert artifact["dry_run"] is True and artifact["listing"][0]["path"] == "notes.txt" and artifact["listed"]["rows"] == 1401
    # a plan that is not a dry run and lists nothing says neither
    plain = _run(c, hosts=HOSTS, username="jdoe", domain="corp.example", credential_id=credential)
    plain_result = plain["steps"][0]["result"]
    assert "dry_run" not in plain_result and "listed" not in plain_result and "listing" not in plain_result
    # what is refused when the plan is made
    for bad in ({"keep_files": True}, {"user_names": ["svc_sql"]}, {"timeout_s": 4}):
        refused = c.post("/api/snaffle", json={"hosts": HOSTS, "username": "jdoe", "domain": "corp.example",
                                               "credential_id": credential, "dry_run": True, **bad}, headers=_h(c))
        assert refused.status_code == 422, bad
    # the assistant can ask the same way
    with client(settings, runner) as c:
        asked = call(c, mcp_session(c), "snaffle", {"hosts": HOSTS, "username": "jdoe", "domain": "corp.example",
                                                    "credential_id": credential, "dry_run": True, "file_list": True})
        assert asked.get("plan_id"), asked
        assert "--timeout 30 --dry-run --filelist" in c.harness.store.plans[asked["plan_id"]].steps[0].command


# -- the operator's own rule files, on the plan ----------------------------------------------------------------

RULE = chr(92)


def _rule_text(**row) -> str:
    """One rule as Snaffler's rule files hold it. A list is written with TOML literal strings, so a
    pattern's backslash is itself."""
    lines = ["[[ClassifierRules]]"]
    for key, value in row.items():
        if isinstance(value, list):
            lines.append("%s = [%s]" % (key, ", ".join("'%s'" % item for item in value)))
        else:
            lines.append('%s = "%s"' % (key, value))
    return "\n".join(lines) + "\n"


BACKUPS = _rule_text(EnumerationScope="FileEnumeration", RuleName="KeepBackupsByExtension", MatchAction="Snaffle",
                     Description="an operator's rule", MatchLocation="FileExtension", WordListType="Exact",
                     WordList=[RULE + ".bak", RULE + ".old"], Triage="Yellow")
RELAY = _rule_text(EnumerationScope="FileEnumeration", RuleName="RelayNotesToFileContent", MatchAction="Relay",
                   MatchLocation="FileExtension", WordListType="Exact", WordList=[RULE + ".notes"], Triage="Yellow",
                   RelayTargets=["FindTotpInNotes"]) + _rule_text(
    EnumerationScope="ContentsEnumeration", RuleName="FindTotpInNotes", MatchAction="Snaffle",
    MatchLocation="FileContentAsString", WordListType="Regex", WordList=["totp[-_ ]?secret"], Triage="Red")
IDLE = _rule_text(EnumerationScope="FileEnumeration", RuleName="LooksLikeARule", MatchAction="SendToNextScope",
                  MatchLocation="FileName", WordList=["a"], Triage="Red")
LONELY = _rule_text(EnumerationScope="ContentsEnumeration", RuleName="Lonely", MatchAction="Snaffle",
                    MatchLocation="FileContentAsString", WordListType="Regex", WordList=["a"], Triage="Red")
RULES = [snaffle.RuleFile(name="backups.toml", text=BACKUPS), snaffle.RuleFile(name="relay.toml", text=RELAY)]


def test_a_plan_can_take_the_operators_rule_files_and_refuses_what_would_not_act():
    asked = _req(rule_files=RULES)
    assert [file.name for file in asked.rule_files] == ["backups.toml", "relay.toml"] and asked.rule_mode == "add"
    argv = snaffle.build_argv(asked, out_dir="/ws/out", base="/ws/dl", rules_dir="/ws/rules")
    assert argv[argv.index("--add-rules") + 1] == "/ws/rules" and "--rules" not in argv
    assert "--add-rules <workspace>/rules -b <workspace>/dl" in snaffle.render_command(asked)
    replacing = _req(rule_files=RULES, rule_mode="Replace")            # any letter case, kept as the two words
    assert replacing.rule_mode == "replace"
    argv = snaffle.build_argv(replacing, out_dir="/ws/out", base="/ws/dl", rules_dir="/ws/rules")
    assert argv[argv.index("--rules") + 1] == "/ws/rules" and "--add-rules" not in argv
    # nothing given: neither flag, no directory needed; given without a directory: refused
    plain = snaffle.build_argv(_req(), out_dir="/ws/out", base="/ws/dl")
    assert not {"--rules", "--add-rules"} & set(plain) and _req().rule_files is None
    with pytest.raises(ValueError, match="rules_dir"):
        snaffle.build_argv(asked, out_dir="/ws/out", base="/ws/dl")
    # a file's name is a name and nothing else: no directory, no path, ending .toml
    assert snaffle.RuleFile(name="a-b_1.toml", text=BACKUPS).name == "a-b_1.toml"
    for bad_name in ("../x.toml", "dir" + B + "x.toml", "dir/x.toml", "x.txt", ".toml", "a b.toml", "x" * 90 + ".toml", "x.toml\x00"):
        with pytest.raises(ValidationError, match="name"):           # whatever its fault, the name is what is refused
            snaffle.RuleFile(name=bad_name, text=BACKUPS)
    with pytest.raises(ValidationError):
        snaffle.RuleFile(name="x.toml", text="")
    with pytest.raises(ValidationError):
        snaffle.RuleFile(name="x.toml", text=BACKUPS + "\x00")
    with pytest.raises(ValidationError):
        snaffle.RuleFile(name="x.toml", text="a" * (snaffle.RULE_FILE_BYTES + 1))
    with pytest.raises(ValidationError):
        snaffle.RuleFile(name="x.toml", text=BACKUPS, path="/etc")       # nothing else rides a rule file
    # the shape: at most forty files, each once whatever the case; no mode without files
    assert snaffle.RULE_FILES_MAX == 40 and snaffle.RULE_FILE_BYTES == 64 * 1024 and snaffle.RULE_MODES == ("add", "replace")
    forty = [snaffle.RuleFile(name="r%d.toml" % number, text=BACKUPS.replace("KeepBackupsByExtension", "R%d" % number))
             for number in range(40)]
    assert len(_req(rule_files=forty).rule_files) == 40
    with pytest.raises(ValidationError):
        _req(rule_files=forty + [snaffle.RuleFile(name="r40.toml", text=BACKUPS.replace("KeepBackupsByExtension", "R40"))])
    with pytest.raises(ValidationError, match="each file once"):
        _req(rule_files=RULES + [snaffle.RuleFile(name="Backups.toml", text=BACKUPS.replace("KeepBackupsByExtension", "Other"))])
    for bad in ({"rule_files": []}, {"rule_mode": "merge"}, {"rule_mode": "replace"}):
        with pytest.raises(ValidationError, match="rule"):
            _req(**bad)
    # a rule that would not act is refused where the plan is made, the file and the key named
    idle = [snaffle.RuleFile(name="idle.toml", text=IDLE)]
    with pytest.raises(ValidationError) as refused:
        _req(rule_files=idle)
    said = str(refused.value)
    assert "rule_files, idle.toml, rule 1: MatchAction must be one of Discard, Snaffle, Relay, CheckForKeys, which is what this classifier implements (it is 'SendToNextScope')" in said
    with pytest.raises(ValidationError, match="idle.toml, rule 1: MatchLocation must be one this classifier matches for FileEnumeration"):
        _req(rule_files=[snaffle.RuleFile(name="idle.toml", text=IDLE.replace('"SendToNextScope"', '"Snaffle"').replace('"FileName"', '"FileLength"'))])
    with pytest.raises(ValidationError, match="lonely.toml, rule 1: a ContentsEnumeration rule runs only through a Relay rule"):
        _req(rule_files=[snaffle.RuleFile(name="lonely.toml", text=LONELY)])
    with pytest.raises(ValidationError, match="not TOML"):
        _req(rule_files=[snaffle.RuleFile(name="x.toml", text="not toml [")])
    # a relay may name a default rule while the default set stays, and may not when it is replaced
    to_default = _rule_text(EnumerationScope="FileEnumeration", RuleName="RelayToDefault", MatchAction="Relay",
                            MatchLocation="FileExtension", WordList=["a"], RelayTargets=["KeepCmdCredentials"])
    _req(rule_files=[snaffle.RuleFile(name="r.toml", text=to_default)])
    with pytest.raises(ValidationError, match="RelayTargets names a rule that is nowhere: KeepCmdCredentials"):
        _req(rule_files=[snaffle.RuleFile(name="r.toml", text=to_default)], rule_mode="replace")
    # the spec keeps them and passes them through; the summary names the rules and digests the files
    spec = snaffle.SnaffleSpec(hosts=HOSTS, username="jdoe", credential_id="loot-1", rule_files=RULES)
    request = spec.to_request(password="x")
    assert [file.text for file in request.rule_files] == [BACKUPS, RELAY] and request.rule_mode == "add"
    said = snaffle.rule_summary(request)
    assert said["mode"] == "add" and said["files"] == 2 and said["names"] == ["KeepBackupsByExtension", "RelayNotesToFileContent", "FindTotpInNotes"]
    assert said["sha256"] == {"backups.toml": digest(BACKUPS.encode()), "relay.toml": digest(RELAY.encode())}
    assert "sha256" not in snaffle.rule_summary(request, digests=False) and snaffle.rule_summary(_req()) == {}


class _Rules:
    """An answer that, when the classifier would run, reads the rule directory the command line
    names: what the job wrote there, where."""

    def __init__(self) -> None:
        self.seen: dict = {}

    def __call__(self, out_dir: Path) -> _Proc:
        argv = self.spawns[-1]["argv"]
        folder = Path(argv[argv.index("--add-rules") + 1])
        self.seen["where"] = str(folder)
        self.seen["files"] = sorted((path.name, path.read_text(encoding="utf-8")) for path in folder.iterdir())
        return _wrote(_Proc("Total files downloaded: 0\n"))(out_dir)


def test_the_job_writes_the_rule_files_into_its_workspace_and_says_whose_rules_ran(settings, monkeypatch, tmp_path):
    answer = _Rules()
    c, spawns = _runner(settings, monkeypatch, answer)
    answer.spawns = spawns
    state = _ran(c, _req(rule_files=RULES).model_dump(mode="json"))
    assert state["status"] == "done", state.get("stderr")
    (spawn,) = spawns
    argv = spawn["argv"]
    # when the classifier ran, the files were under the job's workspace, by their own names, as given
    assert answer.seen["where"] == str(Path(spawn["cwd"]) / "rules") == argv[argv.index("--add-rules") + 1]
    assert answer.seen["files"] == [("backups.toml", BACKUPS), ("relay.toml", RELAY)]
    assert state["snaffle"]["rules"] == {"mode": "add", "files": 2, "names": ["KeepBackupsByExtension", "RelayNotesToFileContent", "FindTotpInNotes"]}
    (spawn,) = spawns
    argv = spawn["argv"]
    assert argv[argv.index("--add-rules") + 1] == str(Path(spawn["cwd"]) / "rules")
    folder = tmp_path / "rules"
    snaffle.write_rules(folder, RULES)
    assert sorted((path.name, path.read_text(encoding="utf-8")) for path in folder.iterdir()) == [
        ("backups.toml", BACKUPS), ("relay.toml", RELAY)]
    with pytest.raises(OSError):                                        # never over a directory that is there
        snaffle.write_rules(folder, RULES)
    # the directory was the job's own, and went with the workspace
    assert not Path(spawn["cwd"]).exists() and "P@ss" not in str(state)
    # a plan that gave none: no directory, no flag, nothing said of rules
    c, spawns = _runner(settings, monkeypatch, _wrote(_Proc("Total files downloaded: 0\n")))
    state = _ran(c, _req().model_dump(mode="json"))
    assert "rules" not in state["snaffle"] and not {"--rules", "--add-rules"} & set(spawns[0]["argv"])


def test_the_plan_takes_the_operators_rules_and_refuses_them_from_the_assistant(settings, runner):
    original = runner.run_snaffle

    async def run_snaffle(request) -> dict:
        base = await original(request)
        if request.rule_files:
            base["rules"] = snaffle.rule_summary(request, digests=False)
        return base

    runner.run_snaffle = run_snaffle
    c = client(settings, runner)
    credential = _ready(c)
    login = {"hosts": HOSTS, "username": "jdoe", "domain": "corp.example", "credential_id": credential}
    files = [{"name": "backups.toml", "text": BACKUPS}, {"name": "relay.toml", "text": RELAY}]
    plan = c.post("/api/snaffle", json={**login, "rule_files": files}, headers=_h(c)).json()
    assert plan["status"] == "pending_approval", plan
    # on the approval card: the text the operator is to approve, and whose rules they are
    assert plan["steps"][0]["acting"]["rule_files"] == files
    assert "The operator's own rule files, not Snaffler's: 2 files, laid over Snaffler's default set (rules: " in plan["note"]
    assert "KeepBackupsByExtension, RelayNotesToFileContent, FindTotpInNotes" in plan["note"]
    assert "--add-rules <workspace>/rules -b <workspace>/dl" in plan["steps"][0]["command"]
    made = [row for row in c.harness.evidence.read() if row["kind"] == "plan_created"][-1]["payload"]
    assert made["rules"] == {"mode": "add", "files": 2, "names": ["KeepBackupsByExtension", "RelayNotesToFileContent", "FindTotpInNotes"],
                             "sha256": {"backups.toml": digest(BACKUPS.encode()), "relay.toml": digest(RELAY.encode())}}
    assert (made["rule_mode"], made["rule_files"]) == ("add", 2)
    done = _run(c, **login, rule_files=files)
    assert done["status"] == "done", done["steps"][0].get("error")
    asked = runner.snaffles[-1]
    assert [file.name for file in asked.rule_files] == ["backups.toml", "relay.toml"] and asked.rule_mode == "add"
    result = done["steps"][0]["result"]
    assert result["rules"] == {"mode": "add", "files": 2, "names": ["KeepBackupsByExtension", "RelayNotesToFileContent", "FindTotpInNotes"]}
    # replacing the default set: said so, on the card and on record
    replacing = c.post("/api/snaffle", json={**login, "rule_files": files, "rule_mode": "replace"}, headers=_h(c)).json()
    assert "2 files, replacing Snaffler's default set" in replacing["note"] and "--rules <workspace>/rules -b" in replacing["steps"][0]["command"]
    made = [row for row in c.harness.evidence.read() if row["kind"] == "plan_created"][-1]["payload"]
    assert made["rules"]["mode"] == "replace" and made["rule_mode"] == "replace"
    # a plan that gave none: nothing of rules anywhere
    plain = _run(c, **login)
    assert "rules" not in plain["steps"][0]["result"]
    plain_made = [row for row in c.harness.evidence.read() if row["kind"] == "plan_created"
                  and row["payload"]["plan"] == plain["id"]][-1]["payload"]
    assert plain_made["rules"] is None and plain_made["rule_mode"] is None and plain_made["rule_files"] == 0
    # refused when the plan is made, with the file and the key named
    for bad_files, said in (
            ([{"name": "idle.toml", "text": IDLE}], "rule_files, idle.toml, rule 1: MatchAction must be one of Discard, Snaffle, Relay, CheckForKeys"),
            ([{"name": "../no.toml", "text": BACKUPS}], "a rule file's name is letters, digits, dot, dash or underscore"),
            ([{"name": "lonely.toml", "text": LONELY}], "rule_files, lonely.toml, rule 1: a ContentsEnumeration rule runs only through a Relay rule")):
        refused = c.post("/api/snaffle", json={**login, "rule_files": bad_files}, headers=_h(c))
        assert refused.status_code == 422, bad_files
        assert said in refused.json()["detail"], refused.json()["detail"]
    # the assistant cannot give rules to a plan, whatever it sends: the MCP tool has no such parameter
    from turboharness.playbooks import acting_snaffle
    from turboharness.playbooks.engine import PlaybookError
    with pytest.raises(PlaybookError, match="rule_files are the operator's own rules: the assistant cannot give them"):
        acting_snaffle.create_snaffle(c.harness.playbooks, HOSTS, "jdoe", credential, domain="corp.example", rule_files=files)
    import asyncio

    from turboharness.mcp_server import build_mcp
    from turboharness.service import Harness

    async def asked_of_the_assistant() -> str:
        tool = next(tool for tool in await build_mcp(Harness(settings, runner=runner)).list_tools() if tool.name == "snaffle")
        return json.dumps(tool.model_dump(mode="json"), default=str)      # its whole definition: parameters and text

    shown = asyncio.run(asked_of_the_assistant())
    assert "rule_files" not in shown and "rule_mode" not in shown and "hosts" in shown and "timeout_s" in shown


# -- DFS namespace paths -----------------------------------------------------------------------------

DFS = "\\\\corp.example\\dfs\\finance"
DFS2 = "\\\\corp.example\\dfs\\hr"


def test_dfs_paths_ride_the_classifier_command():
    req = _req(dfs_paths=[DFS, DFS2])
    argv = snaffle.build_argv(req, out_dir="/ws/out", base="/ws/dl")
    assert argv[argv.index("--dfs") + 1] == DFS + "," + DFS2
    assert "--shares" not in argv                                # DFS paths are shares of their own
    assert "--dfs" not in snaffle.build_argv(_req(), out_dir="/ws/out", base="/ws/dl")


def test_what_dfs_paths_refuse():
    for bad in ("corp.example\\dfs", "\\\\corp.example", "\\\\corp.example\\", DFS + "," + DFS2,
                "\\\\corp.example\\dfs\\finance\x00"):
        with pytest.raises(ValidationError):
            _req(dfs_paths=[bad])
    with pytest.raises(ValidationError):          # the same path twice, in another letter case
        _req(dfs_paths=[DFS, DFS.lower()])
    with pytest.raises(ValidationError):          # SMB shares, not NFS exports
        _req(dfs_paths=[DFS], protocol="nfs", password=None, username=None, domain=None)


def test_a_plan_can_name_dfs_paths_and_they_are_on_record(settings, runner):
    c = client(settings, runner)
    credential = _ready(c)
    body = {"hosts": HOSTS, "username": "jdoe", "domain": "corp.example",
            "credential_id": credential, "dfs_paths": [DFS, DFS2]}
    plan = c.post("/api/snaffle", json=body, headers=_h(c))
    assert plan.status_code == 200, plan.text
    plan = plan.json()
    assert f"--dfs {DFS},{DFS2} " in plan["steps"][0]["command"]
    done = _run(c, **body)
    assert done["status"] == "done", done["steps"][0].get("error")
    assert runner.snaffles[-1].dfs_paths == [DFS, DFS2]
    created = [row for row in c.harness.evidence.read() if row["kind"] == "plan_created"][-1]["payload"]
    assert created["dfs_paths"] == [DFS, DFS2]
    for bad in ({"dfs_paths": ["corp.example\\dfs"]}, {"dfs_paths": [DFS + "," + DFS2]}):
        assert c.post("/api/snaffle", json={**body, **bad}, headers=_h(c)).status_code == 422


# -- file-server targets discovered from the collected directory -------------------------------------

def _collected(c) -> None:
    from test_directory import collection

    c.post("/api/directory/import", content=collection(), headers={"X-Filename": "bh.zip",
                                                                  "X-Operator-Token": c.token})
    # dc01 resolves to the excluded gateway address, so the scope policy drops it
    c.harness.directory.set_addresses({
        "web01.corp.local": ["10.213.77.10"],
        "file01.corp.local": ["10.213.77.11"],
        "dc01.corp.local": ["10.213.77.2"],
    })


def test_a_plan_can_take_its_hosts_from_the_collected_directory(settings, runner):
    c = client(settings, runner)
    credential = _ready(c)
    _collected(c)
    body = {"username": "jdoe", "domain": "corp.example", "credential_id": credential,
            "hosts_from_directory": True}
    plan = c.post("/api/snaffle", json=body, headers=_h(c))
    assert plan.status_code == 200, plan.text
    plan = plan.json()
    # file01 (a file-server-like name) ranks above web01 (server OS alone); the gateway is out of scope
    assert plan["targets"] == ["10.213.77.11/32", "10.213.77.10/32"]
    assert "3 file-server candidates" in plan["note"] and "2 in scope" in plan["note"]
    done = _run(c, **body)
    assert done["status"] == "done", done["steps"][0].get("error")
    assert runner.snaffles[-1].hosts == ["10.213.77.11", "10.213.77.10"]
    created = [row for row in c.harness.evidence.read() if row["kind"] == "plan_created"][-1]["payload"]
    assert created["hosts_from_directory"] is True and created["discovered"] == 2


def test_directory_discovery_and_named_hosts_are_merged(settings, runner):
    c = client(settings, runner)
    credential = _ready(c)
    _collected(c)
    body = {"hosts": ["10.213.77.10"], "username": "jdoe", "domain": "corp.example",
            "credential_id": credential, "hosts_from_directory": True}
    plan = c.post("/api/snaffle", json=body, headers=_h(c))
    assert plan.status_code == 200, plan.text
    # the named host stays first, then the discovered one; .10 is not added twice
    assert plan.json()["targets"] == ["10.213.77.10/32", "10.213.77.11/32"]


def test_directory_discovery_needs_a_collected_directory_with_addresses(settings, runner):
    c = client(settings, runner)
    credential = _ready(c)
    body = {"username": "jdoe", "domain": "corp.example", "credential_id": credential,
            "hosts_from_directory": True}
    refused = c.post("/api/snaffle", json=body, headers=_h(c))
    assert refused.status_code == 422 and "collect" in refused.json()["detail"]
    from test_directory import collection

    c.post("/api/directory/import", content=collection(), headers={"X-Filename": "bh.zip",
                                                                  "X-Operator-Token": c.token})
    refused = c.post("/api/snaffle", json=body, headers=_h(c))
    assert refused.status_code == 422 and "resolve" in refused.json()["detail"]
