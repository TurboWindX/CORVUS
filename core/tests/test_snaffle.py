"""tools/snaffle.py and the runner's job, then the plan end to end.

The result lines in the fixtures are pysnaffler's own format, read from its source (v0.0.4,
cmd/proxy... / pysnaffler/scanner.py, SnafflerResult.to_line) and from asysocks' scanner that
writes them: nine tab-separated columns, then the text around the match, ending in CRLF. No SMB
server was available to this file: what a real share yields, and what a refused Windows login
writes to the error file, are for the lab.
"""

from __future__ import annotations

import json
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
from turboharness.tools import snaffle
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
        spawns.append({"argv": list(argv), "cwd": str(workdir)})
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
