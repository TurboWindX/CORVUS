"""tools/fileread.py and the runner's job, then the plan end to end.

smbclient.py's output in the fixtures is its own, read off impacket's SMB server in the runner
image (tests/fixtures/smbclient_outputs.py). The files the credential parser is given are written
here in the shapes scripts and lists have. No lab was available: which files a domain's shares
really hold, and what a refused Windows login prints, are for the lab.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

# importing the API makes every acting tool available
from turboharness.api import app as _app  # noqa: F401
import turboharness.runner as runner_module
from turboharness.policy.scope import ActionClass
from turboharness.runner import create_runner_app
from turboharness.tools import fileread, tickets

from fixtures.smbclient_outputs import RUNS
from test_api import PASSPHRASE, call, client, mcp_session, sign_in
from test_mission import settle

HOST, DC = "10.213.77.20", "10.213.77.10"
PY_, TOOL = "/opt/impacket/bin/python", "/opt/impacket/bin/smbclient.py"
CMDS = "/ws/cmds.txt"
BACKSLASH = chr(92)


def _file(path: str = "finance/passwords.txt", share: str = "share") -> fileread.ShareFile:
    return fileread.ShareFile(share=share, path=path)


def _req(*files, **login) -> fileread.FileReadRequest:
    base = dict(host=HOST, username="jdoe", domain="corp.example", password="P@ss-1")
    base.update(login)
    return fileread.FileReadRequest(files=list(files) or [_file()], **base)


# -- the command line -------------------------------------------------------------------------------

def test_one_run_per_file_with_the_commands_in_a_file_and_nothing_written_to_the_runner():
    argv = fileread.build_argv(_req(), _file(), commands_path=CMDS)
    assert argv == [PY_, TOOL, "-target-ip", HOST, "-inputfile", CMDS, "corp.example/jdoe:P@ss-1@" + HOST]
    assert "-get" not in argv and "-outputfile" not in argv  # the file is printed, never saved
    # as the shell spells it: forward slashes become backslashes, the separator smbclient.py uses
    assert _file().command() == "use share\ncat finance\\passwords.txt\nexit\n"
    shown = fileread.render_command(_req(_file(), _file("scripts/a b.ps1")))
    assert shown.startswith(f"{PY_} {TOOL} -target-ip {HOST} -inputfile <workspace>/cmds.txt corp.example/jdoe:********@{HOST} ")
    assert shown.endswith("(+1 more file)") and "P@ss-1" not in shown


def test_every_login_stops_the_tool_prompting_for_a_password():
    """smbclient.py prompts on the terminal when it has no password, hash, key or -no-pass, and
    dies when there is no terminal to prompt on (exit 1)."""
    nt = _req(nt_hash="ab" * 16, password=None)
    assert fileread.build_argv(nt, _file(), commands_path=CMDS)[6:] == [
        "-hashes", f"{fileread._BLANK_LM}:{'ab' * 16}", f"corp.example/jdoe@{HOST}"]
    aes = _req(password=None, aes_key="cd" * 32, dc_ip=DC, hostname="ws01.corp.example")
    assert fileread.build_argv(aes, _file(), commands_path=CMDS)[6:-1] == [
        "-aesKey", "cd" * 32, "-k", "-no-pass", "-dc-ip", DC]
    assert fileread.build_argv(aes, _file(), commands_path=CMDS)[-1] == "corp.example/jdoe@ws01.corp.example"
    ticket = _req(password=None, use_ccache=True, ccache_b64=tickets.STAND_IN, dc_ip=DC, hostname="ws01.corp.example")
    argv = fileread.build_argv(ticket, _file(), commands_path=CMDS)
    assert argv[6:-1] == ["-k", "-no-pass", "-dc-ip", DC] and tickets.STAND_IN not in " ".join(argv)
    local = _req(domain=None, local_auth=True)
    assert fileread.build_argv(local, _file(), commands_path=CMDS)[-1] == f"jdoe:P@ss-1@{HOST}"
    assert fileread.ACTION_CLASS is ActionClass.auth_traverse


def test_a_share_and_a_path_are_one_command_each():
    """They go into a command file, one command per line: a line break would be a second command."""
    for bad in ({"share": "share\nrm important"}, {"share": "share\rexit"}, {"share": ""}, {"share": "s" * 81},
                {"path": ".." + BACKSLASH + "x"}, {"path": BACKSLASH + "abs"}, {"path": "a" + BACKSLASH + ".." + BACKSLASH + "b"},
                {"path": "-x"}, {"path": "*.txt"}, {"path": ""}, {"path": "a" + chr(0) + "b"}):
        with pytest.raises(ValidationError):
            fileread.ShareFile(**bad)
    spaced = fileread.ShareFile(share="SYSVOL", path="scripts/a b.ps1")
    assert spaced.command() == "use SYSVOL\ncat scripts\\a b.ps1\nexit\n"      # a path keeps its spaces
    assert spaced.where() == "SYSVOL" + BACKSLASH + "scripts" + BACKSLASH + "a b.ps1"
    assert _file(path="dir/x.txt").path == "dir" + BACKSLASH + "x.txt"      # as the shell spells it


def test_the_login_rules():
    with pytest.raises(ValidationError, match="exactly one of"):
        _req(nt_hash="ab" * 16)                       # a password and a hash
    with pytest.raises(ValidationError, match="needs dc_ip"):
        _req(password=None, aes_key="cd" * 32)        # an AES key logs in through the KDC
    with pytest.raises(ValidationError, match="use_ccache and ccache_b64 go together"):
        _req(password=None, use_ccache=True, dc_ip=DC, hostname="ws01.corp.example")
    with pytest.raises(ValidationError, match="not a Kerberos credential cache"):
        _req(password=None, use_ccache=True, ccache_b64="RkFLRS1USUNLRVQ=", dc_ip=DC, hostname="ws01.corp.example")
    with pytest.raises(ValidationError, match="each file once"):
        _req(_file(), _file())
    with pytest.raises(ValidationError, match="min_length|too_short|List should have at least"):
        fileread.FileReadRequest(host=HOST, username="jdoe", domain="corp.example", password="P@ss-1", files=[])
    spec = fileread.FileReadSpec(host=HOST, username="jdoe", domain="corp.example", credential_id="loot-1",
                                 files=[_file()])
    assert spec.to_request(nt_hash="ab" * 16).nt_hash == "ab" * 16 and "P@ss-1" not in str(spec.model_dump())
    with pytest.raises(ValidationError, match="exactly one login"):
        fileread.FileReadSpec(host=HOST, username="jdoe", domain="corp.example", files=[_file()])
    with pytest.raises(ValidationError, match="a Kerberos ticket needs dc_ip"):
        fileread.FileReadSpec(host=HOST, username="jdoe", domain="corp.example", files=[_file()], ticket_id="loot-2")


# -- what smbclient.py printed ------------------------------------------------------------------------

@pytest.mark.parametrize("name, status", [
    ("READ", "read"), ("SCRIPT", "read"), ("SPACED", "read"), ("DEEPER", "read"),
    ("MISSING", "missing"), ("NOT_TEXT", "not_text"), ("NO_SHARE", "no_share"),
    ("EMPTY", "empty"), ("REFUSED_DIR", "refused"),
])
def test_the_real_output_is_read_by_what_it_says(name, status):
    run = RUNS[name]
    file = fileread.ShareFile(**run["file"])
    assert file.where() == RUNS[name]["file"]["share"] + BACKSLASH + RUNS[name]["file"]["path"]
    read = fileread.parse_cat(run["stdout"], file)
    assert read["status"] == status and run["exit"] == 0   # the tool exits 0 also when it read nothing
    if status == "read":
        assert read["text"].startswith(" ") or run["stdout"].split(" # cat ", 1)[1].count("\n") == 1
        assert "note" in read
    else:
        assert read["text"] == ""
        assert read["note"] or status == "empty"


def test_a_guest_login_and_a_run_that_said_nothing():
    run = dict(RUNS["READ"])
    run["stdout"] = run["stdout"].replace("# use share\n", "# use share\n[*] GUEST Session Granted\n")
    read = fileread.parse_cat(run["stdout"], _file())
    assert read["status"] == "read" and "guest account" in read["note"] and "P@ssw0rd-2" in read["text"]
    assert fileread.parse_cat("Impacket v0.13.1 - starting\n\n", _file()) == {
        "status": "nothing_said", "text": "", "note": "smbclient.py printed no file and no reason"}
    truncated = RUNS["READ"]["stdout"].replace("\n# exit\n", "\n")
    assert fileread.parse_cat(truncated, _file())["status"] == "nothing_said"


# -- the credentials in a file's text ----------------------------------------------------------------

SCRIPT = (  # a logon script and a PowerShell deployment script, as shares hold them
    "@echo off\r\n"
    "net use Z: \\\\file01\\data /user:corp\\svc_backup Svc-Backup-2026! /persistent:no\r\n"
    "net user support \"Supp0rt-Local-9\" /add\r\n"
    "cmdkey /generic:TERMSRV/old01 /user:CORP\\administrator /pass:Old-Rdp-Pass-7\r\n"
    "rem password: Remarked-Out-8\r\n"
)
POWERSHELL = (
    "$user = 'CORP\\install'\n"
    "$password = ConvertTo-SecureString 'Winter2026!' -AsPlainText -Force\n"
    "$cred = New-Object System.Management.Automation.PSCredential($user, $password)\n"
    "New-PSDrive -Name X -PSProvider FileSystem -Root \\file01\\data -Credential $cred\n"
    "Invoke-Command -ComputerName dc01 -Credential $cred -ScriptBlock { whoami }\n"
    "$Pass2 = \"Second-Pass-11\"\n"
    "Connect-VIServer -Server vcenter -User administrator@vsphere.local -Password 'Vsp-Pass-12'\n"
    "$password = ConvertTo-SecureString (Read-Host) -AsPlainText -Force\n"
    "$password = $null\n"
    "Write-Host 'Password: ' + $password\n"
    "$plain = 'Password: Plain-Text-13'\n"
)
LIST = "jdoe:Winter2026!\r\nsvc_sql;Sql-S3rver-1\r\n administrator | Admin-Pass-14\r\n\n"
NOTES = "Connected to the host.\nAll good.\nsvc: x\n"


def _found(text: str, name: str, **more) -> list[tuple[str, str, str]]:
    return [(c["account"], c["realm"], c["value"]) for c in fileread.secrets_in(text, filename=name, **more)]


def test_a_batch_script_yields_the_passwords_it_names_with_their_accounts():
    assert _found(SCRIPT, "logon.bat", domain="corp.example") == [
        ("svc_backup", "corp", "Svc-Backup-2026!"), ("support", "corp.example", "Supp0rt-Local-9"),
        ("administrator", "CORP", "Old-Rdp-Pass-7"), ("", "corp.example", "Remarked-Out-8")]
    # the realm comes from what the line wrote, else from the domain of the request
    assert _found(SCRIPT, "logon.bat", domain=None)[0][1] == "corp"


def test_a_powershell_script_yields_what_is_assigned_and_never_a_variable_or_a_call():
    """A password that is read from the console, or set to nothing, is not one: only what the
    script holds in clear text is."""
    assert _found(POWERSHELL, "deploy.ps1", domain="corp.example") == [
        ("", "corp.example", "Winter2026!"), ("", "corp.example", "Second-Pass-11"),
        ("", "corp.example", "Vsp-Pass-12"), ("", "corp.example", "Plain-Text-13")]
    record = fileread.secrets_in(POWERSHELL, filename="deploy.ps1", domain="corp.example")[0]
    assert record["kind"] == "password" and record["valid"] is False     # untested until a login says
    assert record["label"] == "read from deploy.ps1 (ConvertTo-SecureString)" and record["meta"] == {
        "how": "ConvertTo-SecureString", "line": "2"}


def test_a_list_of_credentials_is_read_when_the_file_is_one():
    """By its name, or by its shape: enough lines of account, a sign, a password."""
    assert _found(LIST, "users and passwords.txt", domain="corp.example") == [
        ("jdoe", "corp.example", "Winter2026!"), ("svc_sql", "corp.example", "Sql-S3rver-1"),
        ("administrator", "corp.example", "Admin-Pass-14")]
    shaped = LIST.replace("svc_sql;", "svc_ops;") + "a.user:P-1\nb.user:P-2\nc.user:P-3\n"
    assert len(fileread.secrets_in(shaped, filename="export.csv", domain=None)) == 6   # a list by its shape
    # two words on a line are a credential only in a file named for them, and only when the
    # second word looks like a password (a digit, a symbol or both cases): not a sentence
    assert _found(NOTES, "notes.txt", domain=None) == [] and _found(NOTES, "passwords.txt", domain=None) == []
    pairs = "administrator P@ssw0rd-3\nsvc_sql Sql-S3rver-1\nsomeone welcome\nAll good.\n"
    assert _found(pairs, "accounts.txt", domain=None) == [
        ("administrator", "", "P@ssw0rd-3"), ("svc_sql", "", "Sql-S3rver-1")]


def test_a_file_of_passwords_alone_is_a_list_of_passwords_without_accounts():
    assert _found("admin\nP@ssw0rd-2\n\n", "passwords.txt", domain="corp.example") == [
        ("", "corp.example", "admin"), ("", "corp.example", "P@ssw0rd-2")]
    assert _found("admin\nP@ssw0rd-2\n", "readme.txt", domain=None) == []


@pytest.mark.parametrize("line, name", [
    ("password = true", "app.conf"), ("password = none", "app.conf"), ("Password: ***", "notes.txt"),
    ("password=********", "web.config"), ("Password = <YourPassword>", "install.txt"),
    ("$password = ConvertTo-SecureString -String (Get-Credential)", "a.ps1"),
    ("password is ...........................", "long.txt"), ("password = $env:SECRET", "a.ps1"),
])
def test_what_is_not_a_password_is_not_taken(line, name):
    assert fileread.secrets_in(line + "\n", filename=name, domain=None) == []


def test_at_most_a_cap_of_candidates_from_one_file():
    many = "".join(f"user{n}:Pass-{n}\n" for n in range(200))
    found = fileread.secrets_in(many, filename="users.txt", domain=None)
    assert len(found) == fileread.MAX_PER_FILE and len({c["value"] for c in found}) == fileread.MAX_PER_FILE


# -- what is worth reading -----------------------------------------------------------------------------

def test_text_files_under_the_limit_are_worth_reading_and_binary_keystores_are_not():
    assert fileread.parse_size("534 B") == 534 and fileread.parse_size("1.20 KB") == 1228 and fileread.parse_size("") == 0
    yes = [{"path": "NETLOGON\\logon.bat"}, {"path": "scripts/reset.ps1"}, {"path": "Users/bob/unattend.xml"},
           {"path": "finance/passwords.txt", "size": "2.00 KB"}, {"path": "etc/shadow", "label": "name:shadow"},
           {"path": "home/bob/.git-credentials", "label": "ext:git-credentials"}]
    no = [{"path": "admin/vault.kdbx"}, {"path": "finance/big.txt", "size": "3.00 MB"},
          {"path": "certs/server.pfx"}, {"path": "tools/setup.exe"}, {"path": "files/ntds.dit"}]
    assert all(fileread.worth_reading(f) for f in yes) and not any(fileread.worth_reading(f) for f in no)


# -- through the real runner app --------------------------------------------------------------------

class _Proc:
    def __init__(self, stdout: str, returncode: int = 0, stderr: str = ""):
        self.returncode = returncode
        self._out, self._err = stdout.encode("utf-8"), stderr.encode("utf-8")

    async def communicate(self):
        return self._out, self._err


def _runner(settings, monkeypatch, answer):
    """The runner app with smbclient.py replaced by `answer(file) -> _Proc`."""
    spawns: list[dict] = []

    async def fake_exec(*argv, **kwargs):
        workdir = Path(kwargs["cwd"])
        commands = (workdir / "cmds.txt").read_text(encoding="utf-8")
        spawns.append({"argv": list(argv), "cwd": str(workdir), "commands": commands})
        return answer(commands)

    monkeypatch.setattr(runner_module.asyncio, "create_subprocess_exec", fake_exec)

    async def gate():
        return {"locked": True, "selected": "10.213.77.0/24", "interface": "eth1", "problem": "", "generation": 1}

    async def table():
        return [{"dst": "10.213.77.0/24", "dev": "eth1"}]

    return TestClient(create_runner_app(settings, gate=gate, routes=table)), spawns


def _by_commands(answer: dict[str, _Proc]):
    return lambda commands: answer[commands]       # the runner writes exactly ShareFile.command()


def _fileread(c, body, status=200):
    with c:
        created = c.post("/fileread", json=body)
        assert created.status_code == status, created.text
        if status != 200:
            return None
        for _ in range(200):
            state = c.get(f"/jobs/{created.json()['id']}").json()
            if state["status"] != "running":
                return state
    raise AssertionError("the job did not end")


def test_the_job_reads_each_file_and_hands_back_only_what_it_found(settings, monkeypatch):
    files = [_file("finance/passwords.txt"), _file("finance/no-such-file.txt"), _file("finance/big.bin")]
    # the double answers with what the real tool printed for exactly these commands (the fixtures)
    answer = {files[at].command(): _Proc(RUNS[name]["stdout"])
              for at, name in enumerate(("READ", "MISSING", "NOT_TEXT"))}
    c, spawns = _runner(settings, monkeypatch, _by_commands(answer))
    state = _fileread(c, _req(*files).model_dump(mode="json"))
    assert state["status"] == "done", state.get("stderr")
    result = state["fileread"]
    slash = "finance" + BACKSLASH
    assert [(row["path"], row["status"]) for row in result["files"]] == [
        (slash + "passwords.txt", "read"), (slash + "no-such-file.txt", "missing"), (slash + "big.bin", "not_text")]
    assert result["counts"] == {"read": 1, "missing": 1, "not_text": 1} and result["credentials"] == 2
    assert [(r["account"], r["value"]) for r in result["records"]] == [("", "admin"), ("", "P@ssw0rd-2")]
    assert all(r["found_on"] == [HOST] and r["valid"] is False for r in result["records"])
    # the file's text as the tool printed it never leaves the job: only what was found in it
    assert " # cat " not in str(state) and "Impacket v0.13.1" not in str(state) and "P@ss-1" not in str(state)
    assert len(spawns) == 3 and all(not Path(s["cwd"]).exists() for s in spawns)   # each run's workspace, shredded
    assert all(s["argv"][5] == str(Path(s["cwd"]) / "cmds.txt") for s in spawns)   # the commands, in the workspace


def test_a_login_that_did_not_get_in_fails_the_job_with_the_tools_reason_and_no_login(settings, monkeypatch):
    traceback = ("Traceback (most recent call last):\n  ... SessionError: SMB SessionError: code: 0xc000006d - "
                 "STATUS_LOGON_FAILURE\nCommand: corp.example\\jdoe:P@ss-1@10.213.77.20\n")
    dead = _Proc("Impacket v0.13.1 - Copyright Fortra, LLC, and its affiliated companies \n\n", 1, traceback)
    c, spawns = _runner(settings, monkeypatch, lambda commands: dead)
    state = _fileread(c, _req(_file(), _file("b.txt")).model_dump(mode="json"))
    assert state["status"] == "failed" and "STATUS_LOGON_FAILURE" in state["stderr"]
    assert "P@ss-1" not in str(state) and "********" in state["stderr"]
    assert len(spawns) == 1 and state["fileread"]["records"] == []


def test_nothing_read_is_not_a_success(settings, monkeypatch):
    first, second = _file("finance/no-such-file.txt"), _file("x.txt", "nosuchshare")
    answer = {first.command(): _Proc(RUNS["MISSING"]["stdout"]),
              second.command(): _Proc(RUNS["NO_SHARE"]["stdout"])}
    c, _ = _runner(settings, monkeypatch, _by_commands(answer))
    state = _fileread(c, _req(first, second).model_dump(mode="json"))
    assert state["status"] == "failed" and "none of the 2 files could be read" in state["stderr"]
    assert "STATUS_NO_SUCH_FILE" in state["stderr"] and state["fileread"]["records"] == []


def test_the_job_takes_a_ticket_and_checks_the_domain_controller_too(settings, monkeypatch):
    c, spawns = _runner(settings, monkeypatch, lambda commands: _Proc(RUNS["READ"]["stdout"]))
    ticket = _req(password=None, use_ccache=True, ccache_b64=tickets.STAND_IN, dc_ip=DC, hostname="ws01.corp.example")
    state = _fileread(c, ticket.model_dump(mode="json"))
    assert state["status"] == "done"
    (spawn,) = spawns
    assert spawn["argv"][6:10] == ["-k", "-no-pass", "-dc-ip", DC] and tickets.STAND_IN not in " ".join(spawn["argv"])
    _fileread(c, {**ticket.model_dump(mode="json"), "dc_ip": "10.9.9.9"}, status=403)  # the KDC, not signed off
    _fileread(c, {**ticket.model_dump(mode="json"), "dc_ip": "dc01"}, status=422)


def test_read_files_needs_the_host_in_scope_and_the_share_names_valid(settings, monkeypatch):
    c, _ = _runner(settings, monkeypatch, lambda commands: _Proc(RUNS["READ"]["stdout"]))
    body = _req().model_dump(mode="json")
    _fileread(c, {**body, "host": "10.9.9.9"}, status=403)       # an authenticated read must be allowed outright
    _fileread(c, {**body, "files": [{"share": "s\nrm x", "path": "a"}]}, status=422)   # a second command, refused
    _fileread(c, {**body, "files": [{"share": "s", "path": ".." + BACKSLASH + "x"}]}, status=422)


# -- as a plan, end to end ---------------------------------------------------------------------------

LOGIN = "Admin-P@ss-1"


def _ready(c) -> str:
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    return c.post("/api/loot", json={"kind": "password", "value": LOGIN, "account": "jdoe",
                                     "realm": "corp.example"}, headers=_h(c)).json()["id"]


def _h(c):
    return {"X-Operator-Token": c.token}


def _spidered(c, credential) -> dict:
    """A finished spider plan on 10.213.77.10: the fake found a keystore (not text) and a script."""
    created = c.post("/api/spider", json={"target": "10.213.77.10", "domain": "corp.example", "username": "jdoe",
                                          "credential_id": credential}, headers=_h(c)).json()
    c.post(f"/api/plans/{created['id']}/approve", headers=_h(c))
    settle(c, created["id"])
    return c.get(f"/api/plans/{created['id']}").json()


def _run(c, **body) -> dict:
    created = c.post("/api/read_files", json=body, headers=_h(c))
    assert created.status_code == 200, created.text
    plan = created.json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
    settle(c, plan["id"])
    return c.get(f"/api/plans/{plan['id']}").json()


def _everywhere(c, done: dict) -> str:
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    return evidence + state + str(done)


def test_the_plan_takes_what_the_spider_found_that_is_text_and_stores_what_it_holds(settings, runner):
    c = client(settings, runner)
    credential = _ready(c)
    spider = _spidered(c, credential)
    assert {f["path"] for f in spider["steps"][0]["result"]["files"]} == {"admin/vault.kdbx", "logon.bat"}

    plan = c.post("/api/read_files", json={"host": "10.213.77.10", "username": "jdoe", "domain": "corp.example",
                                           "credential_id": credential}, headers=_h(c)).json()
    assert plan["kind"] == "read_files" and plan["action_class"] == "auth_traverse" and plan["status"] == "pending_approval"
    files = plan["steps"][0]["acting"]["files"]
    assert [(f["share"], f["path"]) for f in files] == [("NETLOGON", "logon.bat")]   # the keystore is not text
    assert plan["steps"][0]["command"].startswith(
        f"{PY_} {TOOL} -target-ip 10.213.77.10 -inputfile <workspace>/cmds.txt corp.example/jdoe:********@10.213.77.10")
    assert LOGIN not in str(plan) and runner.filereads == []

    done = _run(c, host="10.213.77.10", username="jdoe", domain="corp.example", credential_id=credential)
    assert done["status"] == "done", done["steps"][0].get("error")
    request = runner.filereads[-1]
    assert request.password == LOGIN and [(f.share, f.path) for f in request.files] == [("NETLOGON", "logon.bat")]
    result = done["steps"][0]["result"]
    assert result["read"] == 1 and result["credentials"] == 1 and result["accounts"] == ["corp.example\\svc_share"]
    stored = [i for i in c.harness.loot.items.values() if i.kind.value == "password" and i.account == "svc_share"]
    (found,) = stored
    assert found.status.value == "untested" and found.found_on == ["10.213.77.10"]
    assert found.sources[-1].tool == "smbclient.py" and found.sources[-1].origin == f"read_files:{done['id']}"
    assert c.harness.loot.reveal([found.id], "t")[0]["value"] == "Read-From-Share-5566"
    for secret in (LOGIN, "Read-From-Share-5566"):
        assert secret not in _everywhere(c, done)
    artifact = json.loads((c.harness.dir / "raw" / done["id"] / "read_files.json").read_text(encoding="utf-8"))
    assert artifact["credentials"] == 1 and "records" not in artifact

    # the file is read: a later plan does not take it again, and nothing is left to read
    again = c.post("/api/read_files", json={"host": "10.213.77.10", "username": "jdoe", "domain": "corp.example",
                                            "credential_id": credential}, headers=_h(c))
    assert again.status_code == 422 and "nothing to read on 10.213.77.10" in again.json()["detail"]


def test_files_can_be_named_and_a_missing_host_is_refused(settings, runner):
    c = client(settings, runner)
    credential = _ready(c)
    done = _run(c, host="10.213.77.20", username="jdoe", domain="corp.example", credential_id=credential,
                files=[{"share": "SYSVOL", "path": "corp.example/scripts/deploy.ps1"}])
    assert done["status"] == "done" and done["steps"][0]["result"]["credentials"] == 1
    bad = c.post("/api/read_files", json={"host": "10.213.77.20", "username": "jdoe", "domain": "corp.example",
                                          "credential_id": credential,
                                          "files": [{"share": "S", "path": ".." + BACKSLASH + "boot.ini"}]},
                 headers=_h(c))
    assert bad.status_code == 422 and "no '..'" in bad.json()["detail"]
    both = c.post("/api/read_files", json={"host": "10.213.77.20", "username": "jdoe", "domain": "corp.example",
                                           "credential_id": credential, "ticket_id": credential}, headers=_h(c))
    assert both.status_code == 422 and "exactly one of" in both.json()["detail"]


def test_a_failed_read_leaks_no_login(settings, runner):
    c = client(settings, runner)
    credential = _ready(c)

    async def echoing(request):
        raise RuntimeError(f"smbclient.py: login {request.password} refused")

    runner.run_fileread = echoing
    done = _run(c, host="10.213.77.20", username="jdoe", domain="corp.example", credential_id=credential,
                files=[{"share": "SYSVOL", "path": "x.txt"}])
    assert done["status"] == "failed" and "********" in done["steps"][0]["error"]
    assert LOGIN not in _everywhere(c, done)


def test_the_assistant_reads_what_it_is_for(settings, runner):
    with client(settings, runner) as c:   # one event loop for the assistant's session
        credential = _ready(c)
        _spidered(c, credential)
        session = mcp_session(c)
        asked = call(c, session, "read_files", {"host": "10.213.77.10", "username": "jdoe", "domain": "corp.example",
                                                "credential_id": credential})
        assert asked["plan_id"] and asked["status"] == "pending_approval" and LOGIN not in str(asked)
        entry = call(c, session, "playbook", {"id": "read_files"})
        assert "spray" in " ".join(entry["tradecraft"]["chain"]) and any("instructions" in line for line in entry["tradecraft"]["cautions"])
        refused = call(c, session, "read_files", {"host": "10.213.77.10", "username": "jdoe",
                                                  "credential_id": credential, "ticket_id": credential})
        assert "exactly one of" in refused["error"]


def test_the_nudges_chain_spider_to_read_files_and_on_to_a_login_test(settings, runner):
    """After a spider plan the assistant is told which files are worth reading; after the reading it
    is told that what was found is untested and how to test it (spray, one account at a time)."""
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

    spider = _spidered(c, credential)
    text = said(spider["id"])
    assert "1 files on 10.213.77.10 that are text and worth reading: propose read_files for that host" in text
    read = _run(c, host="10.213.77.10", username="jdoe", domain="corp.example", credential_id=credential)
    text = said(read["id"])
    assert "1 password candidates read off the shares are in the depot, untested" in text
    assert "propose spray with that one account" in text and "do not try it on accounts you guessed" in text
    assert LOGIN not in text and "Read-From-Share-5566" not in text
