"""What the runner guarantees for every tool, structurally -- not per tool.

  * a job runs in a workspace of its own, under an environment that points HOME, TMPDIR and the nxc
    state directory inside it, so whatever a tool writes beside stdout is shredded with the job;
  * every call that starts a tool goes through one function, and that function applies the policy;
  * a job never ends wedged in "running", its workspace is always shredded, and a change left
    unreverted on the target is reported even when the job failed;
  * a request with no address to check sends nothing, on every endpoint;
  * finished jobs (results are secrets) do not pile up in the runner's memory.

The background for the environment policy is in runner.tool_env: nxc keeps every credential it
recovers in a workspace database and every DPAPI secret in a log file under its state directory,
and the LSASS modules copy the whole dump back to the runner without deleting it.
"""

from __future__ import annotations

import ast
import asyncio
import base64
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import turboharness.runner as runner_module
from turboharness import runner
from turboharness.runner import _CHANGES, _nxc_mentioned_the_target, create_runner_app
from turboharness.tools import certipy, dacl, delegation, lsass, shadowcred, ticketer

RUNNER_SOURCE = Path(runner.__file__).read_text(encoding="utf-8")
DEVICE = "11111111-2222-3333-4444-555555555555"
PFX = b"PKCS12-bytes-standing-in-for-a-minted-certificate"


# -- the environment itself ----------------------------------------------------------------------

def _inside(workdir: Path, variable: str, env: dict) -> bool:
    return Path(env[variable]) == workdir or workdir in Path(env[variable]).parents


def test_tool_env_points_every_writable_location_into_the_workspace(tmp_path):
    env = runner.tool_env(tmp_path)
    assert set(env) == {"PATH", "HOME", "TMPDIR", "NXC_PATH", "LANG", "TERM", "NO_COLOR",
                        "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE"}
    for variable in ("HOME", "TMPDIR", "NXC_PATH"):
        assert _inside(tmp_path, variable, env) and Path(env[variable]).is_dir()
    assert "KRB5CCNAME" not in env  # no ticket was materialized: a tool's -k finds none


def test_tool_env_shows_a_ticket_only_when_the_job_materialized_one(tmp_path):
    (tmp_path / runner.CCACHE_NAME).write_bytes(b"ccache")
    env = runner.tool_env(tmp_path)
    assert env["KRB5CCNAME"] == str(tmp_path / runner.CCACHE_NAME)


def test_tool_env_inherits_nothing_but_the_path(tmp_path, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://attacker:8080")
    monkeypatch.setenv("KRB5CCNAME", "/someone/elses/ccache")
    monkeypatch.setenv("PYTHONPATH", "/tmp/evil")
    monkeypatch.setenv("TH_ENGAGEMENT_DIR", "/engagement")
    env = runner.tool_env(tmp_path)
    assert not {"HTTPS_PROXY", "KRB5CCNAME", "PYTHONPATH", "TH_ENGAGEMENT_DIR"} & set(env)
    assert env["PATH"] == __import__("os").environ["PATH"]


def test_tool_env_works_without_a_path_in_the_parent(tmp_path, monkeypatch):
    monkeypatch.delenv("PATH", raising=False)
    assert runner.tool_env(tmp_path)["PATH"] == runner._DEFAULT_PATH


# -- the policy is applied in one place, so no tool can go around it -----------------------------

def _enclosing_function(tree: ast.AST, call: ast.Call) -> str:
    """The innermost function the call sits in (the one that starts latest)."""
    enclosing = [n for n in ast.walk(tree)
                 if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and call in ast.walk(n)]
    return max(enclosing, key=lambda n: n.lineno).name


def _calls(tree: ast.AST, name: str) -> list[ast.Call]:
    return [n for n in ast.walk(tree)
            if isinstance(n, ast.Call) and getattr(n.func, "attr", getattr(n.func, "id", "")) == name]


def test_tools_are_started_in_four_places_and_the_three_tool_paths_apply_the_policy():
    """If a tool is ever started somewhere else, this fails first -- not a job on an engagement."""
    tree = ast.parse(RUNNER_SOURCE)
    spawns = _calls(tree, "create_subprocess_exec")
    assert sorted(_enclosing_function(tree, call) for call in spawns) == [
        "_capture", "_exec", "relay_start", "relay_start_krbrelayx", "run", "run_plugin"]
    # _capture runs `ip`, which needs nothing; the nmap scan keeps its own reader. A plugin is
    # started in a place of its own (its own timeout, a cap on what is read, one more variable for
    # the secret it named), under the same environment as every tool.
    for call in spawns:
        if _enclosing_function(tree, call) in ("_exec", "relay_start", "relay_start_krbrelayx", "run_plugin"):
            applied = [kw.value for kw in call.keywords if kw.arg == "env"]
            assert len(applied) == 1 and "tool_env(" in ast.unparse(applied[0])


# What NetExec prints the first time it uses a state directory, copied from the installed nxc
# 1.5.1 run against a closed port 445 under the job's environment (fresh NXC_PATH, HOME, TMPDIR):
# 22 lines about itself on stdout, nothing about the target, exit code 0. Since the runner gives
# every job a fresh state directory, this is how EVERY NetExec job's output opens.
NXC_FIRST_RUN = "\n".join([
    "[*] Creating missing folder logs",
    "[*] Creating missing folder modules",
    "[*] Creating missing folder workspaces",
    "[*] Creating missing folder obfuscated_scripts",
    "[*] Creating missing folder screenshots",
    "[*] Creating missing folder logs/sam",
    "[*] Creating missing folder logs/lsa",
    "[*] Creating missing folder logs/ntds",
    "[*] Creating missing folder logs/dpapi",
    "[*] Creating default workspace",
    "[*] Initializing WINRM protocol database",
    "[*] Initializing MSSQL protocol database",
    "[*] Initializing LDAP protocol database",
    "[*] Initializing NFS protocol database",
    "[*] Initializing SSH protocol database",
    "[*] Initializing VNC protocol database",
    "[*] Initializing FTP protocol database",
    "[*] Initializing WMI protocol database",
    "[*] Initializing SMB protocol database",
    "[*] Initializing PSQL protocol database",
    "[*] Initializing RDP protocol database",
    "[*] Copying default configuration file",
]) + "\n"

HOST_BANNER = "SMB         10.0.0.5        445    WS01             [*] Windows 10 Build 17763 (name:WS01)\n"


def test_netexec_mentioned_the_target():
    """The first-run setup lines are NetExec talking about its own state directory. A run whose
    output holds nothing else never reached the target."""
    said = runner_module._nxc_mentioned_the_target
    assert said("") is False and said("  \n\n") is False
    assert said(NXC_FIRST_RUN) is False
    assert said(NXC_FIRST_RUN + HOST_BANNER) is True
    assert said(NXC_FIRST_RUN + "SMB  10.0.0.5  445  WS01  [-] CORP\\jdoe:pw STATUS_LOGON_FAILURE\n") is True
    assert said(NXC_FIRST_RUN + "LDAP  10.0.0.5  389  DC01  [+] corp.example\\jdoe:pw\n") is True
    assert said("\x1b[1;92m[*] Creating missing folder logs\x1b[0m\n") is False   # coloured
    assert said("[*] Creating missing folder logs/something-new\n") is False      # a folder not seen yet
    assert said("[*] Initializing NEWPROTO protocol database\n") is False


def test_every_exec_call_names_its_workspace():
    """`_exec` and its NetExec wrapper `_exec_nxc` (the name of either appears in the function called)."""
    tree = ast.parse(RUNNER_SOURCE)
    execs = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
             and {c.id for c in ast.walk(n.func) if isinstance(c, ast.Name)} & {"_exec", "_exec_nxc"}]
    assert len(execs) >= 40  # every acting tool's calls (42 when this was written)
    assert all(any(kw.arg == "workdir" for kw in call.keywords) for call in execs)
    # and nothing chooses a working directory by hand any more: _exec derives it from the workspace
    assert [call for call in execs if any(kw.arg == "cwd" for kw in call.keywords)] == []


NXC_RUNS = ("kerberoast.build_argv(req, outfile=", "spray.build_argv(req, userfile=",
            "gpp.build_argv(req, module)", "spider.build_argv(req, output_folder=", "dcsync.build_argv(req)",
            "ldap_enum.build_argv(req)", "lsass.build_argv(req, workdir=", "dpapi.build_argv(req)",
            "nopac.build_argv(req)", "zerologon.build_argv(req)")


def test_every_netexec_run_goes_through_the_wrapper_that_fails_on_nothing_printed():
    """A NetExec run that prints nothing is a host that was not reached (see runner._exec_nxc). Any
    of these tools started with the plain _exec would again report it as a run that found nothing."""
    for builder in NXC_RUNS:
        assert RUNNER_SOURCE.count(f"await _exec_nxc(job, {builder}") == 1, builder
    # the lockout governor's policy read is a NetExec run too, made on the job's behalf
    assert RUNNER_SOURCE.count("await _exec_nxc(probe, argv, workdir=workdir)") == 1


# -- the supervisor: how a job is allowed to end -------------------------------------------------

def _job():
    return {"id": "abc", "status": "running", "stderr": "", "result": {}}


def _run_supervise(job, workdir, steps, procs=None):
    asyncio.run(runner_module._supervise(job, workdir, steps, result_key="result", initial={},
                                         procs=procs if procs is not None else {}))


def test_a_job_that_raises_ends_failed_and_its_workspace_is_gone(tmp_path):
    workdir = tmp_path / "ws"
    workdir.mkdir()
    (workdir / "loot" / "x").parent.mkdir()
    (workdir / "loot" / "x").write_bytes(b"secret")
    job, procs = _job(), {"abc": object()}

    async def explodes(job, workdir):
        raise TypeError("string indices must be integers")

    _run_supervise(job, workdir, explodes, procs)
    assert job["status"] == "failed" and "TypeError" in job["stderr"]
    assert job["finished"] and job["result"] == {} and "abc" not in procs and not workdir.exists()


def test_a_job_that_returns_without_saying_how_it_went_ends_failed(tmp_path):
    workdir = tmp_path / "ws"
    workdir.mkdir()

    async def silent(job, workdir):
        pass

    job = _job()
    _run_supervise(job, workdir, silent)
    assert job["status"] == "failed" and "without a result" in job["stderr"]


def test_a_job_that_said_done_is_left_done_and_the_workspace_is_still_shredded(tmp_path):
    workdir = tmp_path / "ws"
    workdir.mkdir()

    async def fine(job, workdir):
        job.update(status="done", result={"ok": True})

    job = _job()
    _run_supervise(job, workdir, fine)
    assert job["status"] == "done" and job["result"] == {"ok": True} and not workdir.exists()


def test_a_failed_job_reports_a_change_it_left_unreverted(tmp_path):
    """The core reads the stderr of a failed job, never its result. So the one thing that must
    survive a failure -- 'the directory is still modified, close it by hand' -- is put there."""
    workdir = tmp_path / "ws"
    workdir.mkdir()

    async def window_left_open(job, workdir):
        job["dacl"] = {"revert_failed": True, "manual_revert": "impacket.py dacledit.py -action remove ***"}

    job = _job()
    _run_supervise(job, workdir, window_left_open)
    assert job["status"] == "failed"
    assert "was NOT reverted" in job["stderr"] and "dacledit.py -action remove" in job["stderr"]
    assert job["result"] == {} and job["dacl"]["revert_failed"] is True  # the result itself is kept


def test_a_successful_job_with_an_unreverted_change_is_not_duplicated_into_stderr(tmp_path):
    workdir = tmp_path / "ws"
    workdir.mkdir()

    async def done(job, workdir):
        job["shadowcred"] = {"revert_failed": True, "manual_revert": "nxc ... ACTION=remove"}
        job["status"] = "done"

    job = _job()
    _run_supervise(job, workdir, done)
    assert job["stderr"] == ""  # the core reads the result of a job that succeeded, and warns from it


def test_files_are_overwritten_before_the_workspace_is_removed(tmp_path):
    workdir = tmp_path / "ws"
    workdir.mkdir()
    target = tmp_path / "outside.txt"
    target.write_bytes(b"keep me")
    secret = workdir / "loot" / "dump.dmp"
    secret.parent.mkdir()
    secret.write_bytes(b"CREDENTIALS" * 100_000)  # about a megabyte: more than one overwrite chunk
    try:
        (workdir / "link").symlink_to(target)
        linked = True
    except (OSError, NotImplementedError):  # making links needs a privilege some Windows hosts lack
        linked = False
    runner_module._zero_files(workdir)
    assert secret.read_bytes() == b"\x00" * 1_100_000
    if linked:
        assert target.read_bytes() == b"keep me"  # a link's target is not ours to touch
    runner_module._shred(workdir)
    assert not workdir.exists()


def test_shred_tolerates_a_workspace_that_is_already_gone(tmp_path):
    runner_module._shred(tmp_path / "never-existed")


def test_finished_jobs_expire_running_jobs_stay():
    old = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat(timespec="seconds")
    new = datetime.now(timezone.utc).isoformat(timespec="seconds")
    jobs = {"old": {"status": "done", "finished": old}, "old-failed": {"status": "failed", "finished": old},
            "new": {"status": "done", "finished": new}, "live": {"status": "running"},
            "unended": {"status": "running", "finished": old}}
    runner_module._expire(jobs, 900)
    assert sorted(jobs) == ["live", "new", "unended"]


def test_a_kill_takes_the_whole_process_group(monkeypatch):
    """Recorded, never sent: a real signal to a made-up group id could hit a real process."""
    class Proc:
        pid = 4242

        def __init__(self):
            self.killed = False

        def kill(self):
            self.killed = True

    sent: list = []
    monkeypatch.setattr(runner_module.os, "killpg", lambda pgid, sig: sent.append((pgid, sig)), raising=False)
    proc = Proc()
    runner.kill_process_group(proc)
    assert sent == [(4242, runner_module._SIGKILL)] and not proc.killed


def test_without_process_groups_the_process_itself_is_killed(monkeypatch):
    class Proc:
        pid = 4242

        def __init__(self):
            self.killed = False

        def kill(self):
            self.killed = True

    monkeypatch.delattr(runner_module.os, "killpg", raising=False)
    proc = Proc()
    runner.kill_process_group(proc)
    assert proc.killed


# -- through the real runner app: every spawn of a job is inside its workspace ------------------------

class _Proc:
    def __init__(self, stdout: str):
        self.returncode = 0
        self._out = stdout.encode("utf-8")

    async def communicate(self):
        return self._out, b""


def _runner(settings, monkeypatch, answer):
    """A runner whose tools are fake. `answer(argv, workdir)` returns the tool's stdout and may write
    files into the workspace, as the real one would. Returns (client, every spawn)."""
    spawns: list[dict] = []

    async def fake_exec(*argv, **kwargs):
        spawns.append({"argv": list(argv), **kwargs})
        return _Proc(answer(list(argv), Path(kwargs["cwd"])))

    monkeypatch.setattr(runner_module.asyncio, "create_subprocess_exec", fake_exec)
    locked = {"locked": True, "selected": "10.213.77.0/24", "interface": "eth1", "problem": "", "generation": 1}

    async def gate():
        return locked

    async def table():
        return [{"dst": "10.213.77.0/24", "dev": "eth1"}]

    return TestClient(create_runner_app(settings, gate=gate, routes=table)), spawns


def _finish(c, path: str, body: dict) -> dict:
    with c:
        created = c.post(path, json=body)
        assert created.status_code == 200, created.text
        for _ in range(200):
            state = c.get(f"/jobs/{created.json()['id']}").json()
            if state["status"] != "running":
                return state
    raise AssertionError("the job did not end")


def _assert_confined(spawns: list[dict], n: int):
    assert len(spawns) == n
    workdirs = {spawn["cwd"] for spawn in spawns}
    assert len(workdirs) == 1  # every step of the job ran in the one workspace
    workdir = Path(workdirs.pop())
    assert not workdir.exists()  # ... which is gone now that the job has ended
    for spawn in spawns:
        env = spawn["env"]
        for variable in ("HOME", "TMPDIR", "NXC_PATH"):
            assert _inside(workdir, variable, env)
        assert "KRB5CCNAME" not in env and "start_new_session" in spawn


def test_an_lsass_job_is_confined_to_its_workspace(settings, monkeypatch):
    def answer(argv, workdir):
        return "SMB  10.213.77.20  445  WIN10  WIN10\\bob:Summer2026!\n"

    c, spawns = _runner(settings, monkeypatch, answer)
    request = lsass.LsassRequest(host="10.213.77.20", username="Administrator", domain="corp.example",
                                 password="P@ss!", method="handlekatz")
    state = _finish(c, "/lsass", request.model_dump(mode="json"))
    assert state["status"] == "done", state.get("stderr")
    argv = spawns[0]["argv"]
    workdir = spawns[0]["cwd"]
    assert f"DIR_RESULT={workdir}/" in argv and f"HANDLEKATZ_PATH={workdir}/" in argv
    _assert_confined(spawns, 1)


@pytest.mark.real_lockout  # the first step is the governor's policy read
def test_both_steps_of_a_spray_run_in_the_workspace(settings, monkeypatch):
    def answer(argv, workdir):
        return "Account Lockout Threshold: 5\n" if "--pass-pol" in argv else "SMB  10.0.0.1  445  DC [+] corp\\bob:pw\n"

    c, spawns = _runner(settings, monkeypatch, answer)
    from turboharness.tools import spray
    request = spray.SprayRequest(domain="corp.example", domain_controller="10.213.77.20",
                                 users=["alice", "bob"], password="Spring2026!")
    state = _finish(c, "/spray", request.model_dump(mode="json"))
    assert state["status"] == "done", state.get("stderr")
    assert state["valid"] == ["bob"]
    _assert_confined(spawns, 2)


def test_a_shadowcred_job_finds_the_pfx_where_nxc_now_writes_it_and_reverts_in_the_same_workspace(
        settings, monkeypatch):
    """Three tool runs: the write, the authentication, the revert. nxc writes the PFX under its state
    directory, which the environment places in the workspace -- the runner used to look for it only
    in the workspace root and never find it."""
    def answer(argv, workdir):
        if "shadow-creds" in argv and "ACTION=add" in argv:
            pfx = workdir / "nxc" / "modules" / "shadow-creds" / f"alice_{DEVICE}.pfx"
            pfx.parent.mkdir(parents=True)
            pfx.write_bytes(PFX)
            return (f"LDAP  10.0.0.1  389  DC01  Added KeyCredential with device ID {DEVICE} to alice\n"
                    f"LDAP  10.0.0.1  389  DC01  PFX: {pfx}\n")
        if "shadow-creds" in argv and "ACTION=remove" in argv:
            return f"LDAP  10.0.0.1  389  DC01  Removed KeyCredential {DEVICE} from alice\n"
        if "auth" in argv:  # certipy auth
            return "Got hash for 'alice@corp.example': aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0\n"
        raise AssertionError(f"unexpected tool run: {argv[:3]}")

    c, spawns = _runner(settings, monkeypatch, answer)
    request = shadowcred.ShadowCredRequest(domain="corp.example", username="bob", dc_ip="10.213.77.20",
                                           target="alice", password="P@ss!")
    state = _finish(c, "/shadowcred", request.model_dump(mode="json"))
    assert state["status"] == "done", state.get("stderr")
    result = state["shadowcred"]
    assert result["minted"] and base64.b64decode(result["pfx_b64"]) == PFX
    assert result["authenticated"] and result["nt_hash"] == "31d6cfe0d16ae931b73c59d7e0c089c0"
    assert result["reverted"] and not result["revert_failed"]
    _assert_confined(spawns, 3)


def _no_tool_starts(argv, workdir):
    raise OSError("No space left on device")


def test_a_job_whose_tool_cannot_start_ends_failed(settings, monkeypatch):
    c, spawns = _runner(settings, monkeypatch, _no_tool_starts)
    state = _finish(c, "/ticketer", ticketer.TicketerRequest(
        kind="golden", domain="corp.example", domain_sid="S-1-5-21-1-2-3", username="Administrator",
        nthash="a" * 32, dc_ip="10.213.77.20").model_dump(mode="json"))
    assert state["status"] == "failed" and "could not start tool" in state["stderr"]
    _assert_confined(spawns, 1)


def test_cancelling_an_unknown_job_is_a_404_not_a_500(settings):
    with TestClient(create_runner_app(settings)) as c:
        assert c.post("/jobs/nope/cancel").status_code == 404


# -- no address to check: nothing is sent, whichever endpoint --------------------------------------------

def test_an_invasive_tool_without_an_address_sends_nothing(settings):
    """ticketer and trust abuse used to name no target at all for a missing or non-address dc_ip,
    and the gate then checked nothing: the job ran. An offline forge still has a policy target (the
    realm's DC), and raiseChild finds its DC through the domain, so the policy target has to be
    given. Every endpoint shares the gate, so what holds for these two holds for all."""
    from turboharness.tools import trust_abuse

    tick = dict(kind="golden", domain="corp.example", domain_sid="S-1-5-21-1-2-3", username="Administrator",
                nthash="a" * 32)
    trust = dict(domain="child.corp.example", username="bob", target_rid="500", password="P@ss!")
    with TestClient(create_runner_app(settings)) as c:
        for path, body in (("/ticketer", {**tick, "dc_ip": None}),
                           ("/ticketer", {**tick, "dc_ip": "dc01.corp.example"}),
                           ("/trust_abuse", {**trust, "dc_ip": None}),
                           ("/trust_abuse", {**trust, "dc_ip": "dc01.child.corp.example"}),
                           ("/lsass", {"host": "win10.corp.example", "username": "Administrator",
                                       "domain": "corp.example", "password": "P@ss!"}),
                           ("/relay/start", {"scenario": "smb_dump", "relay_target": "dc01.corp.example",
                                             "listener_ip": "10.213.77.2"})):
            refused = c.post(path, json=body)
            assert refused.status_code == 409, (path, body, refused.text)
            assert "Nothing was sent" in refused.json()["detail"], (path, refused.text)


def test_a_refused_request_does_not_echo_what_it_held(settings):
    """FastAPI's own answer to a request a model refused repeats the value of every field it
    refused. On the runner those fields are logins, hashes and Kerberos tickets."""
    from fastapi.testclient import TestClient

    async def gate():
        return {"locked": True, "selected": "10.213.77.0/24", "interface": "eth1", "problem": "", "generation": 1}

    async def table():
        return []

    base = {"method": "psexec", "host": "10.213.77.20", "username": "jdoe", "domain": "corp.example", "command": "whoami"}
    with TestClient(create_runner_app(settings, gate=gate, routes=table)) as c:
        answers = [
            c.post("/remote_exec", json={**base, "password": "Refused-Pass-1\x00"}),          # a control character in the login
            c.post("/remote_exec", json={**base, "nt_hash": "z" * 32}),                        # not hex
            c.post("/remote_exec", json={**base, "password": "x", "ccache_b64": "SEKRET-VALUE!!"}),
            c.post("/crack", json={"hashes": [{"id": "loot-1", "hash_type": "nt", "value": "hash\nline"}],
                                   "target": "10.213.77.20"}),                                   # a hash that is two lines
        ]
    assert [answer.status_code for answer in answers] == [422, 422, 422, 422]
    # the reason is there, in words, with the field it is about; the value is not
    for answer, secret, where in zip(answers, ("Refused-Pass-1", "z" * 32, "SEKRET-VALUE!!", "hash\nline"),
                                     ("password", "nt_hash", "ccache_b64", "hashes")):
        assert secret not in answer.text, answer.text
        assert where in answer.text, answer.text
    assert answers[0].json()["detail"][0]["loc"] == ["body", "password"]
    assert "control characters" in answers[0].text and "32 hex" in answers[1].text and "base64" in answers[2].text


def test_every_gate_call_says_whether_it_is_a_read():
    """`_gate` takes `read` with no default, and the runner's error handler answers 500 to a
    TypeError: an endpoint that forgot it refused every job with an internal error, and only the
    real-stack proof caught it. Said here, once, for all of them."""
    import ast
    import pathlib

    source = pathlib.Path(__file__).resolve().parents[1] / "src/turboharness/runner.py"
    calls = [node for node in ast.walk(ast.parse(source.read_text(encoding="utf-8")))
             if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "_gate"]
    assert len(calls) >= 20
    missing = [node.lineno for node in calls if "read" not in {keyword.arg for keyword in node.keywords}]
    assert not missing, f"_gate called without read= at lines {missing}"


# -- captured failures replayed through the real runner -------------------------------------------------
# core/tests/fixtures/failures/ holds what each tool really printed when pointed at a closed port
# on the loopback interface inside the runner image (captured by scripts/capture_failure_fixtures.py).
# These tools write their error to stdout and exit 0 on it, so "could not ask" and "asked, got
# nothing" end the same way unless the runner looks at what was printed.

def _captured(name: str) -> str:
    import json
    return json.loads((Path(__file__).resolve().parent / "fixtures" / "failures" / f"{name}.json")
                      .read_text(encoding="utf-8"))["stdout"]


def test_a_delegation_read_that_could_not_ask_fails_with_the_tools_words(settings, monkeypatch):
    c, _ = _runner(settings, monkeypatch, lambda argv, workdir: _captured("delegation_enum_closed"))
    request = delegation.DelegationRequest(operation="enum", domain="corp.example", username="testuser",
                                            dc_ip="10.213.77.10", password="x")
    state = _finish(c, "/delegation", request.model_dump(mode="json"))
    assert state["status"] == "failed" and "Connection refused" in state["stderr"], state


def test_a_delegation_read_of_a_domain_with_none_is_done_and_empty(settings, monkeypatch):
    def answer(argv, workdir):
        # findDelegation.py with nothing to list (its source, line 222): no failure bullet
        return "Impacket v0.13.1 - Copyright Fortra\n\nNo entries found!\n"
    c, _ = _runner(settings, monkeypatch, answer)
    request = delegation.DelegationRequest(operation="enum", domain="corp.example", username="testuser",
                                            dc_ip="10.213.77.10", password="x")
    state = _finish(c, "/delegation", request.model_dump(mode="json"))
    assert state["status"] == "done" and state["delegation"]["delegations"] == [], state


def test_a_certificate_search_that_could_not_reach_the_ca_fails_with_certipy_s_words(settings, monkeypatch):
    c, _ = _runner(settings, monkeypatch, lambda argv, workdir: _captured("certipy_find_closed"))
    request = certipy.CertipyFindRequest(domain="corp.example", username="testuser@corp.example",
                                         dc_ip="10.213.77.10", password="x")
    state = _finish(c, "/certipy", request.model_dump(mode="json"))
    assert state["status"] == "failed" and state["stderr"].startswith("Got error: socket connection error"), state


def test_a_dacl_write_that_did_not_apply_quotes_why(settings, monkeypatch):
    c, _ = _runner(settings, monkeypatch, lambda argv, workdir: _captured("dacl_grant_closed"))
    request = dacl.DaclRequest(operation="grant_rights", domain="corp.example", username="testuser",
                               dc_ip="10.213.77.10", target="victim01", principal="testuser",
                               right="FullControl", password="x")
    state = _finish(c, "/dacl", request.model_dump(mode="json"))
    assert state["status"] == "failed" and "Connection refused" in state["stderr"], state
    assert "did not apply" not in state["stderr"]     # the tool's words, not only the generic fallback


def test_netexec_s_first_use_lines_do_not_count_as_the_target_answering():
    """tool_env creates the state directory before nxc starts, so these two lines are not printed
    today. If one day they are, they are about NetExec, not about the target."""
    assert _nxc_mentioned_the_target(
        "[*] First time use detected\n[*] Creating home directory structure\n"
        "[*] Creating missing folder\n") is False                   # NetExec's own lines only
    assert _nxc_mentioned_the_target(
        "[*] First time use detected\nSMB  10.0.0.1 445 HOST\n") is True   # and then the target answered
    assert _nxc_mentioned_the_target("SMB  10.0.0.1 445 HOST  description\n") is True
