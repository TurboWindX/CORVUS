"""tools/cracker.py and the runner's crack job: the command hashcat is given, what it refuses, how
its outfile and its status output are read, and how the one job with no timeout is kept from
running for ever on its own.

The hashcat output in the fixtures is the tool's own, read off runs in the runner image (hashcat
6.2.6 on PoCL): the status blocks, the line it prints for a hash it cannot load, the way it ends a
run. scripts/e2e_stack.py cracks a real hash through the whole stack on top of this.
"""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

import turboharness.runner as runner_module
from turboharness.policy.scope import ActionClass
from turboharness.runner import create_runner_app
from turboharness.tools import cracker

HOST = "10.213.77.20"  # inside the test engagement's scope
NT = "8846f7eaee8fb117ad06bdd830b7586c"            # the NT hash of "password"
NT2 = "32ed87bdb5fdc5e9cba88547376818d4"           # ... of "123456"
NT2_LOWER_CASED = "32ed87bdb5fdc5e9cba88547376818d4"
NETNTLM = ("jdoe::CORP:1122334455667788:0101000000000000aabbccddeeff00112233445566778899"
           "aabbccddeeff001122334455667788:0102")   # a challenge/response: colons of its own


def _hash(value=NT, hash_type="nt", loot_id="loot-1", account="jdoe"):
    return cracker.CrackHash(id=loot_id, hash_type=hash_type, value=value, account=account, realm="CORP")


def _req(*hashes, **kw) -> cracker.CrackRequest:
    return cracker.CrackRequest(hashes=list(hashes) or [_hash()], target=HOST, **kw)


def _argv(request=None):
    request = request or _req()
    return cracker.build_argv(request, 1000, hashfile="/w/hashes-1000.txt", outfile="/w/cracked-1000.txt")


# -- the command hashcat is given ----------------------------------------------------------------

def test_the_command_is_a_straight_run_of_the_wordlist_with_the_results_in_the_workspace():
    argv = _argv()
    assert argv[:9] == ["hashcat", "-m", "1000", "-a", "0", "-w", "4", "--potfile-disable", "--restore-disable"]
    assert argv[argv.index("--outfile-format") + 1] == "1,2"   # hash:plain: "2" alone is the password alone
    assert argv[argv.index("-o") + 1] == "/w/cracked-1000.txt"
    assert argv[-2:] == ["/w/hashes-1000.txt", "/opt/wordlists/rockyou.txt"]
    assert "--runtime" not in argv and "--status-json" not in argv
    assert "--status" in argv and argv[argv.index("--status-timer") + 1] == "10"


def test_a_rule_set_is_a_file_hashcat_ships_and_nothing_else():
    argv = _argv(_req(rules="best64"))
    assert argv[-2:] == ["-r", "/usr/share/hashcat/rules/best64.rule"]
    for unknown in ("onerule", "best64.rule", "/usr/share/hashcat/rules/best64.rule", ""):
        with pytest.raises(ValidationError, match="rule sets the runner carries"):
            _req(rules=unknown)


def test_no_secret_is_on_the_command_line():
    """A hash is a secret. It travels in a file inside the workspace; the command shows file names."""
    argv = _argv(_req(_hash(), _hash(NT2, loot_id="loot-2", account="alice")))
    assert NT not in " ".join(argv) and NT2 not in " ".join(argv)
    shown = cracker.render_commands(_req(_hash(), rules="dive"))
    assert shown.startswith("hashcat -m 1000 -a 0 -w 4 ") and "<workspace>/hashes-1000.txt" in shown
    assert NT not in shown and "\\" not in shown  # the runner is Linux: names are joined with a slash


def test_a_wordlist_is_a_name_in_the_runners_directory_never_a_path():
    assert _req(wordlist="custom.txt").wordlist == "custom.txt"  # an operator's own list, mounted there
    for name in ("../etc/passwd", "/opt/wordlists/rockyou.txt", "rockyou", "rockyou.txt -x", "a/b.txt",
                 "rockyou.txt\n"):
        with pytest.raises(ValidationError, match="wordlist file in the runner's wordlist directory"):
            _req(wordlist=name)


def test_a_hash_is_one_line_of_printable_text():
    """One hash per line is hashcat's format: a line break inside a value would be a second hash."""
    for value in (NT + "\n" + NT2, " " + NT, NT + " ", "x\x00y", "", "h\tt", "a" * 5000):
        with pytest.raises(ValidationError, match="one hash on one line"):
            _hash(value)


def test_only_types_hashcat_has_a_mode_for_and_an_intrusive_credential_attack():
    assert cracker.ACTION_CLASS is ActionClass.intrusive
    with pytest.raises(ValidationError, match="no mode for a dpapimk_unsupported hash"):
        _hash("x", "dpapimk_unsupported")
    with pytest.raises(ValidationError):
        cracker.CrackRequest(hashes=[], target=HOST)
    with pytest.raises(ValidationError):
        _req(*[_hash(NT, loot_id=f"loot-{n}") for n in range(cracker.MAX_HASHES + 1)])


def test_one_run_per_mode_with_a_hash_shared_by_two_accounts_written_once():
    request = _req(_hash(), _hash(loot_id="loot-2", account="alice"), _hash(NETNTLM, "netntlmv2", "loot-3"))
    assert {mode: [h.id for h in items] for mode, items in cracker.by_mode(request).items()} == {
        1000: ["loot-1", "loot-2"], 5600: ["loot-3"]}
    assert cracker.hashfile([_hash(), _hash(account="alice")]) == NT + "\n"


def test_the_spec_holds_ids_only_and_skips_what_was_cracked_since():
    spec = cracker.CrackSpec(loot_ids=["loot-1", "loot-2", "loot-3"], target=HOST, rules="best64")
    assert "value" not in str(spec.model_dump()) and spec.action_class() is ActionClass.intrusive
    revealed = [{"id": "loot-1", "hash_type": "nt", "value": NT, "account": "jdoe", "realm": "CORP", "cracked": False},
                {"id": "loot-2", "hash_type": "nt", "value": NT2, "cracked": True},   # cracked since the plan was made
                {"id": "loot-3", "hash_type": "nt", "value": NT2, "cracked": False}]
    request = spec.to_request(revealed)
    assert [h.id for h in request.hashes] == ["loot-1", "loot-3"] and request.hashes[0].value == NT
    assert request.rules == "best64" and request.target == HOST
    with pytest.raises(ValueError, match="cracked since it was created"):
        spec.to_request([dict(revealed[1])])
    with pytest.raises(ValidationError):
        cracker.CrackSpec(loot_ids=["loot-1", "loot-1"], target=HOST)
    with pytest.raises(ValidationError):
        cracker.CrackSpec(loot_ids=[], target=HOST)


def test_a_missing_wordlist_or_rule_set_is_said_before_anything_starts(tmp_path, monkeypatch):
    monkeypatch.setattr(cracker, "WORDLIST_DIR", str(tmp_path))
    monkeypatch.setattr(cracker, "RULES_DIR", str(tmp_path))
    assert "no wordlist named rockyou.txt" in cracker.missing_files(_req())
    (tmp_path / "rockyou.txt").write_text("password\n")
    assert cracker.missing_files(_req()) == ""
    assert "does not carry the rule set dive" in cracker.missing_files(_req(rules="dive"))
    (tmp_path / "dive.rule").write_text(":\n")
    assert cracker.missing_files(_req(rules="dive")) == ""


# -- reading hashcat's outfile -------------------------------------------------------------------

def _outfile(tmp_path, *lines) -> Path:
    path = tmp_path / "cracked-1000.txt"
    path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    return path


def test_the_outfile_is_read_as_it_grows_and_only_what_is_new(tmp_path):
    items = [_hash(), _hash(NT2, loot_id="loot-2", account="alice"), _hash(loot_id="loot-3", account="bob")]
    result = cracker.new_result()
    path = tmp_path / "cracked-1000.txt"
    path.write_text("", encoding="utf-8")
    found = cracker.Outfile(path, items, result)
    assert found.poll() == 0

    def grow(text: str) -> None:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(text)

    grow(f"{NT}:pass")                                    # a line hashcat is still writing
    assert found.poll() == 0 and result["cracked"] == []
    grow("word\n")
    assert found.poll() == 1
    grow(f"{NT2.upper()}:$HEX[70c3a47373776f7264]\n")
    assert found.poll() == 1
    grow("\n")                                            # an old line read once is not read twice
    assert found.poll() == 0
    assert result["cracked"] == [
        # one entry per account that had the hash, so each is linked to the password in the depot
        {"id": "loot-1", "hash": NT, "password": "password"},
        {"id": "loot-3", "hash": NT, "password": "password"},
        # the hash is matched in either case; the password is kept as hashcat wrote it ($HEX[...] included)
        {"id": "loot-2", "hash": NT2, "password": "$HEX[70c3a47373776f7264]"},
    ]
    path.unlink()
    assert found.poll() == 0                                 # gone: nothing to read, nothing to say


def test_a_hash_with_colons_of_its_own_is_matched_whole(tmp_path):
    result = cracker.new_result()
    path = _outfile(tmp_path, f"{NETNTLM}:Tr1cky", "someone::else:aa:bb:not ours:pw", f"{NETNTLM.upper()}:Tr1cky\n")
    found = cracker.Outfile(path, [_hash(NETNTLM, "netntlmv2")], result)
    assert found.poll() == 2 and len(result["cracked"]) == 2
    assert result["cracked"][0] == {"id": "loot-1", "hash": NETNTLM, "password": "Tr1cky"}


# -- reading hashcat's status output -------------------------------------------------------------

RUNNING = """hashcat (v6.2.6) starting

Counting lines in hashes-1000.txt. Please be patient...Counted lines in hashes-1000.txtParsing Hashes: 1/2 (50.00%)...Sorted hashes
Rules: 1

[s]tatus [p]ause [b]ypass [c]heckpoint [f]inish [q]uit =>
Session..........: hashcat
Status...........: Running
Hash.Mode........: 1000 (NTLM)
Hash.Target......: hashes-1000.txt
Time.Started.....: Wed Dec  9 00:34:27 2026 (4 secs)
Speed.#1.........:  9702.6 kH/s (0.20ms) @ Accel:1024 Loops:1 Thr:1 Vec:16
Recovered........: 0/2 (0.00%) Digests (total), 0/2 (0.00%) Digests (new), 0/1 (0.00%) Salts
Progress.........: 44032/14344391 (0.31%)
Rejected.........: 0/44032 (0.00%)
Candidates.#1....: 4chz2yct -> 7j1z0kwa

[s]tatus [p]ause [b]ypass [c]heckpoint [f]inish [q]uit =>
"""

EXHAUSTED = """Session..........: hashcat
Status...........: Exhausted
Hash.Mode........: 1000 (NTLM)
Hash.Target......: hashes-1000.txt
Time.Started.....: Wed Dec  9 00:34:27 2026 (25 secs)
Speed.#1.........:  9702.6 kH/s (0.20ms) @ Accel:1024 Loops:1 Thr:1 Vec:16
Recovered........: 1/2 (50.00%) Digests (total), 1/2 (50.00%) Digests (new), 1/1 (100.00%) Salts
Progress.........: 14344391/14344391 (100.00%)
Candidates.#1....: hashcatisfun -> hashcatisfun
Started: Wed Dec  9 00:33:58 2026
Stopped: Wed Dec  9 00:34:23 2026
"""

REFUSED = """hashcat (v6.2.6) starting

Counting lines in hashes-1000.txt. Please be patient...Counted lines in hashes-1000.txtParsing Hashes: 1/2 (50.00%)...Hashfile 'hashes-1000.txt' on line 2 (not-a-hash): Token length exception
Parsing Hashes: 2/2 (100.00%)...Sorted hashes
* Token length exception: 1/2 hashes
  This error happens if the wrong hash type is specified, if the hashes are
  malformed, or if input is otherwise not as expected (for example, if the
  --username option is used but no username is present)

No hashes loaded.

Started: Wed Dec  9 00:37:22 2026
Stopped: Wed Dec  9 00:37:24 2026
"""


def test_each_status_block_updates_the_progress_in_place():
    live: dict = {}
    for line in RUNNING.splitlines():
        cracker.read_status(line, live)
    assert live == {"status": "running", "speed": "9702.6 kH/s", "recovered": [0, 2], "progress": [44032, 14344391]}
    for line in EXHAUSTED.splitlines():
        cracker.read_status(line, live)
    assert live == {"status": "exhausted", "speed": "9702.6 kH/s", "recovered": [1, 2],
                    "progress": [14344391, 14344391]}
    cracker.read_status("Status...........: Aborted (by runtime)", live)
    assert live["status"] == "aborted"


def test_hashcats_json_status_is_understood_too():
    live: dict = {}
    cracker.read_status('{ "session": "hashcat", "status": 6, "progress": [3, 3], "recovered_hashes": [2, 2], '
                        '"devices": [ { "device_id": 1, "speed": 9702600, "util": -1 } ] }', live)
    assert live == {"status": "cracked", "speed": "9.7 MH/s", "recovered": [2, 2], "progress": [3, 3]}
    cracker.read_status('{ "session": "hashcat", "status": 5, "progress": [1, 1], "recovered_hashes": [0, 2], '
                        '"devices": [ { "device_id": 1, "speed": 4276, "util": -1 } ] }', live)
    assert live["status"] == "exhausted" and live["speed"] == "4.3 kH/s"
    cracker.read_status('{"status": 2, "progress": [5, 10], "devices": []}', live)
    assert live == {"status": "running", "speed": "4.3 kH/s", "recovered": [0, 2], "progress": [5, 10]}
    cracker.read_status('{ not json', live)
    assert live["status"] == "running"


def test_how_a_run_went_is_metadata_and_says_whether_hashcat_ran_to_its_end():
    items = [_hash(), _hash(NT2, loot_id="loot-2")]
    done = cracker.summarize(RUNNING + EXHAUSTED, 1000, items)
    assert done == {"mode": 1000, "name": "NT hash", "hashes": 2, "unique": 2, "status": "exhausted",
                    "ended": True, "recovered": [1, 2], "speed": "9702.6 kH/s", "not_loaded": 0}
    assert NT not in str(done)
    assert cracker.summarize(RUNNING, 1000, items)["ended"] is False        # still going
    assert cracker.summarize(RUNNING.replace("Running", "Cracked"), 1000, items)["ended"] is True
    refused = cracker.summarize(REFUSED, 1000, items)
    assert refused["ended"] is False and refused["status"] == ""
    partly = cracker.summarize(RUNNING.replace("* Token length exception: 1/2 hashes", "") + REFUSED.split("No hashes")[0]
                               + EXHAUSTED, 1000, items)
    assert partly["ended"] is True and partly["not_loaded"] == 1          # one line hashcat could not read
    assert "No hashes loaded" in cracker.error_text(REFUSED)
    assert "it printed nothing" in cracker.error_text("")


# -- through the real runner app -----------------------------------------------------------------


class _Stream:
    """A standard output made of lines an async generator yields, with the pauses between them."""

    def __init__(self, lines):
        self._lines, self._closed = lines, False

    async def readline(self):
        """Like a pipe's reader: a line with its line break (an empty line is b"\\n"), b"" at the end."""
        if self._closed:
            return b""
        async for line in self._lines:
            return line.encode("utf-8") + b"\n"
        self._closed = True
        return b""


class _Proc:
    returncode = 0

    def __init__(self, source):
        self.stdout = _Stream(source)      # `source` is the async generator the fake yields from

        class _Err:
            @staticmethod
            async def read():
                return b""  # hashcat prints its errors on the standard output; this stays empty

        self.stderr = _Err()

    @staticmethod
    async def wait():
        return 0

    def kill(self):
        self.stdout._closed = True


def _runner(settings, monkeypatch, wordlist, *, lines, fresh=True):
    """The runner app with hashcat replaced by `lines`: an async generator that yields its standard
    output. Returns the client and the list of what was spawned."""
    spawns: list[dict] = []
    monkeypatch.setattr(cracker, "WORDLIST_DIR", str(wordlist))
    monkeypatch.setattr(cracker, "RULES_DIR", str(wordlist))
    monkeypatch.setattr(runner_module, "_CRACK_POLL_S", 0.02)

    async def fake_exec(*argv, **kwargs):
        spawns.append({"argv": list(argv), **kwargs})
        return _Proc(lines(Path(kwargs["cwd"]), list(argv), spawns))

    monkeypatch.setattr(runner_module.asyncio, "create_subprocess_exec", fake_exec)
    # What the job hands asyncio.wait_for as its timeout: None is "no timeout".
    timeouts, real = [], runner_module.asyncio.wait_for

    async def timed(future, timeout):
        timeouts.append(timeout)
        return await real(future, timeout)

    monkeypatch.setattr(runner_module.asyncio, "wait_for", timed)

    async def gate():
        raise AssertionError("the crack job asks for no egress lock: it sends nothing")

    return TestClient(create_runner_app(settings, gate=gate, routes=None)), spawns, timeouts


def _outfile_of(argv) -> Path:
    return Path(argv[argv.index("-o") + 1])


async def _finding(workdir, argv, spawns):
    """hashcat finding two passwords while it runs, a status block around each."""
    outfile = _outfile_of(argv)
    await asyncio.sleep(0.05)
    for line in RUNNING.splitlines():
        yield line
    await asyncio.sleep(0.08)
    outfile.write_text(f"{NT}:password\n")
    await asyncio.sleep(0.12)
    for line in RUNNING.splitlines():
        yield line
    outfile.write_text(f"{NT}:password\n{NT2}:123456\n")
    await asyncio.sleep(0.12)
    for line in EXHAUSTED.splitlines():
        yield line


async def _exhausted_nothing(workdir, argv, spawns):
    for line in RUNNING.splitlines():
        yield line
    for line in EXHAUSTED.replace("1/2 (50.00%)", "0/2 (0.00%)").splitlines():
        yield line


async def _refused(workdir, argv, spawns):
    for line in REFUSED.splitlines():
        yield line


async def _forever(workdir, argv, spawns):
    outfile = _outfile_of(argv)
    for line in RUNNING.splitlines():
        yield line
    outfile.write_text(f"{NT}:password\n")
    while True:
        await asyncio.sleep(0.05)
        yield ""


def _watch(c, job_id, until, tries=400):
    """Poll the job like the core does, until `until(state)` holds; returns what was last seen."""
    seen = None
    for _ in range(tries):
        seen = c.get(f"/jobs/{job_id}").json()
        if until(seen):
            return seen
        time.sleep(0.01)
    return seen


@pytest.fixture
def wordlist(tmp_path) -> Path:
    (tmp_path / "rockyou.txt").write_text("123456\npassword\n", encoding="utf-8")
    (tmp_path / "best64.rule").write_text(":\n", encoding="utf-8")
    return tmp_path


def test_a_crack_job_reports_what_it_finds_while_it_runs_and_then_ends(settings, monkeypatch, wordlist):
    c, spawns, timeouts = _runner(settings, monkeypatch, wordlist, lines=_finding)
    with c:
        created = c.post("/crack", json=_req(_hash(), _hash(NT2, loot_id="loot-2", account="alice")).model_dump(mode="json"))
        assert created.status_code == 200, created.text
        state = _watch(c, created.json()["id"], lambda s: s["status"] != "running")
    assert state["status"] == "done", state.get("stderr")
    result = state["crack"]
    assert result["cracked"] == [{"id": "loot-1", "hash": NT, "password": "password"},
                                 {"id": "loot-2", "hash": NT2, "password": "123456"}]
    assert result["attempts"] == [{"mode": 1000, "name": "NT hash", "hashes": 2, "unique": 2, "status": "exhausted",
                                   "ended": True, "recovered": [1, 2], "speed": "9702.6 kH/s", "not_loaded": 0}]
    assert result["closed"] is True and result["live"] == {}
    assert NT not in " ".join(state["argv"])            # the hashes never rode the command line

    (spawn,) = spawns
    assert timeouts == [None]                          # the one job started with no timeout at all
    workdir = Path(spawn["cwd"])
    assert spawn["env"]["HOME"] == str(workdir / "home")  # hashcat's own files stay in the workspace too
    assert not workdir.exists()                           # ...and all of it is shredded at the end
    assert spawn["argv"][-1].replace("\\", "/").endswith(f"{wordlist.as_posix()}/rockyou.txt")


def test_the_passwords_show_on_the_job_while_hashcat_is_still_running(settings, monkeypatch, wordlist):
    """The core polls the job and stores what it sees: a password has to be on the job the moment
    hashcat writes it, not only when the run ends."""
    c, _, _timeouts = _runner(settings, monkeypatch, wordlist, lines=_finding)
    with c:
        created = c.post("/crack", json=_req().model_dump(mode="json")).json()
        midway = _watch(c, created["id"], lambda s: len(s["crack"]["cracked"]) == 1 and s["status"] == "running")
    assert midway is not None and midway["status"] == "running", midway
    assert midway["crack"]["cracked"] == [{"id": "loot-1", "hash": NT, "password": "password"}]
    assert midway["crack"]["live"]["status"] == "running" and midway["crack"]["closed"] is False


def test_a_run_that_finds_nothing_still_ends_well(settings, monkeypatch, wordlist):
    c, _, _timeouts = _runner(settings, monkeypatch, wordlist, lines=_exhausted_nothing)
    with c:
        state = _watch(c, c.post("/crack", json=_req().model_dump(mode="json")).json()["id"], lambda s: s["status"] != "running")
    assert state["status"] == "done" and state["crack"]["cracked"] == []
    assert state["crack"]["attempts"][0]["status"] == "exhausted"


def test_a_run_hashcat_refuses_is_a_failed_job_in_hashcats_own_words(settings, monkeypatch, wordlist):
    c, spawns, _timeouts = _runner(settings, monkeypatch, wordlist, lines=_refused)
    with c:
        state = _watch(c, c.post("/crack", json=_req().model_dump(mode="json")).json()["id"], lambda s: s["status"] != "running")
    assert state["status"] == "failed" and "hashcat did not run" in state["stderr"]
    assert "No hashes loaded" in state["stderr"]
    assert state["crack"]["closed"] is True and not Path(spawns[0]["cwd"]).exists()


def test_stopping_the_job_keeps_what_was_found_up_to_the_stop(settings, monkeypatch, wordlist):
    c, spawns, _timeouts = _runner(settings, monkeypatch, wordlist, lines=_forever)
    with c:
        job_id = c.post("/crack", json=_req().model_dump(mode="json")).json()["id"]
        found = _watch(c, job_id, lambda s: len(s["crack"]["cracked"]) == 1)
        assert found and found["status"] == "running"
        assert c.post(f"/jobs/{job_id}/cancel").json() == {"killed": 1}
        state = _watch(c, job_id, lambda s: s["crack"]["closed"])
    assert state["status"] == "cancelled"
    assert state["crack"]["cracked"] == [{"id": "loot-1", "hash": NT, "password": "password"}]
    assert not Path(spawns[0]["cwd"]).exists()


def test_a_job_nobody_asks_about_any_more_is_stopped(settings, monkeypatch, wordlist):
    """The one job with no timeout needs the one thing the timeout gave the others: an end. When the
    core that started it stops polling -- it restarted, or hung -- nothing would store what hashcat
    finds, so the runner stops the job instead of letting it run for days on its own."""
    monkeypatch.setattr(runner_module, "_CRACK_UNWATCHED_S", 0.1)
    c, spawns, _timeouts = _runner(settings, monkeypatch, wordlist, lines=_forever)
    with c:
        job_id = c.post("/crack", json=_req().model_dump(mode="json")).json()["id"]
        time.sleep(0.5)                                   # no poll: the core is gone
        state = c.get(f"/jobs/{job_id}").json()
    assert state["status"] == "cancelled" and "nothing asked about this job" in state["stderr"], state
    assert state["crack"]["closed"] is True
    assert not Path(spawns[0]["cwd"]).exists()


def test_polling_keeps_the_job_alive(settings, monkeypatch, wordlist):
    monkeypatch.setattr(runner_module, "_CRACK_UNWATCHED_S", 0.1)
    c, _, _timeouts = _runner(settings, monkeypatch, wordlist, lines=_forever)
    with c:
        job_id = c.post("/crack", json=_req().model_dump(mode="json")).json()["id"]
        for _ in range(30):                               # the core asks about it, as it does once a second
            assert c.get(f"/jobs/{job_id}").json()["status"] == "running"
            time.sleep(0.01)
        assert c.post(f"/jobs/{job_id}/cancel").json() == {"killed": 1}


def test_one_crack_job_at_a_time(settings, monkeypatch, wordlist):
    """Two would only split the same processors between them. The job does not count against the
    parallel-job cap either (the endpoint passes cap=False): a run that lasts for hours must not
    keep the tools that do send from starting."""
    c, _, _timeouts = _runner(settings, monkeypatch, wordlist, lines=_forever)
    with c:
        first = c.post("/crack", json=_req().model_dump(mode="json"))
        assert first.status_code == 200, first.text
        second = c.post("/crack", json=_req(_hash(NT2, loot_id="loot-2")).model_dump(mode="json"))
        assert second.status_code == 409 and "a crack job is already running" in second.text
        c.post(f"/jobs/{first.json()['id']}/cancel")
        state = _watch(c, first.json()["id"], lambda s: s["crack"]["closed"])
    assert state["status"] == "cancelled"


def test_crack_checks_where_the_hashes_came_from_and_nothing_else(settings, monkeypatch, wordlist):
    """Nothing is sent, so there is no egress lock to ask for (the gate above asserts if it is
    asked). The scope policy's hard DENY on the address the hashes came from still applies."""
    c, _, _timeouts = _runner(settings, monkeypatch, wordlist, lines=_exhausted_nothing)
    with c:
        body = _req().model_dump(mode="json")
        refused = c.post("/crack", json={**body, "target": "ws01.corp.example"})
        denied = c.post("/crack", json={**body, "target": "10.9.9.9"})
        unknown = c.post("/crack", json={**body, "wordlist": "nothere.txt"})
        bad_rules = c.post("/crack", json={**body, "rules": "dive"})
    assert refused.status_code == 422 and "IP address" in refused.text
    assert denied.status_code == 403
    assert unknown.status_code == 409 and "no wordlist named nothere.txt" in unknown.text
    assert bad_rules.status_code == 409 and "rule set dive" in bad_rules.text
