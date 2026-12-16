"""How the core reaches a tool runner (a vantage point)."""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import contextlib
import json
from typing import Callable, Protocol


import httpx

from .tools.cracker import CrackRequest
from .tools.fileread import FileReadRequest
from .pivot_ssh import KeyscanRequest
from .tools.snaffle import SnaffleRequest
from .tools.pullfile import PullRequest
from .tools.nmap import NmapRequest
from .tools.certipy import CertipyAdWriteRequest, CertipyFindRequest, CertipyReqRequest
from .tools.kerberoast import KerberoastRequest
from .tools.spray import SprayRequest
from .tools.gpp import GppRequest
from .tools.spider import SpiderRequest
from .tools.dcsync import DcsyncRequest
from .tools.addcomputer import AddComputerRequest
from .tools.adaccount import AccountRequest
from .tools.esc5 import Esc5Request
from .tools.dnsrecords import DnsRecordsRequest
from .tools.gpoabuse import GpoAbuseRequest
from .tools.mssql import MssqlRequest
from .tools.certlogin import CertLoginRequest
from .tools.gettgt import GetTgtRequest
from .tools.nxc_reads import NxcReadRequest
from .tools.dacl import DaclRequest
from .tools.delegation import DelegationRequest
from .tools.ldap_enum import LdapEnumRequest
from .tools.lsass import LsassRequest
from .tools.dpapi import DpapiRequest
from .tools.remote_exec import RemoteExecRequest
from .tools.shadowcred import ShadowCredRequest
from .tools.nopac import NopacRequest
from .tools.relay import CoerceRequest, RelayStartSpec
from .tools.netexec import ReconSpec
from .tools.sharphound import SharphoundRequest
from .tools.ticketer import TicketerRequest
from .tools.trust_abuse import TrustAbuseRequest
from .tools.zerologon import ZerologonRequest
from .tools.resolver import ResolveRequest
from .tools.secretsdump import SecretsDumpRequest


FILE_CHUNK = 1024 * 1024       # a job's file is asked for a mebibyte at a time
FILE_CHUNKS_AHEAD = 4         # never more than these waiting for the sealer: a few mebibytes, whatever the file


async def _after_stop(client: httpx.AsyncClient, job_id: str, seconds: float = 10.0) -> dict:
    """The state of a job that has just been stopped, once the runner has read the tool's last
    output and closed it (`closed` in the state). Gives up after `seconds` with what it has."""
    state: dict = {}
    for _ in range(int(seconds / 0.25)):
        job = (await client.get(f"/jobs/{job_id}")).json()
        state = job.get("crack") or {}
        if state.get("closed") or job["status"] not in ("running", "cancelled"):
            break
        await asyncio.sleep(0.25)
    return state


class RunnerError(RuntimeError):
    pass


Progress = Callable[[dict], None]  # called with the runner's progress record while a job runs


class Runner(Protocol):
    async def run_nmap(self, request: NmapRequest, progress: Progress | None = None) -> str: ...

    async def run_collection(self, request: SharphoundRequest) -> bytes: ...

    async def run_enum(self, request: ReconSpec) -> dict: ...

    async def run_certipy(self, request: CertipyFindRequest) -> list[dict]: ...
    async def run_certipy_esc(self, request: CertipyReqRequest) -> dict: ...

    async def run_certipy_adwrite(self, request: CertipyAdWriteRequest) -> dict: ...

    async def run_kerberoast(self, request: KerberoastRequest) -> list[dict]: ...

    async def run_spray(self, request: SprayRequest) -> list[str]: ...

    async def run_gpp(self, request: GppRequest) -> list[dict]: ...

    async def run_spider(self, request: SpiderRequest) -> list[dict]: ...

    async def run_dcsync(self, request: DcsyncRequest) -> list[dict]: ...

    async def run_ldap_enum(self, request: LdapEnumRequest) -> dict: ...
    async def run_remote_exec(self, request: RemoteExecRequest) -> dict: ...
    async def run_delegation(self, request: DelegationRequest) -> dict: ...
    async def run_shadowcred(self, request: ShadowCredRequest) -> dict: ...
    async def run_dacl(self, request: DaclRequest) -> dict: ...
    async def run_addcomputer(self, request: AddComputerRequest) -> dict: ...
    async def run_ad_account(self, request: AccountRequest) -> dict: ...
    async def run_esc5(self, request: Esc5Request) -> dict: ...
    async def run_dns_records(self, request: DnsRecordsRequest) -> dict: ...
    async def run_gpo_abuse(self, request: GpoAbuseRequest) -> dict: ...
    async def run_coerce(self, request: CoerceRequest) -> dict: ...
    async def run_mssql(self, request: MssqlRequest) -> dict: ...
    async def run_cert_auth(self, request: CertLoginRequest) -> dict: ...
    async def run_gettgt(self, request: GetTgtRequest) -> dict: ...
    async def run_nxc_reads(self, request: NxcReadRequest) -> dict: ...
    async def run_lsass(self, request: LsassRequest) -> list[dict]: ...
    async def run_dpapi(self, request: DpapiRequest) -> list[dict]: ...
    async def run_ticketer(self, request: TicketerRequest) -> dict: ...
    async def run_web(self, request) -> dict: ...
    async def run_plugin(self, request) -> dict: ...
    async def run_trust_abuse(self, request: TrustAbuseRequest) -> dict: ...
    async def run_nopac(self, request: NopacRequest) -> dict: ...
    async def run_zerologon(self, request: ZerologonRequest) -> dict: ...
    async def run_secretsdump(self, request: SecretsDumpRequest) -> dict: ...
    async def run_crack(self, request: CrackRequest,
                        live: Callable[[dict], None] | None = None) -> dict: ...
    async def run_resolve(self, request: ResolveRequest) -> dict: ...
    async def run_snaffle(self, request: SnaffleRequest) -> dict: ...
    async def run_pullfile(self, request: PullRequest) -> dict: ...
    async def job_file(self, job_id: str, file_id: str) -> RunnerFile: ...
    async def release_files(self, job_id: str) -> int: ...

    async def keyscan(self, host: str, port: int = 22) -> dict: ...

    async def run_fileread(self, request: FileReadRequest) -> dict: ...

    async def relay_start(self, request: RelayStartSpec) -> dict: ...

    async def relay_start_krbrelayx(self, request) -> dict: ...

    async def relay_status(self, session_id: str) -> dict: ...

    async def relay_coerce(self, session_id: str, request: CoerceRequest) -> dict: ...

    async def relay_stop(self, session_id: str) -> dict: ...

    async def cancel_all(self) -> None: ...

    async def info(self) -> dict: ...


class RunnerFile:
    """One file a job holds on the runner, on its way to the depot: the size and the digest the
    runner announces with it, and `chunks`, an iterator of its bytes, a mebibyte at a time.

    The reader (the depot's FileStore.seal, on a thread of its own) pulls from a small queue; a
    producer task on the event loop fills it from the runner, and is never more than a few chunks
    ahead of the reader, so a file of any size costs a few mebibytes here. The queue is awaited
    by the producer, never blocked on by a thread: a reader that stops early (a digest that did
    not match) leaves no pool thread parked on a full queue. Left as an async context manager,
    the stream is closed and the producer cancelled however the reading ends, and a reader still
    waiting for a chunk is told the file was closed instead of waiting for ever."""

    def __init__(self, size: int, sha256: str, response: httpx.Response, held: contextlib.AsyncExitStack) -> None:
        self.size, self.sha256 = size, sha256
        self._response, self._held = response, held
        self._loop: asyncio.AbstractEventLoop | None = None
        self._queue: asyncio.Queue = asyncio.Queue()
        self._task: asyncio.Task | None = None
        self._waiting: concurrent.futures.Future | None = None
        self._closed = False

    async def __aenter__(self) -> RunnerFile:
        self._loop = asyncio.get_running_loop()
        self._queue = asyncio.Queue(maxsize=FILE_CHUNKS_AHEAD)
        self._task = self._loop.create_task(self._pump())
        return self

    async def __aexit__(self, *_) -> bool:
        self._closed = True
        if self._waiting is not None:
            self._waiting.cancel()                # a reader blocked on the queue is released
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._task
        await self._held.aclose()
        return False

    async def _pump(self) -> None:
        try:
            async for chunk in self._response.aiter_bytes(chunk_size=FILE_CHUNK):
                await self._queue.put(chunk)
            await self._queue.put(None)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 -- said to the reader where it is reading
            await self._queue.put(exc)

    @property
    def chunks(self):
        """The file's bytes, a chunk at a time. Raises RunnerError if the stream broke off, or if
        the file was closed before this reader came to its end."""
        def read():
            while True:
                if self._closed or self._loop is None:
                    raise RunnerError("the file was closed before it was read to its end")
                waiting = asyncio.run_coroutine_threadsafe(self._queue.get(), self._loop)
                self._waiting = waiting
                try:
                    item = waiting.result()
                except concurrent.futures.CancelledError:
                    raise RunnerError("the file was closed before it was read to its end") from None
                self._waiting = None
                if item is None:
                    return
                if isinstance(item, BaseException):
                    raise RunnerError(f"the file broke off on its way from the runner: {item}") from item
                yield item
        return read()


class HttpRunner:
    def __init__(self, base_url: str, poll_seconds: float = 1.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.poll_seconds = poll_seconds
        # what NetExec said about the hosts its jobs connected to (read off the output by the
        # runner); the engine drains it after each plan and keeps it on the host's records
        self.host_facts: list[dict] = []
        self._fact_keys: set[str] = set()     # a job is polled many times: the same fact once
        # what the lockout governor decided for each job (limit, accounts sent, skipped, proven),
        # by job id: the last view of a job wins, since proof arrives when the job ends
        self.lockout: dict[str, dict] = {}

    def _client(self) -> httpx.AsyncClient:
        # one hook on every response: each job view passes through it, whatever method polls
        return httpx.AsyncClient(base_url=self.base_url, timeout=15.0,
                                event_hooks={"response": [self._keep_host_facts, self._keep_lockout]})

    async def _keep_lockout(self, response: httpx.Response) -> None:
        """The lockout governor's record of a job, carried on the job view, is kept whatever
        becomes of the job: a login that was sent was sent, even if the job then failed."""
        path = response.request.url.path
        if response.status_code != 200 or "/jobs/" not in path or "/files/" in path:
            return
        try:
            record = response.json().get("lockout")
        except (ValueError, RuntimeError, AttributeError):
            return
        if isinstance(record, dict) and record.get("job") and len(self.lockout) < 4096:
            self.lockout[str(record["job"])] = record

    def drain_lockout(self) -> list[dict]:
        """Take the lockout records gathered since the last call."""
        records, self.lockout = list(self.lockout.values()), {}
        return records

    async def lockout_state(self) -> dict:
        try:
            async with httpx.AsyncClient(base_url=self.base_url, timeout=15.0) as client:
                reply = await client.get("/lockout")
                return reply.json() if reply.status_code == 200 else {}
        except (httpx.HTTPError, ValueError):
            return {}

    async def seed_lockout(self, records: list[dict]) -> dict:
        """Replay the logins on record into a ledger that is new. It only ever adds."""
        async with httpx.AsyncClient(base_url=self.base_url, timeout=60.0) as client:
            reply = await client.post("/lockout/seed", json={"records": records, "complete": True})
            return reply.json() if reply.status_code == 200 else {}

    async def _keep_host_facts(self, response: httpx.Response) -> None:
        """What NetExec said about a host (read off the run by the runner, carried on the job
        view) is collected whatever becomes of the job: it is printed before any login is tried.
        A job is polled many times, so the same fact is not kept twice. A job's file is not a job
        view: its body is bytes on their way to the depot and is never read here."""
        path = response.request.url.path
        if response.status_code != 200 or "/jobs/" not in path or "/files/" in path:
            return
        try:
            facts = response.json().get("host_facts")
        except (ValueError, RuntimeError):
            return
        for fact in facts if isinstance(facts, list) else []:
            if not isinstance(fact, dict):
                continue
            key = json.dumps(fact, sort_keys=True)
            if key not in self._fact_keys and len(self.host_facts) < 4096:
                self._fact_keys.add(key)
                self.host_facts.append(fact)

    def drain_host_facts(self) -> list[dict]:
        """Take what NetExec said about hosts since the last call, and clear the buffer."""
        facts, self.host_facts = self.host_facts, []
        self._fact_keys = set()
        return facts

    async def run_nmap(self, request: NmapRequest, progress: Progress | None = None) -> str:
        try:
            async with self._client() as client:
                created = await client.post("/jobs", json=request.model_dump(mode="json"))
                if created.status_code != 200:
                    raise RunnerError(f"runner refused job: {created.status_code} {created.text}")
                job_id = created.json()["id"]
                while True:
                    try:
                        await asyncio.sleep(self.poll_seconds)
                    except asyncio.CancelledError:
                        # the plan was stopped: its tool must not keep sending
                        with contextlib.suppress(httpx.HTTPError):
                            await asyncio.shield(client.post(f"/jobs/{job_id}/cancel"))
                        raise
                    job = (await client.get(f"/jobs/{job_id}")).json()
                    if progress is not None and isinstance(job.get("live"), dict):
                        progress(job["live"])
                    if job["status"] == "done":
                        return job["stdout"]
                    if job["status"] in ("failed", "cancelled"):
                        raise RunnerError(
                            f"job {job['status']} (exit {job.get('returncode')}): "
                            f"{job.get('stderr', '')[-500:]}"
                        )
        except httpx.HTTPError as exc:
            raise RunnerError(f"runner unreachable: {exc}") from exc

    async def run_collection(self, request: SharphoundRequest) -> bytes:
        """Post a collection job, wait for it, and bring back the SharpHound zip as bytes.
        The request carries the secret to the runner over the control network only; it is
        never written to the plan or the evidence log."""
        try:
            async with self._client() as client:
                created = await client.post("/collect", json=request.model_dump(mode="json"))
                if created.status_code != 200:
                    raise RunnerError(f"runner refused collection: {created.status_code} {created.text}")
                job_id = created.json()["id"]
                while True:
                    try:
                        await asyncio.sleep(self.poll_seconds)
                    except asyncio.CancelledError:
                        with contextlib.suppress(httpx.HTTPError):
                            await asyncio.shield(client.post(f"/jobs/{job_id}/cancel"))
                        raise
                    job = (await client.get(f"/jobs/{job_id}")).json()
                    if job["status"] == "done":
                        return base64.b64decode(job.get("zip_b64") or "")
                    if job["status"] in ("failed", "cancelled"):
                        raise RunnerError(
                            f"collection {job['status']} (exit {job.get('returncode')}): "
                            f"{job.get('stderr', '')[-500:]}"
                        )
        except httpx.HTTPError as exc:
            raise RunnerError(f"runner unreachable: {exc}") from exc

    async def run_certipy(self, request: CertipyFindRequest) -> list[dict]:
        """Post a certipy find job, wait for it, and bring back the parsed vulnerable findings.
        The login is in the job's argv masked; only the findings (template/CA names + ESC ids)
        come back, never a certificate or key."""
        try:
            async with self._client() as client:
                created = await client.post("/certipy", json=request.model_dump(mode="json"))
                if created.status_code != 200:
                    raise RunnerError(f"runner refused certipy: {created.status_code} {created.text}")
                job_id = created.json()["id"]
                while True:
                    try:
                        await asyncio.sleep(self.poll_seconds)
                    except asyncio.CancelledError:
                        with contextlib.suppress(httpx.HTTPError):
                            await asyncio.shield(client.post(f"/jobs/{job_id}/cancel"))
                        raise
                    job = (await client.get(f"/jobs/{job_id}")).json()
                    if job["status"] == "done":
                        return job.get("findings", [])
                    if job["status"] in ("failed", "cancelled"):
                        raise RunnerError(
                            f"certipy {job['status']} (exit {job.get('returncode')}): "
                            f"{job.get('stderr', '')[-500:]}"
                        )
        except httpx.HTTPError as exc:
            raise RunnerError(f"runner unreachable: {exc}") from exc

    async def run_certipy_esc(self, request: CertipyReqRequest) -> dict:
        """Post an ADCS exploitation job (certipy req [+ auth]), wait, and bring back the esc result:
        {minted, authenticated, pfx_b64, pfx_name, nt_hash, lm_hash, upn}. The enrollment login is in
        the req argv masked; the minted PFX comes back base64 and the NT hash in the body -- both go to
        the depot, never the log. The key material is shredded on the runner."""
        try:
            async with self._client() as client:
                created = await client.post("/certipy_esc", json=request.model_dump(mode="json"))
                if created.status_code != 200:
                    raise RunnerError(f"runner refused certipy_esc: {created.status_code} {created.text}")
                job_id = created.json()["id"]
                while True:
                    try:
                        await asyncio.sleep(self.poll_seconds)
                    except asyncio.CancelledError:
                        with contextlib.suppress(httpx.HTTPError):
                            await asyncio.shield(client.post(f"/jobs/{job_id}/cancel"))
                        raise
                    job = (await client.get(f"/jobs/{job_id}")).json()
                    if job["status"] == "done":
                        return job.get("esc", {})
                    if job["status"] in ("failed", "cancelled"):
                        raise RunnerError(
                            f"certipy req/auth {job['status']} (exit {job.get('returncode')}): "
                            f"{job.get('stderr', '')[-500:]}"
                        )
        except httpx.HTTPError as exc:
            raise RunnerError(f"runner unreachable: {exc}") from exc

    async def run_certipy_adwrite(self, request: CertipyAdWriteRequest) -> dict:
        """Post an ADCS AD-write job (setup -> mint -> auto-revert, one job), wait, return the adwrite
        result: {variant, setup_ok, minted, authenticated, pfx_b64, nt_hash, ..., reverted,
        revert_failed, manual_revert, original_upn, change}. The enrollment login is masked in the
        job's setup argv; the minted PFX (base64) and NT hash come back in the body for the depot, and
        the key material is shredded on the runner. A failed auto-revert is flagged, not hidden."""
        try:
            async with self._client() as client:
                created = await client.post("/certipy_adwrite", json=request.model_dump(mode="json"))
                if created.status_code != 200:
                    raise RunnerError(f"runner refused certipy_adwrite: {created.status_code} {created.text}")
                job_id = created.json()["id"]
                while True:
                    try:
                        await asyncio.sleep(self.poll_seconds)
                    except asyncio.CancelledError:
                        with contextlib.suppress(httpx.HTTPError):
                            await asyncio.shield(client.post(f"/jobs/{job_id}/cancel"))
                        raise
                    job = (await client.get(f"/jobs/{job_id}")).json()
                    if job["status"] == "done":
                        return job.get("adwrite", {})
                    if job["status"] in ("failed", "cancelled"):
                        raise RunnerError(
                            f"certipy AD-write {job['status']} (exit {job.get('returncode')}): "
                            f"{job.get('stderr', '')[-500:]}"
                        )
        except httpx.HTTPError as exc:
            raise RunnerError(f"runner unreachable: {exc}") from exc

    async def run_dcsync(self, request: DcsyncRequest) -> list[dict]:
        """Post a DCSync job, wait, return the parsed NT-hash dicts. The privileged login is masked
        in the job's argv; only the parsed hashes come back, for the core to store in the depot."""
        try:
            async with self._client() as client:
                created = await client.post("/dcsync", json=request.model_dump(mode="json"))
                if created.status_code != 200:
                    raise RunnerError(f"runner refused dcsync: {created.status_code} {created.text}")
                job_id = created.json()["id"]
                while True:
                    try:
                        await asyncio.sleep(self.poll_seconds)
                    except asyncio.CancelledError:
                        with contextlib.suppress(httpx.HTTPError):
                            await asyncio.shield(client.post(f"/jobs/{job_id}/cancel"))
                        raise
                    job = (await client.get(f"/jobs/{job_id}")).json()
                    if job["status"] == "done":
                        return job.get("hashes", [])
                    if job["status"] in ("failed", "cancelled"):
                        raise RunnerError(
                            f"dcsync {job['status']} (exit {job.get('returncode')}): "
                            f"{job.get('stderr', '')[-500:]}"
                        )
        except httpx.HTTPError as exc:
            raise RunnerError(f"runner unreachable: {exc}") from exc

    async def _job(self, path: str, payload: dict, result_key: str, label: str, *, default=None):
        """Post an acting job, poll to completion, and return its result (the job's result_key field).
        default is what to return when the field is absent -- {} for the single-dict tools, [] for the
        list tools (lsass/dpapi). Secrets travel to the runner inside the request over the control
        channel only; the job's argv is masked."""
        empty = {} if default is None else default
        try:
            async with self._client() as client:
                created = await client.post(path, json=payload)
                if created.status_code != 200:
                    raise RunnerError(f"runner refused {label}: {created.status_code} {created.text}")
                job_id = created.json()["id"]
                while True:
                    try:
                        await asyncio.sleep(self.poll_seconds)
                    except asyncio.CancelledError:
                        with contextlib.suppress(httpx.HTTPError):
                            await asyncio.shield(client.post(f"/jobs/{job_id}/cancel"))
                        raise
                    job = (await client.get(f"/jobs/{job_id}")).json()
                    if job["status"] == "done":
                        val = job.get(result_key)
                        # the right type or the default: a job that never filled its result leaves
                        # an empty dict behind, which is not a list tool's "nothing found"
                        return val if isinstance(val, type(empty)) else empty
                    if job["status"] in ("failed", "cancelled"):
                        raise RunnerError(
                            f"{label} {job['status']} (exit {job.get('returncode')}): "
                            f"{job.get('stderr', '')[-500:]}"
                        )
        except httpx.HTTPError as exc:
            raise RunnerError(f"runner unreachable: {exc}") from exc

    async def run_ldap_enum(self, request: LdapEnumRequest) -> dict:
        """Read-only LDAP recon. Returns {module, metadata, secrets}; the login is masked in the
        job argv, the recovered LAPS/description secrets come back for the depot, never the log."""
        return await self._job("/ldap_enum", request.model_dump(mode="json"), "ldap_enum", "ldap enum")

    async def run_remote_exec(self, request: RemoteExecRequest) -> dict:
        """Credentialed command exec. Returns {method, host, shell, stdout, pwned, succeeded}; the
        login is masked in the job argv. The command stdout is data, recorded as evidence output."""
        return await self._job("/remote_exec", request.model_dump(mode="json"), "remote_exec", "remote exec")

    async def run_delegation(self, request: DelegationRequest) -> dict:
        """Kerberos delegation. Returns the operation's result (enum rows, or the rbcd write+revert
        state, or the getST ticket: ccache base64 + metadata). The login is masked in the job argv."""
        return await self._job("/delegation", request.model_dump(mode="json"), "delegation", "delegation")

    async def run_shadowcred(self, request: ShadowCredRequest) -> dict:
        """Standalone shadow credentials (add -> auth -> revert, one job). Returns {added, device_id,
        minted, authenticated, pfx_b64, nt_hash, ..., reverted, revert_failed, manual_revert, change}.
        The login is masked in the job argv; the PFX + NT hash come back for the depot."""
        return await self._job("/shadowcred", request.model_dump(mode="json"), "shadowcred", "shadow credentials")

    async def run_dacl(self, request: DaclRequest) -> dict:
        """DACL abuse (write -> revert, one job). Returns {operation, setup_ok, reverted, revert_failed,
        manual_revert, hashes, change}. The login is masked in the job argv; any roast hashes come back
        for the depot."""
        return await self._job("/dacl", request.model_dump(mode="json"), "dacl", "dacl abuse")

    async def run_addcomputer(self, request: AddComputerRequest) -> dict:
        """Create or delete a machine account. Returns {operation, added|removed, computer, and on an
        add computer_password (the new account's login, for the depot), change, left_open}."""
        return await self._job("/addcomputer", request.model_dump(mode="json"), "addcomputer", "machine account")

    async def run_ad_account(self, request: AccountRequest) -> dict:
        return await self._job("/ad_account", request.model_dump(mode="json"), "ad_account", "account edit")

    async def run_esc5(self, request: Esc5Request) -> dict:
        return await self._job("/esc5", request.model_dump(mode="json"), "esc5", "golden certificate")

    async def run_dns_records(self, request: DnsRecordsRequest) -> dict:
        return await self._job("/dns_records", request.model_dump(mode="json"), "dns_records", "DNS records")

    async def run_gpo_abuse(self, request: GpoAbuseRequest) -> dict:
        return await self._job("/gpo_abuse", request.model_dump(mode="json"), "gpo_abuse", "GPO abuse")

    async def run_coerce(self, request: CoerceRequest) -> dict:
        """Make the victim authenticate toward the listener. Returns {sent, vulnerable, exploited}:
        metadata only, a coercion produces no secret."""
        return await self._job("/coerce", request.model_dump(mode="json"), "coerce", "coercion")

    async def run_mssql(self, request: MssqlRequest) -> dict:
        """One SQL Server operation. Returns what its parser read off the run (a command's output
        included, for the plan's artifact)."""
        return await self._job("/mssql", request.model_dump(mode="json"), "mssql", "mssql")

    async def run_cert_auth(self, request: CertLoginRequest) -> dict:
        """Authenticate with a certificate. Returns {nt_hash, lm_hash, upn, ccache_b64?}: what it
        recovered, for the depot."""
        return await self._job("/cert_auth", request.model_dump(mode="json"), "cert_auth", "certificate login")

    async def run_gettgt(self, request: GetTgtRequest) -> dict:
        """Ask for a ticket-granting ticket. Returns {saved, ccache_name, ccache_b64}: the ticket
        (base64) for the depot."""
        return await self._job("/gettgt", request.model_dump(mode="json"), "gettgt", "ticket request")

    async def run_nxc_reads(self, request: NxcReadRequest) -> dict:
        """One read-only NetExec module (pre2k, webdav, timeroast). Returns {module, metadata,
        secrets}: what it recovered, for the depot."""
        return await self._job("/nxc_reads", request.model_dump(mode="json"), "nxc_reads", "nxc reads")

    async def run_lsass(self, request: LsassRequest) -> list[dict]:
        """LSASS dump. Returns the recovered logon credentials ([{account, realm, nt_hash?/password?}]);
        the login is masked in the job argv and the creds come back for the depot, never the log."""
        return await self._job("/lsass", request.model_dump(mode="json"), "lsass", "lsass dump", default=[])

    async def run_dpapi(self, request: DpapiRequest) -> list[dict]:
        """DPAPI dump. Returns the recovered secrets / masterkey hashes ([{kind, ...}]); the login is
        masked in the job argv and the secrets come back for the depot, never the log."""
        return await self._job("/dpapi", request.model_dump(mode="json"), "dpapi", "dpapi dump", default=[])

    async def run_ticketer(self, request: TicketerRequest) -> dict:
        """Forge a Kerberos ticket (golden/silver). Returns {saved, ccache_b64, ccache_name, error};
        the signing key is masked in the job argv. The ccache comes back for the depot."""
        return await self._job("/ticketer", request.model_dump(mode="json"), "ticketer", "ticket forge")

    async def run_web(self, request) -> dict:
        """Run one web inspection (probe, map or request). No secret is in the argv; the request
        carries the Depot secret and the runner scrubs every form of it from the result."""
        return await self._job("/web", request.model_dump(mode="json"), "web", "web inspection")

    async def run_plugin(self, request) -> dict:
        """Run one verified out-of-tree custom playbook plugin inside the runner."""
        return await self._job("/plugin", request.model_dump(mode="json"), "plugin", f"plugin:{request.plugin_id}")

    async def run_trust_abuse(self, request: TrustAbuseRequest) -> dict:
        """Child-to-forest escalation (raiseChild). Returns {dumped, enterprise_admin}; the child DA
        login is masked. The dumped hashes come back for the depot."""
        return await self._job("/trust_abuse", request.model_dump(mode="json"), "trust_abuse", "trust abuse")

    async def run_nopac(self, request: NopacRequest) -> dict:
        """noPac vulnerability check. Returns {vulnerable, detail, ...}; metadata only."""
        return await self._job("/nopac", request.model_dump(mode="json"), "nopac", "nopac check")

    async def run_zerologon(self, request: ZerologonRequest) -> dict:
        """Zerologon vulnerability check. Returns {vulnerable, detail}; metadata only."""
        return await self._job("/zerologon", request.model_dump(mode="json"), "zerologon", "zerologon check")

    async def run_resolve(self, request: ResolveRequest) -> dict:
        """Post a resolution job: the names asked of the nameserver, the addresses back. Nothing in
        it is a secret."""
        return await self._job("/resolve", request.model_dump(mode="json"), "resolve", "resolve")

    async def keyscan(self, host: str, port: int = 22) -> dict:
        """Read a host's public host keys (ssh-keyscan, no credential): {host_keys: [{type, key,
        fingerprint}]}. Public material: it is what an operator confirms before an SSH pivot."""
        request = KeyscanRequest(host=host, port=port)
        return await self._job("/keyscan", request.model_dump(mode="json"), "keyscan", "host key scan")

    async def run_snaffle(self, request: SnaffleRequest) -> dict:
        """Post a job that runs Snaffler's classifiers over the shares of the hosts. Returns the
        hits (metadata) and the records for the depot: the text around each match, sealed there."""
        return await self._job("/snaffle", request.model_dump(mode="json"), "snaffle", "snaffle")

    async def run_pullfile(self, request: PullRequest) -> dict:
        """Post a job that pulls the named files off the hosts' shares into the job's hold. Returns
        one row a file (name, size, digest, where from, and what became of it) and the job's id:
        metadata only. The bytes never ride the result; the engine takes each file from the
        runner (job_file) and seals it into the depot, then lets the hold go (release_files)."""
        return await self._job("/pullfile", request.model_dump(mode="json"), "pullfile", "pull files")

    async def job_file(self, job_id: str, file_id: str) -> RunnerFile:
        """Open one file a finished job holds on the runner (GET /jobs/{job}/files/{file_id}), for
        the core to seal into the depot: its size and digest as the runner announces them, and its
        bytes as chunks -- a mebibyte at a time, never the file whole.

            async with await runner.job_file(job_id, "f1") as held:
                sealed = await asyncio.to_thread(store.seal, item_id, held.chunks)

        The context manager is what closes a stream left half-read (a digest that did not match, a
        plan stopped). A job or a file the runner will not serve is a RunnerError here, before a
        byte is read; a stream that breaks off mid-file is a RunnerError raised out of the
        iterator, so nothing is sealed as whole."""
        held = contextlib.AsyncExitStack()
        client = await held.enter_async_context(self._client())
        try:
            response = await client.send(client.build_request("GET", f"/jobs/{job_id}/files/{file_id}"), stream=True)
        except BaseException as exc:
            await held.aclose()
            if isinstance(exc, httpx.HTTPError):
                raise RunnerError(f"runner unreachable: {exc}") from exc
            raise
        if response.status_code != 200:
            said = (await response.aread())[:200]
            await held.aclose()
            raise RunnerError(f"runner has no file {file_id} for job {job_id}: {response.status_code} {said!r}")
        try:
            size = int(response.headers.get("x-th-size") or "")
        except ValueError as exc:
            await held.aclose()
            raise RunnerError(f"the runner's file {file_id} of job {job_id} came with no size") from exc
        return RunnerFile(size=size, sha256=(response.headers.get("x-th-sha256") or "").lower(), response=response, held=held)

    async def release_files(self, job_id: str) -> int:
        """Tell the runner the core has the job's files (POST /jobs/{job}/files/release): they are
        shredded there. Returns how many were. Called after the last file is sealed and filed, or
        on giving up: the runner shreds them an hour after the job in any case, and at its start."""
        try:
            async with self._client() as client:
                answered = await client.post(f"/jobs/{job_id}/files/release")
        except httpx.HTTPError as exc:
            raise RunnerError(f"runner unreachable: {exc}") from exc
        if answered.status_code != 200:
            raise RunnerError(f"the runner would not release the files of job {job_id}: "
                              f"{answered.status_code} {answered.text[:200]}")
        try:
            return int(answered.json().get("released") or 0)
        except ValueError as exc:
            raise RunnerError(f"the runner's answer on releasing job {job_id}'s files was not a number") from exc

    async def run_fileread(self, request: FileReadRequest) -> dict:
        """Post a job that reads chosen files off a host's shares. Returns what the job found: the
        credential candidates (secrets: they go to the depot, never the log) and, per file, whether
        it could be read."""
        return await self._job("/fileread", request.model_dump(mode="json"), "fileread", "read files")

    async def run_secretsdump(self, request: SecretsDumpRequest) -> dict:
        """Post a SAM/LSA dump job, wait, and bring back the parsed records. The login is masked in
        the job's argv; the records are secrets and go to the core for the depot, never the log."""
        return await self._job("/secretsdump", request.model_dump(mode="json"), "secretsdump", "secretsdump")

    async def run_crack(self, request: CrackRequest, live: Callable[[dict], None] | None = None) -> dict:
        """Post a crack job and poll it for as long as hashcat runs: the one job with no timeout.
        The job's state -- the passwords found so far and hashcat's progress -- is handed to `live`
        each time it changes, and once more after the plan was stopped: the runner reads hashcat's
        outfile one last time when it kills it, and that read is what the last call delivers.
        Returns the final state (secrets: it goes to the depot, never the log)."""
        try:
            async with self._client() as client:
                created = await client.post("/crack", json=request.model_dump(mode="json"))
                if created.status_code != 200:
                    raise RunnerError(f"runner refused crack: {created.status_code} {created.text}")
                job_id = created.json()["id"]
                shown = None
                while True:
                    try:
                        await asyncio.sleep(self.poll_seconds)
                    except asyncio.CancelledError:
                        # The plan was stopped. Wait for the runner to kill hashcat and close the
                        # job, and deliver what it read last, so the passwords found up to the stop
                        # are stored like the rest.
                        with contextlib.suppress(Exception):
                            await asyncio.shield(client.post(f"/jobs/{job_id}/cancel"))
                            state = await asyncio.shield(_after_stop(client, job_id))
                            if live is not None and state:
                                live(state)
                        raise
                    job = (await client.get(f"/jobs/{job_id}")).json()
                    state = job.get("crack") or {}
                    mark = (len(state.get("cracked") or []), len(state.get("attempts") or []),
                            json.dumps(state.get("live"), sort_keys=True))
                    if live is not None and mark != shown:
                        shown = mark
                        live(state)
                    if job["status"] == "done":
                        return state if isinstance(state, dict) and state else {}
                    if job["status"] in ("failed", "cancelled"):
                        raise RunnerError(
                            f"crack {job['status']} (exit {job.get('returncode')}): "
                            f"{job.get('stderr', '')[-500:]}"
                        )
        except httpx.HTTPError as exc:
            raise RunnerError(f"runner unreachable: {exc}") from exc

    async def run_spider(self, request: SpiderRequest) -> list[dict]:
        """Post a spider job, wait, return the interesting-file findings. The login is masked in
        the job's argv; only file metadata (paths/sizes/severity) comes back, never file contents."""
        try:
            async with self._client() as client:
                created = await client.post("/spider", json=request.model_dump(mode="json"))
                if created.status_code != 200:
                    raise RunnerError(f"runner refused spider: {created.status_code} {created.text}")
                job_id = created.json()["id"]
                while True:
                    try:
                        await asyncio.sleep(self.poll_seconds)
                    except asyncio.CancelledError:
                        with contextlib.suppress(httpx.HTTPError):
                            await asyncio.shield(client.post(f"/jobs/{job_id}/cancel"))
                        raise
                    job = (await client.get(f"/jobs/{job_id}")).json()
                    if job["status"] == "done":
                        return job.get("findings", [])
                    if job["status"] in ("failed", "cancelled"):
                        raise RunnerError(
                            f"spider {job['status']} (exit {job.get('returncode')}): "
                            f"{job.get('stderr', '')[-500:]}"
                        )
        except httpx.HTTPError as exc:
            raise RunnerError(f"runner unreachable: {exc}") from exc

    async def run_gpp(self, request: GppRequest) -> list[dict]:
        """Post a GPP job, wait, return the plaintext credentials found. The login is masked in
        the job's argv; only the found credentials come back, for the core to store in the depot."""
        try:
            async with self._client() as client:
                created = await client.post("/gpp", json=request.model_dump(mode="json"))
                if created.status_code != 200:
                    raise RunnerError(f"runner refused gpp: {created.status_code} {created.text}")
                job_id = created.json()["id"]
                while True:
                    try:
                        await asyncio.sleep(self.poll_seconds)
                    except asyncio.CancelledError:
                        with contextlib.suppress(httpx.HTTPError):
                            await asyncio.shield(client.post(f"/jobs/{job_id}/cancel"))
                        raise
                    job = (await client.get(f"/jobs/{job_id}")).json()
                    if job["status"] == "done":
                        return job.get("creds", [])
                    if job["status"] in ("failed", "cancelled"):
                        raise RunnerError(
                            f"gpp {job['status']} (exit {job.get('returncode')}): "
                            f"{job.get('stderr', '')[-500:]}"
                        )
        except httpx.HTTPError as exc:
            raise RunnerError(f"runner unreachable: {exc}") from exc

    async def run_spray(self, request: SprayRequest) -> list[str]:
        """Post a spray job, wait, return the accounts that authenticated. The candidate secret
        is masked in the job's argv; the lockout guard runs on the runner before anything is
        sprayed, and a guard refusal comes back as a failed job."""
        try:
            async with self._client() as client:
                created = await client.post("/spray", json=request.model_dump(mode="json"))
                if created.status_code != 200:
                    raise RunnerError(f"runner refused spray: {created.status_code} {created.text}")
                job_id = created.json()["id"]
                while True:
                    try:
                        await asyncio.sleep(self.poll_seconds)
                    except asyncio.CancelledError:
                        with contextlib.suppress(httpx.HTTPError):
                            await asyncio.shield(client.post(f"/jobs/{job_id}/cancel"))
                        raise
                    job = (await client.get(f"/jobs/{job_id}")).json()
                    if job["status"] == "done":
                        return job.get("valid", [])
                    if job["status"] in ("failed", "cancelled"):
                        raise RunnerError(
                            f"spray {job['status']} (exit {job.get('returncode')}): "
                            f"{job.get('stderr', '')[-500:]}"
                        )
        except httpx.HTTPError as exc:
            raise RunnerError(f"runner unreachable: {exc}") from exc

    async def run_kerberoast(self, request: KerberoastRequest) -> list[dict]:
        """Post a kerberoast job, wait, return the TGS hash dicts. The login is masked in the
        job's argv; only the hashes come back, for the core to store in the depot."""
        try:
            async with self._client() as client:
                created = await client.post("/kerberoast", json=request.model_dump(mode="json"))
                if created.status_code != 200:
                    raise RunnerError(f"runner refused kerberoast: {created.status_code} {created.text}")
                job_id = created.json()["id"]
                while True:
                    try:
                        await asyncio.sleep(self.poll_seconds)
                    except asyncio.CancelledError:
                        with contextlib.suppress(httpx.HTTPError):
                            await asyncio.shield(client.post(f"/jobs/{job_id}/cancel"))
                        raise
                    job = (await client.get(f"/jobs/{job_id}")).json()
                    if job["status"] == "done":
                        return job.get("hashes", [])
                    if job["status"] in ("failed", "cancelled"):
                        raise RunnerError(
                            f"kerberoast {job['status']} (exit {job.get('returncode')}): "
                            f"{job.get('stderr', '')[-500:]}"
                        )
        except httpx.HTTPError as exc:
            raise RunnerError(f"runner unreachable: {exc}") from exc

    async def run_enum(self, request: ReconSpec) -> dict:
        """Post an enum job, wait for it, and bring back the user list and AS-REP hashes.
        Nothing authenticates, so no secret crosses the wire; the hashes come back for the
        core to store in the depot."""
        try:
            async with self._client() as client:
                created = await client.post("/enum", json=request.model_dump(mode="json"))
                if created.status_code != 200:
                    raise RunnerError(f"runner refused enum: {created.status_code} {created.text}")
                job_id = created.json()["id"]
                while True:
                    try:
                        await asyncio.sleep(self.poll_seconds)
                    except asyncio.CancelledError:
                        with contextlib.suppress(httpx.HTTPError):
                            await asyncio.shield(client.post(f"/jobs/{job_id}/cancel"))
                        raise
                    job = (await client.get(f"/jobs/{job_id}")).json()
                    if job["status"] == "done":
                        return {"users": job.get("users", []), "hashes": job.get("hashes", [])}
                    if job["status"] in ("failed", "cancelled"):
                        raise RunnerError(
                            f"enum {job['status']} (exit {job.get('returncode')}): "
                            f"{job.get('stderr', '')[-500:]}"
                        )
        except httpx.HTTPError as exc:
            raise RunnerError(f"runner unreachable: {exc}") from exc

    async def relay_start(self, request: RelayStartSpec) -> dict:
        """Bring up a persistent relay listener. Returns the session id + listener info immediately
        (the listener stays up; this does NOT poll to completion). No secret crosses — a relay uses
        the victim's auth."""
        try:
            async with self._client() as client:
                created = await client.post("/relay/start", json=request.model_dump(mode="json"))
                if created.status_code != 200:
                    raise RunnerError(f"runner refused relay: {created.status_code} {created.text}")
                return created.json()
        except httpx.HTTPError as exc:
            raise RunnerError(f"runner unreachable: {exc}") from exc

    async def relay_start_krbrelayx(self, request) -> dict:
        """Bring up krbrelayx in export mode. The delegating account's key crosses once, in this
        request; the answer is the session id and listener info, never the key."""
        try:
            async with self._client() as client:
                created = await client.post("/relay/krbrelayx", json=request.model_dump(mode="json"))
                if created.status_code != 200:
                    raise RunnerError(f"runner refused krbrelayx: {created.status_code} {created.text}")
                return created.json()
        except httpx.HTTPError as exc:
            raise RunnerError(f"runner unreachable: {exc}") from exc

    async def relay_status(self, session_id: str) -> dict:
        """Poll a listener: liveness + AD-write metadata + flags, never a secret."""
        try:
            async with self._client() as client:
                reply = await client.get(f"/relay/{session_id}")
                if reply.status_code != 200:
                    raise RunnerError(f"relay status: {reply.status_code} {reply.text}")
                return reply.json()
        except httpx.HTTPError as exc:
            raise RunnerError(f"runner unreachable: {exc}") from exc

    async def relay_coerce(self, session_id: str, request: CoerceRequest) -> dict:
        """Fire one coercion at a victim toward a live listener. The triggering secret is in the
        job's argv on the runner (masked in what comes back); returns what the coercion reported."""
        try:
            async with self._client() as client:
                reply = await client.post(
                    f"/relay/{session_id}/coerce", json=request.model_dump(mode="json")
                )
                if reply.status_code != 200:
                    raise RunnerError(f"runner refused coercion: {reply.status_code} {reply.text}")
                return reply.json()
        except httpx.HTTPError as exc:
            raise RunnerError(f"runner unreachable: {exc}") from exc

    async def relay_stop(self, session_id: str) -> dict:
        """Tear a listener down and bring back everything it produced for the core to ingest
        (hashes, PFX bytes base64'd, parsed outcome). The runner shreds its workspace on stop.

        A runner that no longer knows the session has restarted since, which kills its listeners: the
        listener is down and its loot is gone. That is returned, with `lost` saying so, so the core
        closes the session and warns. Any other failure raises, leaving the session "listening" on
        purpose: whether the listener is still up is then unknown, and the kill switch must keep
        trying to tear it down."""
        try:
            async with self._client() as client:
                reply = await client.post(f"/relay/{session_id}/stop")
                if reply.status_code == 404:
                    return {"hashes": [], "pfx": {},
                            "lost": "the runner restarted since this session started, which kills its listeners"}
                if reply.status_code != 200:
                    raise RunnerError(f"relay stop: {reply.status_code} {reply.text}")
                return reply.json()
        except httpx.HTTPError as exc:
            raise RunnerError(f"runner unreachable: {exc}") from exc

    async def cancel_all(self) -> None:
        try:
            async with self._client() as client:
                response = await client.post("/cancel")
                response.raise_for_status()
                result = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise RunnerError("runner did not acknowledge cancellation") from exc
        # Zero is valid on retry if the first response was lost after cleanup.
        killed = result.get("killed") if isinstance(result, dict) else None
        if type(killed) is not int or killed < 0:
            raise RunnerError("invalid runner cancellation acknowledgement")

    async def info(self) -> dict:
        try:
            async with self._client() as client:
                response = await client.get("/info")
                response.raise_for_status()
                return {"reachable": True, **response.json()}
        except (httpx.HTTPError, ValueError) as exc:
            return {"reachable": False, "error": str(exc)}
