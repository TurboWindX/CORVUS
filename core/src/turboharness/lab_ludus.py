"""Operator-only administration of a Ludus v2 range."""

import asyncio
import contextlib
import hashlib
import hmac
import ipaddress
import json
import os
import re
import ssl
import tempfile
from pathlib import Path
from typing import Any, Awaitable, Callable

import httpx
from cryptography import x509
from cryptography.fernet import Fernet, InvalidToken

from .store import atomic_write_text


class LabError(Exception):
    def __init__(self, message: str, status: int = 502):
        super().__init__(message)
        self.status = status


def _base(raw: str) -> httpx.URL:
    try:
        url = httpx.URL(raw)
        if (url.scheme == "https" and url.host and not url.userinfo and not url.query
                and not url.fragment and url.path.rstrip("/") in ("", "/api/v2")
                and not any(c.isspace() for c in raw) and "\\" not in raw):
            return url.copy_with(path="/api/v2")
    except (ValueError, httpx.InvalidURL):
        pass
    raise LabError("Enter an HTTPS Ludus server URL without credentials or query parameters.", 422)


def _inspection_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


async def probe_cert(base_url: str) -> dict:
    """Unauthenticated TLS inspection only. No HTTP data or credentials are transmitted."""
    url = _base(base_url)
    try:
        async with asyncio.timeout(8):
            _, writer = await asyncio.open_connection(
                url.host, url.port or 443, ssl=_inspection_context(), server_hostname=url.host,
            )
            try:
                der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
                cert = x509.load_der_x509_certificate(der)
                return {"cert_sha256": hashlib.sha256(der).hexdigest(),
                        "subject": cert.subject.rfc4514_string(), "expires": cert.not_valid_after_utc.isoformat()}
            finally:
                writer.close()
                with contextlib.suppress(OSError):
                    await writer.wait_closed()
    except (OSError, TimeoutError, ValueError):
        raise LabError("Could not inspect the Ludus TLS certificate.") from None


def _tls(pin: str) -> ssl.SSLContext:
    if not pin:
        return ssl.create_default_context()

    class PinnedPeer(ssl.SSLObject):
        def do_handshake(self):
            super().do_handshake()
            digest = hashlib.sha256(self.getpeercert(binary_form=True)).hexdigest()
            if not hmac.compare_digest(pin, digest):
                raise ssl.SSLCertVerificationError("Ludus certificate pin mismatch")

    # Check the leaf during the actual HTTP connection handshake, before httpx can send headers.
    ctx = _inspection_context()
    ctx.sslobject_class = PinnedPeer
    return ctx


class LudusLab:
    def __init__(self, state_dir: Path, *, engagement_kind: Callable[[], str],
                 transport: httpx.MockTransport | None = None,
                 on_sync: Callable[[str, list[str]], Awaitable[dict[str, Any]]] | None = None):
        self.path = Path(state_dir) / "lab.json"
        self.engagement_kind = engagement_kind
        self.on_sync = on_sync
        if transport is not None and not isinstance(transport, httpx.MockTransport):
            raise ValueError("An injected transport must be an in-process HTTP mock.")
        self.transport = transport

    def _read(self) -> dict:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or not isinstance(data.get("base_url"), str):
                raise ValueError
            return data
        except FileNotFoundError:
            return {}
        except (OSError, ValueError):
            raise LabError("Cannot read saved lab configuration.", 500) from None

    def config(self) -> dict:
        data = self._read()
        return {**{k: data.get(k, "") for k in ("base_url", "user_id", "cert_sha256")},
                "has_api_key": bool(data.get("api_key_sealed"))}

    def _cipher(self, *, create: bool = False) -> Fernet:
        path = self.path.with_name("lab.seal")
        if create and not path.exists():
            # Publish a fully written private key without replacing a concurrent creator's key.
            fd, tmp = tempfile.mkstemp(dir=path.parent)
            moved = False
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(Fernet.generate_key())
                    stream.flush()
                    os.fsync(stream.fileno())
                try:
                    os.link(tmp, path)
                except FileExistsError:
                    pass
                except PermissionError:
                    if not path.exists():
                        os.replace(tmp, path)
                        moved = True
            finally:
                if not moved:
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(tmp)
        return Fernet(path.read_bytes())

    def configure(self, base_url: str, user_id: str, cert_sha256: str, api_key: str | None) -> dict:
        base = str(_base(base_url))
        pin = cert_sha256.lower().replace(":", "")
        if pin and not re.fullmatch(r"[0-9a-f]{64}", pin):
            raise LabError("Certificate fingerprint must contain 32 SHA-256 bytes.", 422)
        if user_id and not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", user_id):
            raise LabError("Invalid Ludus user ID.", 422)
        data = self._read()
        sealed = data.get("api_key_sealed", "")
        if api_key is None and sealed and base != data["base_url"]:
            raise LabError("Enter a new API key when changing servers.", 409)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            effective_key = api_key
            if effective_key is None and sealed:
                effective_key = self._cipher().decrypt(sealed.encode()).decode()
            if effective_key and any(effective_key in field for field in (base, user_id, pin)):
                raise LabError("Public connection settings must not contain the API key.", 422)
            if api_key is not None:
                if api_key and not re.fullmatch(r"[!-~]{1,4096}", api_key):
                    raise LabError("Invalid Ludus API key.", 422)
                sealed = self._cipher(create=True).encrypt(api_key.encode()).decode() if api_key else ""
            atomic_write_text(self.path, json.dumps(dict(base_url=base, user_id=user_id,
                                                        cert_sha256=pin, api_key_sealed=sealed)))
        except (OSError, ValueError, InvalidToken):
            raise LabError("Could not save lab configuration.", 500) from None
        return self.config()

    async def _request(self, method: str, path: str, body: dict | None = None, *, params=None) -> dict:
        cfg = self._read()
        if not cfg.get("api_key_sealed"):
            raise LabError("Configure the Ludus connection first.", 409)
        try:
            key = self._cipher().decrypt(cfg["api_key_sealed"].encode()).decode()
        except (OSError, InvalidToken, ValueError):
            raise LabError("Cannot unlock the Ludus API key.", 500) from None
        url = str(_base(cfg["base_url"])) + path
        query = dict(params or {})
        if cfg["user_id"]:
            query["userID"] = cfg["user_id"]
        try:
            async with httpx.AsyncClient(verify=_tls(cfg["cert_sha256"]), transport=self.transport,
                                         trust_env=False, follow_redirects=False, timeout=12) as client:
                response = await client.request(method, url, headers={"X-API-KEY": key},
                                                params=query, json=body)
            if not response.is_success:
                raise LabError(f"Ludus returned HTTP {response.status_code}.")
            data = response.json() if response.content else {}
            escaped_key = json.dumps(key, ensure_ascii=False)[1:-1]
            if not isinstance(data, dict) or escaped_key in json.dumps(data, ensure_ascii=False) or data.get("errors"):
                raise LabError("Ludus returned an incomplete or invalid result.")
            return data
        except (httpx.HTTPError, OSError, ValueError):
            raise LabError("Cannot read Ludus response. Check connectivity and certificate trust.") from None

    async def get_range(self) -> dict:
        data = await self._request("GET", "/range", params={"details": "true"})
        if not isinstance(data.get("VMs"), list) or type(data.get("testingEnabled")) is not bool:
            raise LabError("Invalid Ludus range response.")
        vms = []
        for vm in data["VMs"]:
            if not isinstance(vm, dict) or not isinstance(vm.get("name"), str):
                raise LabError("Invalid Ludus VM record.")
            vms.append({**{k: vm.get(k) for k in ("name", "ip", "poweredOn", "proxmoxID")},
                        "os": vm.get("osVersion")})
        return {"vms": vms, "testing": data["testingEnabled"]}

    async def list_snapshots(self) -> dict:
        data = await self._request("GET", "/snapshots/list")
        # A range that has no snapshots yet answers `{}` (seen on Ludus 2.3.11): the list is left
        # out, not sent empty. That, and a null list, is an empty list. A reply that has neither
        # the list nor nothing but `errors` is some other answer, and is still refused.
        if data.get("snapshots") is None and set(data) - {"snapshots", "errors"}:
            raise LabError("Invalid Ludus snapshot list.")
        rows = [] if data.get("snapshots") is None else data["snapshots"]
        if not isinstance(rows, list) or any(not isinstance(r, dict) or not isinstance(r.get("name"), str)
                                             for r in rows):
            raise LabError("Invalid Ludus snapshot list.")
        return {"snapshots": [{k: r.get(k) for k in ("name", "vmid", "vmname")} for r in rows]}

    async def _snapshot(self, action: str, name: str) -> dict:
        if not name.strip() or len(name) > 128 or not name.isprintable():
            raise LabError("Enter a snapshot name of up to 128 printable characters.", 422)
        await self._request("POST", "/snapshots/" + action, {"name": name})
        return {"ok": True}

    async def create_snapshot(self, name: str) -> dict:
        return await self._snapshot("create", name)

    async def revert_snapshot(self, name: str) -> dict:
        return await self._snapshot("rollback", name)

    async def set_testing(self, enabled: bool) -> dict:
        await self._request("PUT", "/testing/start" if enabled else "/testing/stop")
        return {"ok": True}

    async def get_wireguard(self) -> str:
        data = await self._request("GET", "/user/wireguard")
        nested = data.get("result") if isinstance(data.get("result"), dict) else data
        wg = nested.get("wireGuardConfig") if isinstance(nested, dict) else None
        if not isinstance(wg, str) or "[Interface]" not in wg or "[Peer]" not in wg:
            raise LabError("Invalid Ludus WireGuard configuration response.")
        return wg

    async def sync_to_lab_engagement(self) -> dict:
        if self.engagement_kind() != "lab":
            raise LabError("Sync requires an active lab engagement.", 409)
        if self.on_sync is None:
            raise LabError("WireGuard and scope import is unavailable.", 501)
        rng = await self.get_range()
        wg = await self.get_wireguard()
        cidrs: list[str] = []
        for vm in rng.get("vms") or []:
            raw_ip = str(vm.get("ip") or "").strip().split("/")[0]
            if not raw_ip:
                continue
            try:
                addr = ipaddress.ip_address(raw_ip)
            except ValueError:
                continue
            if addr.version == 4 and not (addr.is_loopback or addr.is_link_local or addr.is_multicast):
                net = str(ipaddress.ip_network(f"{addr}/24", strict=False))
                if net not in cidrs:
                    cidrs.append(net)
        return await self.on_sync(wg, cidrs)
