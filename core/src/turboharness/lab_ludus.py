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
import time
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import quote

import httpx
import yaml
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


def _said(response: httpx.Response, key: str) -> str:
    """The reason Ludus gave for refusing, for the operator: its own short text, as data. Shown
    only when it is plain printable text that does not hold the API key."""
    try:
        reason = response.json().get("error")
    except (ValueError, AttributeError):
        return ""
    if not isinstance(reason, str) or not reason.strip() or key in reason:
        return ""
    reason = " ".join(reason.split())[:300]
    return f' ("{reason}")' if reason.isprintable() and '"' not in reason else ""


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


# A Ludus range ID as CORVUS takes it. It becomes part of an engagement's name (`lab-<id>`) and a
# query parameter, so it is held to what an engagement name allows.
RANGE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,58}")


def lab_engagement_name(range_id: str) -> str:
    """The lab engagement that belongs to a Ludus range: one for each range, so that switching
    labs is switching engagements and every lab keeps its own evidence, graph and scope."""
    if not isinstance(range_id, str) or not RANGE_ID.fullmatch(range_id):
        raise LabError("Invalid Ludus range ID.", 422)
    return "lab-" + range_id.lower()


def lab_networks(rng: dict) -> dict:
    """What a range puts in scope: the /24 of every VM address, the router's own address
    excluded (it belongs to Ludus, not to the lab).

    Ludus gives a range the network 10.<range number>.0.0/16. Only addresses inside it count:
    scope is not taken from whatever address a VM reports. An address outside it is returned
    under `skipped`, so the operator sees what was left out and can add it by hand."""
    number = rng.get("number")
    home = (ipaddress.ip_network(f"10.{number}.0.0/16")
            if type(number) is int and 0 < number < 256 else None)
    cidrs: list[str] = []
    excluded: list[str] = []
    skipped: list[str] = []
    for vm in rng.get("vms") or []:
        raw = str(vm.get("ip") or "").strip().split("/")[0]
        if not raw:
            continue
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            skipped.append(raw[:64])
            continue
        inside = addr.version == 4 and (addr in home if home is not None else addr.is_private
                                        and not (addr.is_loopback or addr.is_link_local))
        if not inside:
            skipped.append(str(addr))
            continue
        net = str(ipaddress.ip_network(f"{addr}/24", strict=False))
        if net not in cidrs:
            cidrs.append(net)
        if vm.get("router") is True and f"{addr}/32" not in excluded:
            excluded.append(f"{addr}/32")
    return {"cidrs": cidrs, "excluded": excluded, "skipped": skipped}


# A blueprint ID as Ludus writes it: a name, or `<source>/<name>`. It goes into a URL path, so the
# slash is escaped there and nothing else is let through.
BLUEPRINT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}(/[A-Za-z0-9][A-Za-z0-9_.-]{0,63})?")
MAX_CONFIG = 256 * 1024   # a range config; GOAD's is 17 KiB
MAX_LOG = 64 * 1024       # one read of the deploy log
SNAPSHOT_RECOVERY_SECONDS = 24 * 60 * 60
SNAPSHOT_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,39}")


VM_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}")
ANSIBLE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,63}(\.[A-Za-z0-9_][A-Za-z0-9_-]{0,63}){0,2}")
ANSIBLE_VERSION = re.compile(r"v?[0-9][A-Za-z0-9.+-]{0,31}")
HOSTNAME = re.compile(r"(?=.{1,253}$)([A-Za-z0-9*]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}")
TAG = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
MAX_TEXT = 256 * 1024


def _vmids(vmids) -> list[int] | None:
    """The Proxmox IDs of the VMs an action is for; None is every VM of the range."""
    if vmids is None:
        return None
    if (not isinstance(vmids, list) or not 0 < len(vmids) <= 128
            or any(type(v) is not int or not 0 < v < 10**9 for v in vmids)):
        raise LabError("VM IDs are a list of the VMs' Proxmox numbers.", 422)
    return list(dict.fromkeys(vmids))


def _words(values, pattern: re.Pattern, what: str, *, limit: int = 64) -> list[str]:
    if not isinstance(values, list) or len(values) > limit or any(
            not isinstance(v, str) or not pattern.fullmatch(v) for v in values):
        raise LabError(f"Invalid {what}.", 422)
    return list(dict.fromkeys(values))


def _partial(data, done_key: str) -> dict:
    """The answer to an action Ludus does VM by VM (or item by item): what was done, and what
    it said of each one that was not. Its reasons are its own text, shown as data."""
    if not isinstance(data, dict):
        raise LabError("Ludus returned an incomplete or invalid result.")
    done = data.get(done_key) if isinstance(data.get(done_key), list) else []
    errors = []
    for row in data.get("errors") or []:
        if isinstance(row, dict):
            who = row.get("vmname") or row.get("item") or row.get("role") or row.get("vmid") or "?"
            why = row.get("error") or row.get("reason") or ""
            errors.append({"what": str(who)[:120], "why": " ".join(str(why).split())[:300]})
    return {"ok": not errors, "done": len(done), "errors": errors}


_RANGE_ID_VAR = re.compile(r"\{\{\s*range_id\s*\}\}")


def _shown(value, range_id: str = "", limit: int = 120) -> str:
    """A name out of a range config, as it is shown: Ludus's `{{ range_id }}` filled in, cut to
    a length, nothing unprintable. A config may come from a blueprint someone else wrote."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return ""
    text = _RANGE_ID_VAR.sub(range_id or "<range>", str(value))
    return "".join(ch for ch in text if ch.isprintable())[:limit]


def _small(value, top: int = 4096) -> int | None:
    return value if type(value) is int and 0 < value < top else None


def _os_of(vm: dict) -> str:
    template = vm.get("template") if isinstance(vm.get("template"), str) else ""
    for key, kind in (("windows", "windows"), ("macOS", "macos"), ("linux", "linux")):
        if vm.get(key) not in (None, False):
            return "kali" if kind == "linux" and "kali" in template.lower() else kind
    low = template.lower()
    return "windows" if "win" in low else "kali" if "kali" in low else "macos" if "macos" in low else "linux"


def _machine(vm: dict, range_id: str, number: int | None, built: dict | None) -> dict:
    vlan, octet = _small(vm.get("vlan"), 256), _small(vm.get("ip_last_octet"), 256)
    template = _shown(vm.get("template"))
    domain = vm.get("domain") if isinstance(vm.get("domain"), dict) else None
    roles = [_shown(r.get("name") if isinstance(r, dict) else r, range_id)
             for r in (vm.get("roles") if isinstance(vm.get("roles"), list) else [])][:40]
    return {
        "name": _shown(vm.get("vm_name"), range_id), "hostname": _shown(vm.get("hostname"), range_id),
        "template": template, "built": built.get(vm.get("template")) if built is not None and template else None,
        "os": _os_of(vm), "vlan": vlan,
        "ip": f"10.{number if number is not None else '?'}.{vlan}.{octet}" if vlan is not None and octet is not None else None,
        "cpus": _small(vm.get("cpus")), "ram_gb": _small(vm.get("ram_gb")), "ram_min_gb": _small(vm.get("ram_min_gb")),
        "domain": {"fqdn": _shown(domain.get("fqdn")), "role": _shown(domain.get("role"), limit=32)} if domain else None,
        "roles": [r for r in roles if r],
    }


def range_layout(data: dict, *, range_id: str = "", number: int | None = None, built: dict | None = None) -> dict:
    """A range config as a picture of the range it would build: the router, each VLAN with its
    VMs, and the rules between VLANs. Read from the config alone, so it can be drawn before
    anything is deployed. Addresses are 10.<range number>.<vlan>.<last octet>; the range number
    is `?` when it is not known. What the config leaves out is left out, not guessed."""
    vlans: dict[int | None, list[dict]] = {}
    for vm in data["ludus"][:256]:
        card = _machine(vm, range_id, number, built)
        vlans.setdefault(card["vlan"], []).append(card)
    router = data.get("router") if isinstance(data.get("router"), dict) else None
    network = data.get("network") if isinstance(data.get("network"), dict) else {}

    def end(rule: dict, side: str) -> str:
        vlan, octet = rule.get(f"vlan_{side}"), _small(rule.get(f"ip_last_octet_{side}"), 256)
        where = f"VLAN {vlan}" if _small(vlan, 256) is not None else _shown(vlan, limit=24) or "?"
        return f"{where} .{octet}" if octet is not None else where
    rules = [{"name": _shown(r.get("name")), "src": end(r, "src"), "dst": end(r, "dst"),
              "protocol": _shown(r.get("protocol"), limit=16) or "all", "ports": _shown(r.get("ports"), limit=32) or "all",
              "action": _shown(r.get("action"), limit=16).upper()}
             for r in (network.get("rules") if isinstance(network.get("rules"), list) else [])[:64] if isinstance(r, dict)]
    return {
        "router": ({"name": _shown(router.get("vm_name"), range_id), "hostname": _shown(router.get("hostname"), range_id),
                    "template": _shown(router.get("template")),
                    "built": built.get(router.get("template")) if built is not None and isinstance(router.get("template"), str) else None,
                    "cpus": _small(router.get("cpus")), "ram_gb": _small(router.get("ram_gb")),
                    "ram_min_gb": _small(router.get("ram_min_gb")),
                    "roles": [n for n in (_shown(r.get("name") if isinstance(r, dict) else r, range_id)
                                          for r in (router.get("roles") if isinstance(router.get("roles"), list) else [])[:40]) if n]}
                   if router else None),
        "vlans": [{"vlan": vlan, "vms": vlans[vlan]} for vlan in sorted(vlans, key=lambda v: (v is None, v or 0))],
        "inter_vlan": _shown(network.get("inter_vlan_default"), limit=16).upper(),
        "external": _shown(network.get("external_default"), limit=16).upper(),
        "rules": rules,
    }


def check_config(text: str, templates: list[dict] | None = None, *, range_id: str = "", number: int | None = None) -> dict:
    """What a range config asks of the Ludus host, read without running it: how many VMs, how
    much memory and how many CPUs, and which templates (with whether each is built, when the
    server's list is given). CORVUS does not judge the config beyond its being one: Ludus
    validates it against its own schema when it is set."""
    if not isinstance(text, str) or not text.strip():
        raise LabError("The range config is empty.", 422)
    if len(text.encode("utf-8", errors="replace")) > MAX_CONFIG:
        raise LabError(f"The range config is over {MAX_CONFIG // 1024} KiB.", 422)
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        raise LabError("The range config is not valid YAML.", 422) from None
    vms = data.get("ludus") if isinstance(data, dict) else None
    if not isinstance(vms, list) or not vms or any(not isinstance(vm, dict) for vm in vms):
        raise LabError("The range config needs a `ludus` list with one entry for each VM.", 422)
    built = {t["name"]: t["built"] for t in templates or []}
    names: list[str] = []
    for vm in vms:
        name = vm.get("template")
        if isinstance(name, str) and name not in names:
            names.append(name)

    def total(key: str) -> int:
        return sum(vm[key] for vm in vms if type(vm.get(key)) is int and 0 < vm[key] < 4096)
    return {"vms": len(vms), "ram_gb": total("ram_gb"), "cpus": total("cpus"),
            "templates": [{"name": name[:120], "built": built.get(name) if templates is not None else None,
                           "known": name in built if templates is not None else None} for name in names],
            "layout": range_layout(data, range_id=range_id, number=number, built=built)}


def _range_row(data: dict) -> dict:
    """What CORVUS shows of a range. The name is the operator's own text on their own server;
    it is shown and never used as a name of anything here."""
    def text(key: str, limit: int) -> str:
        value = data.get(key)
        return value[:limit] if isinstance(value, str) else ""
    range_id = data.get("rangeID")
    return {"range_id": range_id if isinstance(range_id, str) and RANGE_ID.fullmatch(range_id) else "",
            "name": text("name", 120), "state": text("rangeState", 32),
            "number": data.get("rangeNumber") if type(data.get("rangeNumber")) is int else None}


class LudusLab:
    def __init__(self, state_dir: Path, *, engagement_kind: Callable[[], str],
                 transport: httpx.MockTransport | None = None,
                 on_sync: Callable[[str, list[str]], Awaitable[dict[str, Any]]] | None = None,
                 on_switch: Callable[..., Awaitable[dict[str, Any]]] | None = None):
        self.path = Path(state_dir) / "lab.json"
        self.engagement_kind = engagement_kind
        self.on_sync = on_sync
        self.on_switch = on_switch
        # Only follow-ups requested by the operator survive restart, scoped to this connection.
        self.deploys: dict[str, dict] = {}
        self._starting: set[str] = set()
        self._turn: tuple[Any, asyncio.Lock] | None = None
        self._followers: dict[str, asyncio.Task] = {}
        self.poll_s = 15.0
        self._numbers: dict[str, int] = {}  # range ID -> range number, as last read
        self._templates_seen: tuple[float, list[dict]] | None = None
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
        return {**{k: data.get(k, "") for k in ("base_url", "user_id", "cert_sha256", "range_id")},
                "has_api_key": bool(data.get("api_key_sealed"))}

    def _write(self, data: dict) -> None:
        saved = {k: data.get(k, "") for k in (
            "base_url", "user_id", "cert_sha256", "api_key_sealed", "range_id")}
        if data.get("pending_snapshots"):
            saved["pending_snapshots"] = data["pending_snapshots"]
        atomic_write_text(self.path, json.dumps(saved))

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
                if not api_key:
                    sealed = ""
                else:
                    # Fernet produces different ciphertext on every encryption. Re-entering
                    # the same credential must not cancel a pending snapshot.
                    cipher = self._cipher(create=True)
                    unchanged = False
                    if sealed:
                        with contextlib.suppress(InvalidToken):
                            unchanged = hmac.compare_digest(cipher.decrypt(sealed.encode()), api_key.encode())
                    if not unchanged:
                        sealed = cipher.encrypt(api_key.encode()).decode()
            # The selected range is the server's: another server, another selection.
            kept = data.get("range_id", "") if data.get("base_url") == base else ""
            connection = dict(base_url=base, user_id=user_id, cert_sha256=pin, api_key_sealed=sealed)
            changed = any(data.get(k) != v for k, v in connection.items())
            if changed and self._starting:
                raise LabError("Wait for the deploy request to finish before changing connections.", 409)
            # Never transfer a pending snapshot to another server, account or credential.
            self._write({**({} if changed else data), **connection, "range_id": kept})
            if changed:
                for task in self._followers.values():
                    task.cancel()
                self._followers.clear()
                self.deploys.clear()
            self._numbers, self._templates_seen = {}, None  # what was read was read from the old connection
        except (OSError, ValueError, InvalidToken):
            raise LabError("Could not save lab configuration.", 500) from None
        return self.config()

    async def _request(self, method: str, path: str, body: dict | None = None, *, params=None,
                       range_id: str | None = None, ranged: bool = True, upload: dict | None = None) -> dict:
        data = await self._call(method, path, body, params=params, range_id=range_id, ranged=ranged, upload=upload)
        if not isinstance(data, dict) or data.get("errors"):
            raise LabError("Ludus returned an incomplete or invalid result.")
        return data

    def _one_at_a_time(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._turn is None or self._turn[0] is not loop:
            self._turn = (loop, asyncio.Lock())  # a lock belongs to the loop it is used in
        return self._turn[1]

    async def _call(self, method: str, path: str, body: dict | None = None, *, params=None,
                    range_id: str | None = None, ranged: bool = True, upload: dict | None = None):
        """One request to Ludus, as JSON (an object or a list). A request about a range names
        the range: the one given, else the selected one, else none (Ludus then uses the user's
        default range). `ranged=False` is for what belongs to the user and not to a range."""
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
        target = (range_id if range_id is not None else cfg.get("range_id", "")) if ranged else ""
        if target:
            if not RANGE_ID.fullmatch(target):
                raise LabError("Invalid Ludus range ID.", 422)
            query["rangeID"] = target
        try:
            # One request to Ludus at a time. Ludus 2.3.11 answers two reads of a range that
            # arrive together with some of its VMs listed twice; the Lab tab asks for several
            # things at once, and this is where they are put in a line.
            async with self._one_at_a_time(), httpx.AsyncClient(
                    verify=_tls(cfg["cert_sha256"]), transport=self.transport,
                    trust_env=False, follow_redirects=False, timeout=12) as client:
                sent = ({"files": {"file": ("config.yml", upload["file"], "application/x-yaml")},
                         "data": {"force": "true" if upload.get("force") else "false"}}
                        if upload is not None else {"json": body})
                response = await client.request(method, url, headers={"X-API-KEY": key}, params=query, **sent)
            if not response.is_success:
                raise LabError(f"Ludus returned HTTP {response.status_code}{_said(response, key)}.")
            data = response.json() if response.content else {}
            escaped_key = json.dumps(key, ensure_ascii=False)[1:-1]
            if escaped_key in json.dumps(data, ensure_ascii=False):
                raise LabError("Ludus returned an incomplete or invalid result.")
            return data
        except (httpx.HTTPError, OSError, ValueError):
            raise LabError("Cannot read Ludus response. Check connectivity and certificate trust.") from None

    async def get_range(self, range_id: str | None = None) -> dict:
        data = await self._request("GET", "/range", params={"details": "true"}, range_id=range_id)
        # A range that was never deployed has no VM list at all: that is an empty range.
        rows = [] if data.get("VMs") is None else data["VMs"]
        if not isinstance(rows, list) or type(data.get("testingEnabled")) is not bool:
            raise LabError("Invalid Ludus range response.")
        vms, seen = [], set()
        for vm in rows:
            if not isinstance(vm, dict) or not isinstance(vm.get("name"), str):
                raise LabError("Invalid Ludus VM record.")
            # The same VM listed again (see _call) is one VM.
            identity = vm["proxmoxID"] if type(vm.get("proxmoxID")) is int else vm["name"]
            if identity in seen:
                continue
            seen.add(identity)
            # A VM that is off has no address and no OS to report: Ludus then sends the text
            # "null" and "N/A" (seen on 2.3.11). Here that is no value.
            vms.append({**{k: vm.get(k) for k in ("name", "poweredOn", "proxmoxID")},
                        "ip": None if vm.get("ip") in ("null", "N/A", "") else vm.get("ip"),
                        "os": None if vm.get("osVersion") in ("null", "N/A", "") else vm.get("osVersion"),
                        "router": vm.get("isRouter") is True})
        def allowed(key: str) -> list[str]:
            return [v[:253] for v in data.get(key) or [] if isinstance(v, str)][:500] if isinstance(
                data.get(key), list) else []
        return {**self._noted(_range_row(data)), "vms": vms, "testing": data["testingEnabled"],
                "allowed_ips": allowed("allowedIPs"), "allowed_domains": allowed("allowedDomains")}

    def _noted(self, row: dict) -> dict:
        """Remember a range's number: it is what turns a config's VLAN and last octet into addresses."""
        if row["range_id"] and row["number"] is not None:
            self._numbers[row["range_id"]] = row["number"]
        return row

    async def list_ranges(self) -> dict:
        """Every range this user can reach, and which one is selected ("" is the user's default
        range, as Ludus has it). A row whose ID CORVUS cannot use is left out and counted."""
        data = await self._call("GET", "/range/all", ranged=False)
        if data is None or data == {}:
            data = []
        if not isinstance(data, list) or any(not isinstance(row, dict) for row in data):
            raise LabError("Invalid Ludus range list.")
        rows, unusable = [], 0
        for row in data:
            if isinstance(row.get("rangeID"), str) and RANGE_ID.fullmatch(row["rangeID"]):
                rows.append({**self._noted(_range_row(row)), "vm_count": row.get("numberOfVMs") if type(
                    row.get("numberOfVMs")) is int else None, "testing": row.get("testingEnabled") is True,
                    "engagement": lab_engagement_name(row["rangeID"])})
            else:
                unusable += 1
        return {"ranges": rows, "selected": self._read().get("range_id", ""), "unusable": unusable}

    async def _known_range(self, range_id: str) -> dict:
        lab_engagement_name(range_id)  # the ID is one CORVUS can use, before it is sent anywhere
        for row in (await self.list_ranges())["ranges"]:
            if row["range_id"] == range_id:
                return row
        raise LabError("This Ludus user has no such range.", 404)

    async def select_range(self, range_id: str) -> dict:
        """Make a range the one the Lab tab's range, snapshot, testing and power controls act on.
        "" goes back to the user's default range."""
        if range_id:
            await self._known_range(range_id)
        data = self._read()
        if not data:
            raise LabError("Configure the Ludus connection first.", 409)
        try:
            self._write({**data, "range_id": range_id})
        except OSError:
            raise LabError("Could not save lab configuration.", 500) from None
        return self.config()

    async def set_power(self, on: bool, range_id: str | None = None, machines: list[str] | None = None) -> dict:
        """Start or stop the VMs named, or every VM of a range. Stopping loses nothing on disk."""
        names = ["all"] if machines is None else _words(machines, VM_NAME, "VM name")
        if not names:
            raise LabError("Name at least one VM.", 422)
        await self._request("PUT", "/range/poweron" if on else "/range/poweroff", {"machines": names},
                            range_id=range_id)
        return {"ok": True}

    async def switch_to(self, range_id: str, *, power_on: bool = False, operator: str = "operator") -> dict:
        """Make a range the lab in use: its own lab engagement, with the range's networks in
        scope and its WireGuard profile as the way out, made active. The selection is saved
        last, so a switch that failed part-way leaves the Lab tab on the range it was on."""
        if self.on_switch is None:
            raise LabError("Switching labs is unavailable.", 501)
        await self._known_range(range_id)
        if power_on:
            await self.set_power(True, range_id)
        rng = await self.get_range(range_id)
        if rng["range_id"] not in ("", range_id):
            raise LabError("Ludus answered for another range.")
        nets = lab_networks(rng)
        result = await self.on_switch(range_id, await self.get_wireguard(), nets["cidrs"], nets["excluded"], operator)
        await self.select_range(range_id)
        return {**result, "range_id": range_id, "skipped": nets["skipped"], "powered_on": power_on}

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
        # Proxmox lists the running state of every VM as a snapshot named "current". It is not
        # one that can be made or gone back to, so it is not offered.
        return {"snapshots": [{**{k: r.get(k) for k in ("name", "vmid", "vmname")},
                               "description": r["description"][:300] if isinstance(r.get("description"), str) else "",
                               "time": r["snaptime"] if type(r.get("snaptime")) is int else None,
                               "ram": r.get("includesRAM") is True}
                              for r in rows if r["name"] != "current"]}

    async def _snapshot(self, action: str, name: str, vmids=None, *, range_id: str | None = None, **more) -> dict:
        if not isinstance(name, str) or not name.strip() or len(name) > 128 or not name.isprintable():
            raise LabError("Enter a snapshot name of up to 128 printable characters.", 422)
        ids = _vmids(vmids)
        body = {"name": name, **({"vmids": ids} if ids is not None else {}), **more}
        result = _partial(await self._call("POST", "/snapshots/" + action, body, range_id=range_id), "success")
        if result["errors"] and not result["done"]:
            # Nothing was done at all: that is a failure, not a result to read.
            raise LabError("Ludus did not do it: " + "; ".join(
                f'{e["what"]}: {e["why"]}' for e in result["errors"][:5]) + ".")
        return result

    async def create_snapshot(self, name: str, vmids=None, *, description: str = "", include_ram: bool | None = None,
                              range_id: str | None = None) -> dict:
        """Snapshot the VMs given, or every VM of the range. With `include_ram` False the VMs'
        memory is left out: quicker and smaller, and a revert then starts them from cold."""
        if not isinstance(description, str) or len(description) > 300 or not description.isprintable():
            raise LabError("A snapshot description is up to 300 printable characters.", 422)
        more = {**({"description": description} if description else {}),
                **({"includeRAM": include_ram} if include_ram is not None else {})}
        return await self._snapshot("create", name, vmids, range_id=range_id, **more)

    async def revert_snapshot(self, name: str, vmids=None) -> dict:
        return await self._snapshot("rollback", name, vmids)

    async def remove_snapshot(self, name: str, vmids=None) -> dict:
        """Delete a snapshot from the VMs given, or from every VM that has it. The VMs stay as they are."""
        return await self._snapshot("remove", name, vmids)

    async def set_testing(self, enabled: bool) -> dict:
        await self._request("PUT", "/testing/start" if enabled else "/testing/stop")
        return {"ok": True}

    async def testing_access(self, allow: bool, *, domains: list[str] | None = None, ips: list[str] | None = None) -> dict:
        """While testing mode cuts the range off, let these names and addresses through, or stop
        letting them through."""
        names = _words(domains or [], HOSTNAME, "domain name")
        addresses = []
        for raw in ips or []:
            try:
                addresses.append(str(ipaddress.ip_address(raw)) if isinstance(raw, str) else None)
            except ValueError:
                addresses.append(None)
        if None in addresses or len(addresses) > 64:
            raise LabError("Invalid IP address.", 422)
        if not names and not addresses:
            raise LabError("Give at least one domain name or IP address.", 422)
        body = {"domains": names, "ips": list(dict.fromkeys(addresses))}
        return _partial(await self._call("POST", "/testing/allow" if allow else "/testing/deny", body),
                        "allowed" if allow else "denied")

    async def get_wireguard(self) -> str:
        data = await self._request("GET", "/user/wireguard", ranged=False)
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
        nets = lab_networks(rng)
        return await self.on_sync(wg, nets["cidrs"])


    # ------------------------------------------------------------------ building a range

    def _selected(self) -> str:
        """The range a build acts on. Building, deploying and destroying name their range: they
        are never left to whichever range Ludus takes as the user's default."""
        range_id = self._read().get("range_id", "")
        if not range_id:
            raise LabError("Select a range first (Labs, above): a build always names its range.", 409)
        return range_id

    async def list_templates(self) -> list[dict]:
        data = await self._call("GET", "/templates", ranged=False)
        if not isinstance(data, list) or any(not isinstance(t, dict) or not isinstance(t.get("name"), str) for t in data):
            raise LabError("Invalid Ludus template list.")
        return [{"name": t["name"][:120], "built": t.get("built") is True,
                 "status": t["status"][:32] if isinstance(t.get("status"), str) else ""} for t in data]

    async def list_blueprints(self) -> list[dict]:
        data = await self._call("GET", "/blueprints", ranged=False)
        if data is None:
            data = []
        if not isinstance(data, list) or any(not isinstance(b, dict) for b in data):
            raise LabError("Invalid Ludus blueprint list.")
        return [{"id": b["blueprintID"], "name": b["name"][:120] if isinstance(b.get("name"), str) else "",
                 "description": b["description"][:300] if isinstance(b.get("description"), str) else ""}
                for b in data if isinstance(b.get("blueprintID"), str) and BLUEPRINT_ID.fullmatch(b["blueprintID"])]

    async def _config_of(self, path: str, **kwargs) -> str:
        text = (await self._request("GET", path, **kwargs)).get("result")
        if not isinstance(text, str) or len(text.encode("utf-8", errors="replace")) > MAX_CONFIG:
            raise LabError("Invalid Ludus range config.")
        return text

    async def get_build(self) -> dict:
        """What the Build panel shows for the selected range: its config as Ludus holds it, what
        that config asks for, the server's templates and blueprints, and the deploy in progress."""
        range_id = self._selected()
        templates = await self.list_templates()
        config = await self._config_of("/range/config", range_id=range_id)
        try:
            asks = check_config(config, templates, **self._drawn_for())
        except LabError:
            asks = None  # shown as it is; the operator edits it
        tags = (await self._request("GET", "/range/tags", range_id=range_id)).get("tags")
        return {"range_id": range_id, "config": config, "check": asks, "templates": templates,
                "blueprints": await self.list_blueprints(), "deploy": self.deploys.get(range_id),
                "tags": sorted(t for t in tags if isinstance(t, str) and TAG.fullmatch(t)) if isinstance(tags, list) else []}

    async def get_source(self, source: str) -> dict:
        """A config to start from: Ludus's own example, or a blueprint on the server (with the
        roles it needs and whether each is installed). Nothing is set by reading one."""
        templates = await self.list_templates()
        roles: list[dict] = []
        if source == "example":
            config = await self._config_of("/range/config/example", ranged=False)
        elif isinstance(source, str) and BLUEPRINT_ID.fullmatch(source):
            path = "/blueprints/" + quote(source, safe="")
            config = await self._config_of(path + "/config", ranged=False)
            info = await self._request("GET", path, ranged=False)
            roles = [{"name": r["name"][:120], "installed": r.get("installed") is True}
                     for r in info.get("roleStatus") or [] if isinstance(r, dict) and isinstance(r.get("name"), str)]
        else:
            raise LabError("Unknown config source.", 422)
        return {"source": source, "config": config, "check": check_config(config, templates, **self._drawn_for()),
                "roles": roles}

    def _drawn_for(self) -> dict:
        """The range a config is drawn for: the selected one, with its number when it has been read."""
        range_id = self._read().get("range_id") or ""
        return {"range_id": range_id, "number": self._numbers.get(range_id)}

    async def check(self, config: str) -> dict:
        """What a config asks for and the range it would build, read without setting anything.
        Asked for while the operator types, so the server's template list is reused for half a
        minute; saving a config always reads it again."""
        seen = self._templates_seen
        if seen is None or time.monotonic() - seen[0] > 30:
            seen = self._templates_seen = (time.monotonic(), await self.list_templates())
        return check_config(config, seen[1], **self._drawn_for())

    async def set_config(self, config: str, *, force: bool = False) -> dict:
        """Give the selected range a new config. Nothing is built by this; the next deploy uses
        it. Refused while a template it names is not built: that deploy could only fail."""
        range_id = self._selected()
        asks = check_config(config, await self.list_templates(), **self._drawn_for())
        missing = [t["name"] for t in asks["templates"] if not t["built"]]
        if missing:
            raise LabError("Not set: the config uses a template that is not built on this Ludus server: "
                           + ", ".join(missing) + ".", 409)
        await self._request("PUT", "/range/config", range_id=range_id,
                            upload={"file": config.encode("utf-8"), "force": force})
        return {"ok": True, "range_id": range_id, "check": asks,
                "sha256": hashlib.sha256(config.encode("utf-8")).hexdigest()}

    def _checkpoint(self, record: dict, *, seen_running: bool = False) -> None:
        """Persist only the fields needed for recovery. Never store server errors or logs."""
        data = self._read()
        pending = data.setdefault("pending_snapshots", {})
        if not isinstance(pending, dict):
            raise LabError("Cannot read saved snapshot requests.", 500)
        rid = record["range_id"]
        if record["snapshot_state"] in ("waiting", "taking"):
            pending[rid] = {key: record[key] for key in ("snapshot", "snapshot_state", "started", "partial")}
            pending[rid]["seen_running"] = seen_running
        elif rid in pending:
            del pending[rid]
        else:
            return
        self._write(data)

    def resume_snapshots(self) -> None:
        """Resume polling accepted deploys. Never resend a deploy or an in-flight snapshot."""
        try:
            data = self._read()
        except LabError:
            return  # The Lab tab reports unreadable configuration. Core can still start.
        pending = data.get("pending_snapshots")
        if not data.get("api_key_sealed") or not isinstance(pending, dict):
            return
        for rid, item in pending.items():
            if (rid in self.deploys or not RANGE_ID.fullmatch(rid) or not isinstance(item, dict)
                    or not isinstance(item.get("snapshot"), str) or not SNAPSHOT_NAME.fullmatch(item["snapshot"])
                    or type(item.get("started")) not in (float, int) or type(item.get("partial")) is not bool
                    or type(item.get("seen_running")) is not bool):
                continue
            record = self.deploys[rid] = {
                "range_id": rid, "started": item["started"], "partial": item["partial"], "state": "DEPLOYING",
                "ended": None, "snapshot": item["snapshot"], "snapshot_state": "waiting", "error": "",
            }
            now = time.time()
            if item.get("snapshot_state") != "waiting" or not now - SNAPSHOT_RECOVERY_SECONDS <= item["started"] <= now:
                record.update(state="UNKNOWN", ended=time.time(), snapshot_state="unknown",
                              error="Check the range snapshots before retrying. No request was replayed.")
                continue
            self._followers[rid] = asyncio.create_task(
                self._follow(rid, seen_running=item["seen_running"], resumed=True))

    async def stop_followers(self) -> None:
        tasks = list(self._followers.values())
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def deploy(self, *, snapshot: str = "", tags: list[str] | None = None, only_roles: list[str] | None = None,
                     limit: list[str] | None = None) -> dict:
        """Start a deploy of the selected range from its config, and follow it. With a snapshot
        name, a snapshot of that name is made once the deploy has ended in SUCCESS. `tags` runs
        only those steps of the deploy, `only_roles` only those roles, `limit` only those VMs."""
        range_id = self._selected()
        options = {"tags": ",".join(_words(tags or [], TAG, "deploy tag")),
                   "only_roles": _words(only_roles or [], ANSIBLE_NAME, "role name"),
                   "limit": ",".join(_words(limit or [], VM_NAME, "VM name"))}
        if snapshot and not SNAPSHOT_NAME.fullmatch(snapshot):
            raise LabError("A snapshot name is a letter followed by letters, digits, '-' or '_' (40 at most).", 422)
        follower = self._followers.get(range_id)
        if range_id in self._starting or (follower is not None and not follower.done()):
            raise LabError(f"A deploy of {range_id} started here is still being followed.", 409)
        self._starting.add(range_id)
        try:
            await self._request("POST", "/range/deploy", {**options, "force": False, "verbose": False}, range_id=range_id)
        finally:
            self._starting.discard(range_id)
        self.deploys[range_id] = {"range_id": range_id, "started": time.time(), "state": "DEPLOYING",
                                  "partial": bool(options["tags"] or options["only_roles"] or options["limit"]),
                                  "ended": None, "snapshot": snapshot, "snapshot_state": "waiting" if snapshot else "",
                                  "error": ""}
        try:
            self._checkpoint(self.deploys[range_id])
        except (LabError, OSError):
            self.deploys[range_id].update(snapshot_state="not taken",
                                         error="Deploy started but the snapshot request could not be saved.")
        self._followers[range_id] = asyncio.create_task(self._follow(range_id))
        return dict(self.deploys[range_id])

    async def _follow(self, range_id: str, *, seen_running: bool = False, resumed: bool = False) -> None:
        """Wait for a deploy to end, then take the snapshot that was asked
        for. Ludus is asked every `poll_s` seconds; a read that fails is tried again, and after
        twenty in a row the follow-up is given up and says so."""
        record = self.deploys[range_id]
        failures = 0
        try:
            while True:
                await asyncio.sleep(self.poll_s)
                try:
                    current = await self.get_range(range_id)
                    if current["range_id"] != range_id:
                        raise LabError("Ludus returned a different range.")
                    state = current["state"]
                    failures = 0
                except LabError as exc:
                    failures += 1
                    if failures >= 20:
                        record.update(state="UNKNOWN", ended=time.time(), error=f"Lost sight of the deploy: {exc}",
                                      snapshot_state="not taken" if record["snapshot"] else "")
                        return
                    continue
                if state == "DESTROYING":
                    record.update(state=state, ended=time.time(), snapshot_state="not taken" if record["snapshot"] else "")
                    return
                running = state == "DEPLOYING"
                if running and not seen_running:
                    seen_running = True
                    self._checkpoint(record, seen_running=True)
                # Just after the request Ludus may still show the state of the deploy before this
                # one; that is not this deploy's end. Two minutes is long enough for it to turn.
                if running or (not seen_running and time.time() - record["started"] < 120):
                    record["state"] = "DEPLOYING"
                    continue
                record.update(state=state, ended=time.time())
                break
            if record["snapshot_state"] != "waiting":
                return
            if record["state"] != "SUCCESS":
                record["snapshot_state"] = "not taken"
                return
            if resumed and not seen_running:
                record.update(snapshot_state="not taken", error="Could not confirm which deploy succeeded after restart.")
                return
            record["snapshot_state"] = "taking"
            # Commit the intent before the request. A crash after this point has an
            # ambiguous outcome, so recovery must leave the decision to the operator.
            self._checkpoint(record, seen_running=True)
            try:
                made = await self.create_snapshot(record["snapshot"], range_id=range_id)
                if made["errors"]:
                    raise LabError("; ".join(f'{e["what"]}: {e["why"]}' for e in made["errors"][:5]))
                record["snapshot_state"] = "taken"
            except LabError as exc:
                record.update(snapshot_state="failed", error=f"The snapshot was not made: {exc}")
        except (LabError, OSError):
            record.update(snapshot_state="not taken", error="Could not save snapshot progress.")
        finally:
            if (record["snapshot"] and self.deploys.get(range_id) is record
                    and record["snapshot_state"] not in ("waiting", "taking")):
                try:
                    self._checkpoint(record)
                except (LabError, OSError):
                    record["error"] += " Could not clear the saved snapshot request."

    async def deploy_status(self, cursor: int = 0) -> dict:
        """The state of the selected range, the deploy this process is following, and the deploy
        log from `cursor` on (the caller passes back the cursor it was given)."""
        range_id = self._selected()
        rng = await self.get_range(range_id)
        log, after = "", cursor
        try:
            data = await self._request("GET", "/range/logs", params={"cursor": str(max(0, int(cursor)))},
                                       range_id=range_id)
            if isinstance(data.get("result"), str) and type(data.get("cursor")) is int:
                log, after = data["result"][-MAX_LOG:], data["cursor"]
        except LabError:
            pass  # a range that was never deployed has no log yet: Ludus answers that with an error
        return {"range_id": range_id, "state": rng["state"], "vms": len(rng["vms"]),
                "deploy": self.deploys.get(range_id), "log": log, "cursor": after}

    async def abort_deploy(self) -> dict:
        range_id = self._selected()
        await self._request("POST", "/range/abort", range_id=range_id)
        return {"ok": True, "range_id": range_id}

    async def destroy_vms(self, confirm: str) -> dict:
        """Destroy every VM of the selected range. The range and its config stay; what was on
        the VMs, and their snapshots, is gone. The caller repeats the range ID."""
        range_id = self._selected()
        if confirm != range_id:
            raise LabError("Not destroyed: the range ID given does not match the selected range.", 409)
        follower = self._followers.get(range_id)
        if follower is not None and not follower.done():
            raise LabError(f"Not destroyed: a deploy of {range_id} is still being followed. Abort it first.", 409)
        await self._request("DELETE", f"/range/{range_id}/vms", range_id=range_id)
        return {"ok": True, "range_id": range_id}

    async def destroy_vm(self, vmid: int, confirm: str) -> dict:
        """Destroy one VM of the selected range. The caller repeats the VM's name; a VM of
        another range is never reached from here."""
        range_id = self._selected()
        mine = {vm["proxmoxID"]: vm["name"] for vm in (await self.get_range(range_id))["vms"]}
        if type(vmid) is not int or vmid not in mine:
            raise LabError(f"Not destroyed: range {range_id} has no such VM.", 404)
        if confirm != mine[vmid]:
            raise LabError("Not destroyed: the name given is not that VM's name.", 409)
        await self._request("DELETE", f"/vm/{vmid}", range_id=range_id)
        return {"ok": True, "range_id": range_id, "vm": mine[vmid]}

    async def export(self, kind: str) -> dict:
        """The range as text for other tools: an /etc/hosts block, or an Ansible inventory (which
        holds the lab VMs' logins)."""
        paths = {"hosts": "/range/etchosts", "inventory": "/range/ansibleinventory"}
        if kind not in paths:
            raise LabError("Unknown export.", 422)
        text = (await self._request("GET", paths[kind], range_id=self._selected())).get("result")
        if not isinstance(text, str):
            raise LabError("Invalid Ludus export.")
        return {"kind": kind, "text": text[:MAX_TEXT]}

    async def log_history(self) -> list[dict]:
        data = await self._call("GET", "/range/logs/history", range_id=self._selected())
        if data is None:
            data = []
        if not isinstance(data, list):
            raise LabError("Invalid Ludus log history.")
        return [{"id": row["id"], "status": row["status"][:32] if isinstance(row.get("status"), str) else "",
                 "start": row["start"][:40] if isinstance(row.get("start"), str) else "",
                 "end": row["end"][:40] if isinstance(row.get("end"), str) else ""}
                for row in data if isinstance(row, dict) and isinstance(row.get("id"), str)
                and re.fullmatch(r"[A-Za-z0-9]{1,40}", row["id"])][:200]

    async def log_entry(self, entry: str) -> dict:
        if not isinstance(entry, str) or not re.fullmatch(r"[A-Za-z0-9]{1,40}", entry):
            raise LabError("Unknown log.", 422)
        data = await self._request("GET", f"/range/logs/history/{entry}", range_id=self._selected())
        text = data.get("result")
        return {"id": entry, "log": text[-MAX_TEXT:] if isinstance(text, str) else ""}

    # ------------------------------------------------------------------ blueprints, ranges

    async def save_blueprint(self, blueprint_id: str, name: str, description: str = "") -> dict:
        """Keep the selected range's config on the server as a blueprint, to apply to a range later."""
        range_id = self._selected()
        if not isinstance(blueprint_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", blueprint_id):
            raise LabError("A blueprint ID is lower-case letters, digits, '-' and '_'.", 422)
        for text, limit in ((name, 120), (description, 300)):
            if not isinstance(text, str) or len(text) > limit or not text.isprintable():
                raise LabError("A blueprint's name and description are short printable text.", 422)
        if not name.strip():
            raise LabError("Give the blueprint a name.", 422)
        await self._request("POST", "/blueprints/from-range", {"blueprintID": blueprint_id, "name": name,
                                                               "description": description, "rangeID": range_id},
                            ranged=False)
        return {"ok": True, "range_id": range_id, "blueprint": blueprint_id}

    async def create_range(self, range_id: str, name: str, description: str = "") -> dict:
        """Create an empty range for this user. It gets Ludus's example config; set its own
        before deploying."""
        lab_engagement_name(range_id)
        for text, limit in ((name, 120), (description, 300)):
            if not isinstance(text, str) or len(text) > limit or not text.isprintable():
                raise LabError("A range's name and description are short printable text.", 422)
        if not name.strip():
            raise LabError("Give the range a name.", 422)
        if any(row["range_id"].lower() == range_id.lower() for row in (await self.list_ranges())["ranges"]):
            raise LabError(f"A range {range_id} exists already.", 409)
        await self._request("POST", "/ranges/create", {"name": name, "rangeID": range_id,
                                                       **({"description": description} if description else {})},
                            ranged=False)
        return {"ok": True, "range_id": range_id}

    async def delete_range(self, range_id: str, confirm: str) -> dict:
        """Delete a range that has no VMs left. One that still has VMs is refused: destroy them
        first, as its own step."""
        row = await self._known_range(range_id)
        if confirm != range_id:
            raise LabError("Not deleted: the range ID given does not match.", 409)
        if (await self.get_range(range_id))["vms"] or row["vm_count"]:
            raise LabError(f"Not deleted: range {range_id} still has VMs. Destroy them first.", 409)
        follower = self._followers.get(range_id)
        if follower is not None and not follower.done():
            raise LabError(f"Not deleted: a deploy of {range_id} is still being followed.", 409)
        await self._request("DELETE", "/range", range_id=range_id)
        self.deploys.pop(range_id, None)
        if self._read().get("range_id") == range_id:
            await self.select_range("")
        return {"ok": True, "range_id": range_id}

    # ------------------------------------------------------------------ templates and roles of the server

    async def build_templates(self, names: list[str]) -> dict:
        """Build templates on the Ludus server, one at a time. A build downloads an installer
        and can take an hour for each template."""
        wanted = _words(names, re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}"), "template name", limit=16)
        known = {t["name"]: t for t in await self.list_templates()}
        unknown = [n for n in wanted if n not in known]
        if not wanted or unknown:
            raise LabError("Not started: no such template on this server"
                           + (": " + ", ".join(unknown) if unknown else "") + ".", 404 if unknown else 422)
        await self._request("POST", "/templates", {"templates": wanted, "parallel": 1}, ranged=False)
        self._templates_seen = None
        return {"ok": True, "templates": wanted}

    async def templates_status(self, cursor: int = 0) -> dict:
        """The server's templates, which of them are being built, and the build log from `cursor` on."""
        building = await self._call("GET", "/templates/status", ranged=False)
        log, after = "", cursor
        try:
            data = await self._request("GET", "/templates/logs", params={"cursor": str(max(0, int(cursor)))}, ranged=False)
            if isinstance(data.get("result"), str) and type(data.get("cursor")) is int:
                log, after = data["result"][-MAX_LOG:], data["cursor"]
        except LabError:
            pass  # no build has run yet: there is no log
        return {"templates": await self.list_templates(),
                "building": [row["template"][:120] for row in building or [] if isinstance(row, dict)
                             and isinstance(row.get("template"), str)] if isinstance(building, (list, type(None))) else [],
                "log": log, "cursor": after}

    async def abort_templates(self) -> dict:
        await self._request("POST", "/templates/abort", ranged=False)
        return {"ok": True}

    async def list_ansible(self) -> list[dict]:
        data = await self._call("GET", "/ansible", ranged=False)
        if data is None:
            data = []
        if not isinstance(data, list):
            raise LabError("Invalid Ludus role list.")
        return [{"name": row["name"][:200], "version": row["version"][:40] if isinstance(row.get("version"), str) else "",
                 "type": "collection" if row.get("type") == "collection" else "role", "global": row.get("global") is True}
                for row in data if isinstance(row, dict) and isinstance(row.get("name"), str)]

    async def change_ansible(self, kind: str, name: str, *, install: bool, version: str = "", force: bool = False) -> dict:
        """Install a role or collection from Ansible Galaxy on the Ludus server, or remove one.
        What is installed is run on lab VMs by a deploy that names it: it is code from Galaxy,
        taken by its name, and CORVUS does not read it."""
        if kind not in ("role", "collection"):
            raise LabError("A role or a collection.", 422)
        if not isinstance(name, str) or not ANSIBLE_NAME.fullmatch(name) or "." not in name:
            raise LabError("Give the Galaxy name: namespace.name.", 422)
        if version and (not isinstance(version, str) or not ANSIBLE_VERSION.fullmatch(version)):
            raise LabError("Invalid version.", 422)
        body = {kind: name, "version": version, "force": force, "action": "install" if install else "remove", "global": False}
        await self._request("POST", f"/ansible/{kind}", body, ranged=False)
        return {"ok": True, "kind": kind, "name": name, "installed": install}
