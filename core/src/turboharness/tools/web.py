"""Typed, pure-Python HTTP/API inspection: probe, map, request (no shell, no tool binary).

Three modes, one allowlist model:
  probe    active_safe: GET explicit (or default) HTTP/HTTPS endpoints; record status, title, TLS
           certificate subject/SANs/expiry, Server / X-Powered-By / security headers,
           WWW-Authenticate schemes (Negotiate, NTLM, Basic, Bearer), redirect targets (SSO), and
           product/version strings. No path discovery.
  map      active_safe: bounded read-only GET/HEAD/OPTIONS on the built-in allowlisted paths
           (robots.txt, sitemap.xml, OpenID configuration, OpenAPI/Swagger, GraphQL ...). A path
           that is not on the allowlist is refused, not fetched.
  request  auth_traverse for GET/HEAD/OPTIONS, intrusive for a state-changing method: one endpoint,
           optional depot credential injected as Bearer, Cookie, Basic or an arbitrary header.

INVARIANTS (enforced here, and again by the runner's egress lock):
  * redirects are NOT followed by the HTTP client. Every Location is resolved and re-validated
    against the plan's allowed networks (literal address, or every DNS answer) and a metadata
    hard-deny; out-of-scope hops are refused and reported as redirect_blocked_out_of_scope.
  * hard caps: 32 targets, 512 KiB per response, 250 requests per plan, 10 s per request.
  * every Depot secret form (raw, percent-encoded, base64, URL-encoded header) is scrubbed from
    everything this module returns to the core before it leaves the runner.
"""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import re
import socket
import ssl
from enum import Enum
from urllib.parse import quote, urljoin, urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..policy.scope import ActionClass

MAX_TARGETS = 32
MAX_PATHS = 24
MAX_REQUESTS = 250
MAX_RESPONSE_BYTES = 512 * 1024
MAX_REDIRECTS = 5
MAX_HEADERS = 100
MAX_HEADER_BYTES = 16 * 1024
MAX_BODY_BYTES = 64 * 1024
DEFAULT_PORTS = (80, 443)
MAX_PORTS = 16
TIMEOUT_S = 10
_SAFE_ARG = re.compile(r"^[A-Za-z0-9_.,:/@?=&%+-]+$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_HOST_LABEL = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$")
_HEADER_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")
_TITLE = re.compile(r"<title[^>]*>(?P<title>.*?)</title>", re.I | re.S)
_PRODUCT = re.compile(r"(?P<product>[A-Za-z][A-Za-z0-9._-]{1,40})/(?P<version>[0-9][A-Za-z0-9._-]{0,20})")
_META_GENERATOR = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\'](?P<value>[^"\']+)', re.I)
# Metadata endpoints that are never a legitimate redirect target, whatever a scope says.
_METADATA = tuple(ipaddress.ip_network(net) for net in ("169.254.169.254/32", "169.254.170.2/32",
                                                         "fd00:ec2::254/128"))
SECURITY_HEADERS = ("strict-transport-security", "content-security-policy", "x-frame-options",
                    "x-content-type-options", "referrer-policy", "permissions-policy",
                    "cross-origin-opener-policy", "cross-origin-embedder-policy", "cross-origin-resource-policy")
# The only paths map may ask for. A user path outside this set is refused.
MAP_PATHS = ("/robots.txt", "/sitemap.xml", "/.well-known/openid-configuration", "/openapi.json",
             "/swagger.json", "/swagger/v1/swagger.json", "/v3/api-docs", "/api-docs", "/graphql",
             "/.well-known/security.txt", "/favicon.ico", "/health", "/healthz", "/metrics")
_METHODS = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")
_SAFE_METHODS = ("GET", "HEAD", "OPTIONS")


class Mode(str, Enum):
    probe = "probe"
    map = "map"
    request = "request"


class AuthKind(str, Enum):
    none = "none"
    bearer = "bearer"
    cookie = "cookie"
    basic = "basic"
    header = "header"


def target_parts(value: str) -> tuple[str, int | None, str]:
    """`host`, `host:port` or `http(s)://host[:port]/...` -> (host, port or None, scheme hint)."""
    raw = str(value).strip()
    if "://" in raw:
        parts = urlsplit(raw)
        if parts.scheme not in ("http", "https"):
            raise ValueError("a target is http:// or https://, or host[:port]")
        if parts.username or parts.password:
            raise ValueError("a target URL carries no credentials")
        host, port = parts.hostname or "", parts.port
        scheme = parts.scheme
    else:
        if any(ch in raw for ch in "/?#"):
            raise ValueError("a target is host[:port] or an http(s) URL")
        host, _, port_text = raw.rpartition(":")
        if not host:
            host, port_text = port_text, ""
        port = int(port_text) if port_text else None
        scheme = ""
    if not host:
        raise ValueError("a target needs a host")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not all(_HOST_LABEL.match(label) for label in host.rstrip(".").split(".")):
            raise ValueError(f"not a host: {value!r}") from None
    if port is not None and not 1 <= int(port) <= 65535:
        raise ValueError("a target port is 1..65535")
    return host, port, scheme


class WebSpec(BaseModel):
    """The persistable request: everything but the injected Depot secret. `allowed_networks` is the
    plan's scope-approved address set (what a redirect hop is re-checked against)."""

    model_config = ConfigDict(extra="forbid")

    mode: Mode
    targets: list[str] = Field(default_factory=list, max_length=MAX_TARGETS)
    ports: list[int] = Field(default_factory=list, max_length=MAX_PORTS)
    paths: list[str] = Field(default_factory=list, max_length=MAX_PATHS)
    url: str | None = None
    method: str = "GET"
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    auth: AuthKind = AuthKind.none
    auth_name: str | None = None
    username: str | None = None
    credential_id: str | None = None
    # Domains whose directory holds an account of this (bare) user name. HTTP Basic is often
    # backed by the domain, so the lockout governor counts the login there as well as on the host.
    directory_domains: list[str] = Field(default_factory=list, max_length=16)
    allowed_networks: list[str] = Field(default_factory=list, max_length=256)
    timeout_s: int = Field(default=TIMEOUT_S, ge=1, le=30)

    def model_post_init(self, __context) -> None:
        _check_request_shape(self)

    def action_class(self) -> ActionClass:
        return _action_class(self.mode, self.method)

    def to_request(self, **secret) -> "WebRequest":
        return WebRequest(**{**self.model_dump(mode="json"), **secret})

    def redacted(self) -> dict:
        return self.model_dump(mode="json")


class WebRequest(WebSpec):
    """A runnable inspection. The injected secret fields exist only on this model (revealed at run
    time); they are never written to the plan, and every form of them is scrubbed from the output."""

    secret: str | None = None

    def model_post_init(self, __context) -> None:
        _check_request_shape(self)
        if self.auth is not AuthKind.none and not self.secret:
            raise ValueError("the requested auth needs a Depot secret")
        if self.auth is AuthKind.none and (self.secret or self.credential_id):
            raise ValueError("auth none takes no credential")

    def secret_forms(self) -> set[str]:
        forms = secret_forms(self.secret or "")
        if self.auth is AuthKind.basic and self.username and self.secret:
            raw = f"{self.username}:{self.secret}".encode("utf-8")
            b64 = base64.b64encode(raw).decode("ascii")
            b64u = base64.urlsafe_b64encode(raw).decode("ascii")
            for variant in (b64, b64.rstrip("="), b64u, b64u.rstrip("=")):
                if len(variant) >= 4:
                    forms.add(variant)
        return forms


def _action_class(mode: Mode, method: str) -> ActionClass:
    if mode is Mode.request:
        return (ActionClass.auth_traverse if method.upper() in _SAFE_METHODS
                else ActionClass.intrusive)
    return ActionClass.active_safe


def _check_request_shape(spec) -> None:
    if len(spec.targets) > MAX_TARGETS:
        raise ValueError(f"targets: at most {MAX_TARGETS}")
    if len(spec.ports) > MAX_PORTS or any(not 1 <= int(p) <= 65535 for p in spec.ports):
        raise ValueError(f"ports: at most {MAX_PORTS} ports, each 1..65535")
    if len(spec.paths) > MAX_PATHS:
        raise ValueError(f"paths: at most {MAX_PATHS}")
    if spec.mode is Mode.request:
        if not spec.url:
            raise ValueError("request needs url")
        if spec.method.upper() not in _METHODS:
            raise ValueError(f"method: one of {', '.join(_METHODS)}")
        if spec.method.upper() in _SAFE_METHODS and spec.body:
            raise ValueError(f"{spec.method} is read-only: give no body")
        if spec.method.upper() not in _SAFE_METHODS and not spec.body:
            raise ValueError(f"{spec.method} changes state: give its body")
        if spec.targets:
            raise ValueError("request names one endpoint: give url, not targets")
        if spec.paths:
            raise ValueError("paths are the map mode's")
    elif spec.mode is Mode.map:
        if not spec.targets:
            raise ValueError("map needs targets")
        if spec.url or spec.body or spec.method.upper() != "GET":
            raise ValueError("map is GET-only over targets: no url, body or method")
        bad = [path for path in spec.paths if path not in MAP_PATHS]
        if bad:
            raise ValueError(f"paths not on the read-only allowlist: {', '.join(bad[:4])}")
    else:
        if not spec.targets:
            raise ValueError("probe needs targets")
        if spec.url or spec.paths or spec.body or spec.method.upper() != "GET":
            raise ValueError("probe is GET-only over targets: no url, paths, body or method")
    if spec.auth is not AuthKind.none and spec.mode is not Mode.request:
        raise ValueError("auth and credential_id go with the request mode only")
    if spec.mode is not Mode.request and spec.credential_id:
        raise ValueError("credential_id goes with the request mode only")
    if spec.targets:
        for target in spec.targets:
            host, _port, _scheme = target_parts(target)
            try:
                ipaddress.ip_address(host)
            except ValueError:
                raise ValueError(f"targets are addresses (the runner resolves no name): {target!r}") from None
    if spec.mode is Mode.request and spec.url:
        parts = urlsplit(spec.url)
        if parts.scheme not in ("http", "https") or parts.username or parts.password or not parts.hostname:
            raise ValueError("url is an http(s) URL with no credentials")
        try:
            ipaddress.ip_address(parts.hostname)
        except ValueError:
            raise ValueError("url names an address (the runner resolves no name)") from None
    for name, value in (spec.headers or {}).items():
        if not _HEADER_NAME.match(str(name)) or _CONTROL.search(str(value)):
            raise ValueError(f"header {name!r} is not a plain HTTP header")
    if sum(len(str(k)) + len(str(v)) for k, v in (spec.headers or {}).items()) > MAX_HEADER_BYTES:
        raise ValueError("headers: too large")
    if spec.auth is AuthKind.header and not (spec.auth_name and _HEADER_NAME.match(spec.auth_name)):
        raise ValueError("auth header needs auth_name (a header name)")
    if spec.auth is AuthKind.cookie and not (spec.auth_name and _HEADER_NAME.match(spec.auth_name)):
        raise ValueError("auth cookie needs auth_name (the cookie's name)")
    if spec.auth is AuthKind.basic and not spec.username:
        raise ValueError("auth basic needs username")


def secret_forms(value: str) -> set[str]:
    if not value:
        return set()
    forms = {value, value.strip(), quote(value, safe=""), quote(value, safe="").lower()}
    forms.add(base64.b64encode(value.encode()).decode())
    forms.add(base64.urlsafe_b64encode(value.encode()).decode().rstrip("="))
    import json as _json
    forms.add(_json.dumps(value)[1:-1])   # the escaped form inside a JSON string
    return {form for form in forms if form}


def scrub(value, secrets: set[str]):
    """Every secret form out of every string in a result, recursively."""
    if not secrets:
        return value
    if isinstance(value, str):
        for form in secrets:
            if form:
                value = value.replace(form, "********")
        return value
    if isinstance(value, list):
        return [scrub(item, secrets) for item in value]
    if isinstance(value, dict):
        return {key: scrub(item, secrets) for key, item in value.items()}
    return value


def _urls(spec) -> list[tuple[str, str, int]]:
    out: list[tuple[str, str, int]] = []
    ports = list(spec.ports) or list(DEFAULT_PORTS)
    for target in spec.targets:
        host, port, scheme = target_parts(target)
        if port is not None:
            schemes = [scheme] if scheme else (["https"] if port in (443, 8443) else ["http"])
            out += [(host, s, port) for s in schemes]
        elif scheme:
            out.append((host, scheme, 443 if scheme == "https" else 80))
        else:
            out += [(host, "https" if p in (443, 8443) else "http", p) for p in ports]
    seen, unique = set(), []
    for host, scheme, port in out:
        key = (host.lower(), scheme, port)
        if key not in seen:
            seen.add(key)
            unique.append((host, scheme, port))
    return unique


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.hostname}" + (f":{parts.port}" if parts.port else "")


def _unwrap_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    return address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped else address


def _resolve_allowed_host(host: str, allowed: list[ipaddress._BaseNetwork]) -> tuple[bool, str, str | None]:
    clean = host.split("%", 1)[0]
    try:
        address = _unwrap_ip(ipaddress.ip_address(clean))
    except ValueError:
        try:
            raw_answers = [info[4][0].split("%", 1)[0] for info in socket.getaddrinfo(host, None)]
            answers = [_unwrap_ip(ipaddress.ip_address(raw)) for raw in raw_answers]
        except (OSError, ValueError) as exc:
            return False, f"does not resolve here ({exc.__class__.__name__})", None
        if not answers:
            return False, "does not resolve to an address", None
        addresses = list(dict.fromkeys(answers))
    else:
        addresses = [address]
    if any(addr.version == net.version and addr in net for addr in addresses for net in _METADATA):
        return False, "a cloud metadata endpoint", None
    if not allowed:
        return False, "the plan allowed no networks for a hop", None
    if not all(any(addr.version == net.version and addr in net for net in allowed) for addr in addresses):
        return False, "not in the plan's allowed networks", None
    return True, "", str(addresses[0])


def _allowed_host(host: str, allowed: list[ipaddress._BaseNetwork]) -> tuple[bool, str]:
    ok, why, _ = _resolve_allowed_host(host, allowed)
    return ok, why


async def _tls_info(host: str, port: int, timeout: float) -> dict | None:
    def fetch() -> dict | None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=timeout) as raw:
                with context.wrap_socket(raw, server_hostname=host) as tls:
                    der = tls.getpeercert(binary_form=True)
            if not der:
                return None
            from cryptography import x509
            cert = x509.load_der_x509_certificate(der)
            subject = cert.subject.rfc4514_string()
            issuer = cert.issuer.rfc4514_string()
            try:
                san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                names = [str(name.value) for name in san.get_values_for_type(x509.DNSName)]
                names += [str(name) for name in san.get_values_for_type(x509.IPAddress)]
            except x509.ExtensionNotFound:
                names = []
            return {"subject": subject, "issuer": issuer, "sans": names[:64],
                    "not_after": cert.not_valid_after_utc.isoformat(), "not_before": cert.not_valid_before_utc.isoformat()}
        except Exception:  # noqa: BLE001 -- TLS details are best effort; the HTTP result stands
            return None
    return await asyncio.to_thread(fetch)


async def _read_body(response: httpx.Response, cap: int) -> tuple[bytes, bool]:
    held = bytearray()
    async for chunk in response.aiter_bytes():
        held.extend(chunk)
        if len(held) >= cap:
            return bytes(held[:cap]), True
    return bytes(held), False


def _http_meta(headers: httpx.Headers, body: bytes) -> dict:
    text = body.decode("utf-8", errors="replace")[:MAX_RESPONSE_BYTES]
    title = None
    match = _TITLE.search(text)
    if match:
        title = re.sub(r"<[^>]+>", "", match.group("title")).strip()[:300] or None
    server = headers.get("server", "")
    powered = headers.get("x-powered-by", "")
    version_blob = " ".join(v for v in (server, powered, headers.get("x-aspnet-version", "")) if v)
    gen = _META_GENERATOR.search(text)
    if gen:
        version_blob += " " + gen.group("value")
    product = _PRODUCT.search(version_blob) if version_blob else None
    schemes = []
    for value in headers.get_list("www-authenticate"):
        scheme = value.split(" ")[0].strip().lower()
        if scheme and scheme not in schemes:
            schemes.append(scheme)
    security = {name: headers.get(name) for name in SECURITY_HEADERS if headers.get(name)}
    return {"title": title, "server": server, "powered_by": powered,
            "product": product.group("product") if product else "",
            "version": product.group("version") if product else "",
            "auth_schemes": schemes, "security_headers": security}


def _origin_tuple(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    return scheme, host, port


def _pin_url(url: str, pinned_ip: str | None) -> tuple[str, dict[str, str], dict[str, str]]:
    """Pin a hostname URL to the already-validated IP to prevent DNS-rebinding TOCTOU."""
    if not pinned_ip:
        return url, {}, {}
    parts = urlsplit(url)
    host = parts.hostname or ""
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
        return url, {}, {}
    except ValueError:
        pass
    ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    netloc = f"{ip_host}:{parts.port}" if parts.port else ip_host
    pinned = parts._replace(netloc=netloc).geturl()
    host_hdr = f"{host}:{parts.port}" if parts.port else host
    ext = {"sni_hostname": host} if parts.scheme.lower() == "https" else {}
    return pinned, {"Host": host_hdr}, ext


async def _once(
    client: httpx.AsyncClient,
    url: str,
    spec,
    secrets: set[str],
    *,
    send_auth: bool = True,
    method: str | None = None,
    body: str | None = None,
    pinned_ip: str | None = None,
) -> dict:
    """One request with NO automatic redirect; returns status, capped body, and the raw Location."""
    headers = dict(spec.headers or {})
    if send_auth:
        if spec.auth is AuthKind.bearer:
            headers["Authorization"] = f"Bearer {spec.secret}"
        elif spec.auth is AuthKind.cookie:
            headers["Cookie"] = f"{spec.auth_name}={spec.secret}"
        elif spec.auth is AuthKind.basic:
            token = base64.b64encode(f"{spec.username}:{spec.secret}".encode()).decode()
            headers["Authorization"] = f"Basic {token}"
        elif spec.auth is AuthKind.header:
            headers[spec.auth_name] = spec.secret
    else:
        for key in list(headers):
            kl = key.lower()
            if kl in ("authorization", "cookie") or (spec.auth is AuthKind.header and spec.auth_name and kl == spec.auth_name.lower()):
                headers.pop(key, None)
    req_url, pin_hdrs, ext = _pin_url(url, pinned_ip)
    headers.update(pin_hdrs)
    verb = (method or spec.method).upper()
    payload = spec.body if body is None else body
    req = client.build_request(
        verb,
        req_url,
        headers=headers,
        content=(payload.encode() if payload else None),
        extensions=ext or None,
    )
    async with client.stream(req.method, req.url, headers=req.headers, content=req.content, extensions=req.extensions) as response:
        resp_body, truncated = await _read_body(response, MAX_RESPONSE_BYTES)
        return {"status": response.status_code, "headers": dict(list(response.headers.items())[:MAX_HEADERS]),
                "body": resp_body, "truncated": truncated,
                "location": response.headers.get("location"),
                "meta": _http_meta(response.headers, resp_body)}


def _hop_url(base: str, location: str) -> str | None:
    try:
        resolved = urljoin(base, location)
        parts = urlsplit(resolved)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        return None
    return resolved


def _result_from_once(url: str, once: dict, redirects: list[dict], blocked: list[dict]) -> dict:
    risky = _CONTROL.sub("?", once["meta"].get("title") or "")
    return {"url": url, "status": once["status"], "headers": once["headers"],
            "title": risky or None, "server": once["meta"]["server"],
            "powered_by": once["meta"]["powered_by"], "product": once["meta"]["product"],
            "version": once["meta"]["version"], "auth_schemes": once["meta"]["auth_schemes"],
            "security_headers": once["meta"]["security_headers"],
            "sso_redirect": once["location"], "redirects": list(redirects),
            "blocked_redirects": list(blocked),
            "body_snippet": once["body"][:4096].decode("utf-8", errors="replace"),
            "truncated": once["truncated"]}


async def inspect(request: WebRequest, *, transport=None) -> dict:
    """Run one WebRequest. No shell; httpx in this process; every hop is scope-checked."""
    allowed = [ipaddress.ip_network(net) for net in request.allowed_networks]
    secrets = request.secret_forms()
    results: list[dict] = []
    redirects: list[dict] = []
    blocked: list[dict] = []
    requests = 0
    truncated = False

    async with httpx.AsyncClient(follow_redirects=False, verify=False, timeout=request.timeout_s,
                                 transport=transport) as client:
        async def follow(url: str) -> dict:
            nonlocal requests, truncated
            chain: list[dict] = []
            blocked_here: list[dict] = []
            current = url
            initial_origin = _origin_tuple(url)
            send_auth = True
            method = request.method.upper()
            body = request.body
            pinned_ip: str | None = None
            for _hop in range(MAX_REDIRECTS + 1):
                if requests >= MAX_REQUESTS:
                    truncated = True
                    return {"error": f"request budget exhausted ({MAX_REQUESTS})", "url": current,
                            "redirects": chain, "blocked_redirects": blocked_here}
                requests += 1
                try:
                    once = await _once(
                        client, current, request, secrets,
                        send_auth=send_auth, method=method, body=body,
                        pinned_ip=pinned_ip if transport is None else None,
                    )
                except httpx.HTTPError as exc:
                    return {"url": current, "error": f"{type(exc).__name__}: {exc}",
                            "redirects": chain, "blocked_redirects": blocked_here}
                location = once["location"]
                if once["status"] in (301, 302, 303, 307, 308) and location:
                    hop = _hop_url(current, location)
                    if hop is None:
                        blocked_here.append({"from": current, "to": location, "why": "not an http(s) URL"})
                        return _result_from_once(current, once, chain, blocked_here)
                    host = urlsplit(hop).hostname or ""
                    ok, why, next_ip = await asyncio.to_thread(_resolve_allowed_host, host, allowed)
                    if not ok:
                        blocked_here.append({"from": current, "to": hop,
                                             "why": f"redirect blocked: {why}"})
                        return _result_from_once(current, once, chain, blocked_here)
                    hop_origin = _origin_tuple(hop)
                    if hop_origin != initial_origin or (initial_origin[0] == "https" and hop_origin[0] != "https"):
                        send_auth = False
                    if once["status"] == 303 or (once["status"] in (301, 302) and method == "POST"):
                        method = "GET"
                        body = ""
                    chain.append({"from": current, "to": hop, "status": once["status"]})
                    current = hop
                    pinned_ip = next_ip
                    continue
                return _result_from_once(current, once, chain, blocked_here)
            blocked_here.append({"from": current, "to": "", "why": f"more than {MAX_REDIRECTS} redirects"})
            return {"url": current, "error": "too many redirects", "redirects": chain,
                    "blocked_redirects": blocked_here}

        if request.mode is Mode.request:
            one = await follow(request.url)
            if "status" in one:
                one["body_snippet"] = one.get("body_snippet", "")
            results.append(one)
        else:
            for host, scheme, port in _urls(request):
                if scheme == "https":
                    tls = await _tls_info(host, port, request.timeout_s)
                else:
                    tls = None
                origin = f"{scheme}://{host}" + (f":{port}" if (scheme, port) not in (("http", 80), ("https", 443)) else "")
                if request.mode is Mode.map:
                    for path in (request.paths or MAP_PATHS):
                        if requests >= MAX_REQUESTS:
                            truncated = True
                            break
                        row = await follow(origin + path)
                        row.update({"address": host, "port": port, "scheme": scheme, "path": path})
                        results.append(row)
                else:
                    one = await follow(origin + "/")
                    one.update({"address": host, "port": port, "scheme": scheme, "tls": tls})
                    results.append(one)

    payload = {"mode": request.mode.value, "results": results, "requests": requests,
               "truncated": truncated, "redirects": sum(len(r.get("redirects") or []) for r in results),
               "blocked_redirects": [hop for r in results for hop in (r.get("blocked_redirects") or [])]}
    return scrub(payload, secrets)


def render_command(request: WebRequest) -> str:
    """What the operator sees: no secret; no shell is involved."""
    what = request.url if request.mode is Mode.request else ", ".join(request.targets)
    auth = request.auth.value + (f" ({request.auth_name})" if request.auth_name else "")
    return f"web_inspect {request.mode.value} {what} method={request.method.upper()} auth={auth} secret=********"
