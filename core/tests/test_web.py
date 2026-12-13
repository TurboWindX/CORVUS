"""tools/web.py: the three modes, the allowlists and caps, redirect scope re-validation, secret
scrubbing and the argv-free command display. Hermetic: httpx.MockTransport, no socket."""

from __future__ import annotations

import asyncio
import base64
from urllib.parse import quote

import httpx
import pytest
from pydantic import ValidationError

from turboharness.policy.scope import ActionClass
from turboharness.tools import web

NETS = ["10.0.0.0/24"]
SECRET = "S3cret-Token-42"


def _spec(mode="probe", **kw):
    base = dict(mode=mode, allowed_networks=NETS)
    if mode == "request":
        base["url"] = "http://10.0.0.5/api/me"
    else:
        base["targets"] = ["10.0.0.5"]
        base["ports"] = [80]
    base.update(kw)
    return web.WebSpec(**base)


def _req(mode="probe", **kw):
    base = dict(mode=mode, allowed_networks=NETS)
    if mode == "request":
        base["url"] = "http://10.0.0.5/api/me"
    else:
        base["targets"] = ["10.0.0.5"]
        base["ports"] = [80]
    base.update(kw)
    return web.WebRequest(**base)


def test_the_three_modes_have_the_right_action_class():
    assert _spec("probe").action_class() is ActionClass.active_safe
    assert _spec("map").action_class() is ActionClass.active_safe
    assert _spec("request").action_class() is ActionClass.auth_traverse
    assert _spec("request", method="POST", body="{}").action_class() is ActionClass.intrusive


def test_targets_ports_paths_and_the_method_rules():
    assert _spec(targets=["10.0.0.5:8080"], ports=[80, 443]).targets == ["10.0.0.5:8080"]
    for bad in ({"targets": ["web01.example"]}, {"targets": ["10.0.0.5"] * 33},
                {"ports": [0]}, {"ports": list(range(1, 19))}):
        with pytest.raises(ValidationError):
            _spec(**bad)
    with pytest.raises(ValidationError, match="allowlist"):
        _spec("map", paths=["/admin"])
    assert _spec("map", paths=["/robots.txt"]).paths == ["/robots.txt"]
    with pytest.raises(ValidationError):
        _spec("request", url="http://web01.example/")
    with pytest.raises(ValidationError, match="body"):
        _spec("request", method="POST")
    with pytest.raises(ValidationError, match="read-only"):
        _spec("request", method="GET", body="x")


def test_auth_shapes_and_the_depot_password_rule():
    req = _req("request", auth="bearer", secret=SECRET)
    assert req.action_class() is ActionClass.auth_traverse
    with pytest.raises(ValidationError):
        _req("request", auth="bearer")
    with pytest.raises(ValidationError):
        _req("request", auth="basic", secret=SECRET)              # no username
    with pytest.raises(ValidationError):
        _req("request", auth="cookie", secret=SECRET)             # no cookie name
    with pytest.raises(ValidationError):
        _req("request", auth="none", secret=SECRET)
    with pytest.raises(ValidationError):
        _spec("probe", auth="bearer", credential_id="loot-1")


def test_secret_forms_cover_raw_encoded_and_base64_and_scrub_is_recursive():
    forms = web.secret_forms(SECRET)
    assert SECRET in forms and quote(SECRET, safe="") in forms
    assert base64.b64encode(SECRET.encode()).decode() in forms
    payload = {"a": SECRET, "b": [f"x {quote(SECRET, safe='')} y"], "c": {"d": base64.b64encode(SECRET.encode()).decode()}}
    cleaned = web.scrub(payload, forms)
    assert SECRET not in str(cleaned) and quote(SECRET, safe="") not in str(cleaned)
    assert "********" in str(cleaned)


def test_urls_defaults_and_scheme_inference():
    assert web._urls(_spec(ports=[])) == [("10.0.0.5", "http", 80), ("10.0.0.5", "https", 443)]
    assert web._urls(_spec(targets=["10.0.0.5:8443"])) == [("10.0.0.5", "https", 8443)]
    assert web._urls(_spec(targets=["https://10.0.0.5"])) == [("10.0.0.5", "https", 443)]


def _transport(handler):
    return httpx.MockTransport(handler)


def test_probe_reads_fingerprint_and_auth_schemes():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/"
        return httpx.Response(200, headers={
            "server": "nginx/1.25.3", "x-powered-by": "PHP/8.2.1",
            "www-authenticate": "Negotiate", "strict-transport-security": "max-age=31536000",
            "location": "https://idp.corp.example/sso",
        }, content=b"<html><head><title>Admin Portal</title></head></html>")

    result = asyncio.run(web.inspect(_req(), transport=_transport(handler)))
    row = result["results"][0]
    assert row["status"] == 200 and row["title"] == "Admin Portal"
    assert row["server"] == "nginx/1.25.3" and row["product"] == "nginx" and row["version"] == "1.25.3"
    assert row["auth_schemes"] == ["negotiate"]
    assert row["security_headers"]["strict-transport-security"] == "max-age=31536000"
    assert result["requests"] == 1 and result["blocked_redirects"] == []


def test_an_out_of_scope_redirect_is_refused_and_never_sent():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(302, headers={"location": "http://192.0.2.10/landing"})

    result = asyncio.run(web.inspect(_req("request", url="http://10.0.0.5/login"), transport=_transport(handler)))
    assert seen == ["http://10.0.0.5/login"]
    row = result["results"][0]
    assert row["blocked_redirects"][0]["to"] == "http://192.0.2.10/landing"
    assert "out of scope" in row["blocked_redirects"][0]["why"] or "not in the plan" in row["blocked_redirects"][0]["why"]
    assert result["blocked_redirects"]


def test_a_metadata_redirect_is_refused_even_when_it_is_in_the_network_set():
    def handler(request):
        return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data"})
    req = _req("request", url="http://10.0.0.5/x")
    req.allowed_networks = ["10.0.0.0/24", "169.254.0.0/16"]
    result = asyncio.run(web.inspect(req, transport=_transport(handler)))
    assert "metadata" in result["results"][0]["blocked_redirects"][0]["why"]


def test_an_in_scope_redirect_is_followed_up_to_the_cap():
    def handler(request):
        if request.url.path == "/a":
            return httpx.Response(301, headers={"location": "/b"})
        return httpx.Response(200, content=b"ok")
    result = asyncio.run(web.inspect(_req("request", url="http://10.0.0.5/a"), transport=_transport(handler)))
    row = result["results"][0]
    assert row["url"].endswith("/b") and row["status"] == 200
    assert row["redirects"] == [{"from": "http://10.0.0.5/a", "to": "http://10.0.0.5/b", "status": 301}]


def test_a_body_over_the_cap_is_truncated():
    big = b"x" * (web.MAX_RESPONSE_BYTES + 4096)
    result = asyncio.run(web.inspect(_req("request", url="http://10.0.0.5/big"),
                                     transport=_transport(lambda r: httpx.Response(200, content=big))))
    row = result["results"][0]
    assert row["truncated"] is True and len(row["body_snippet"]) <= 4096


def test_the_injected_secret_is_scrubbed_from_every_field():
    reflected = f"token={SECRET} b64={base64.b64encode(SECRET.encode()).decode()}"

    def handler(request):
        assert request.headers["authorization"] == f"Bearer {SECRET}"
        return httpx.Response(200, headers={"server": f"echo/{SECRET}", "x-echo": SECRET},
                              content=reflected.encode())

    result = asyncio.run(web.inspect(_req("request", auth="bearer", secret=SECRET),
                                    transport=_transport(handler)))
    dumped = str(result)
    assert SECRET not in dumped and base64.b64encode(SECRET.encode()).decode() not in dumped
    assert "********" in dumped


def test_map_fetches_only_the_allowlist_and_reports_rows():
    seen = []

    def handler(request):
        seen.append(request.url.path)
        return httpx.Response(200, content=b"{}", headers={"content-type": "application/json"})

    result = asyncio.run(web.inspect(_req("map", paths=["/robots.txt", "/openapi.json"]),
                                     transport=_transport(handler)))
    assert seen == ["/robots.txt", "/openapi.json"]
    assert [row["path"] for row in result["results"]] == ["/robots.txt", "/openapi.json"]
    assert all(row["status"] == 200 for row in result["results"])


def test_the_request_budget_is_a_hard_cap(monkeypatch):
    monkeypatch.setattr(web, "MAX_REQUESTS", 2)
    result = asyncio.run(web.inspect(_req("map"), transport=_transport(
        lambda request: httpx.Response(200, content=b"ok"))))
    assert result["truncated"] is True and result["requests"] == 2
