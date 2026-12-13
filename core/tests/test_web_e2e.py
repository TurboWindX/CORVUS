"""web inspection end to end: the plan reveal/ingest path (FakeRunner) and a real loopback HTTP
server for the transport itself (redirect refusal, credential injection)."""

from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from turboharness.api import app as _app  # noqa: F401 -- registers acting descriptors
from turboharness.playbooks.acting_web import create_web
from turboharness.tools import web

from conftest import FakeRunner
from test_api import PASSPHRASE, client, sign_in
from test_mission import settle

SECRET = "Web-S3cret-99"


def _h(c):
    return {"X-Operator-Token": c.token}


def _login(c) -> str:
    return c.post("/api/loot", json={"kind": "password", "value": SECRET, "account": "svc_web",
                                     "realm": "corp.example"}, headers=_h(c)).json()["id"]


def _run(c, **kw) -> dict:
    if kw.get("mode") == "request":
        plan = create_web(c.harness.playbooks, requested_by="operator", **kw)
    else:
        plan = create_web(c.harness.playbooks, targets=["10.213.77.10"], requested_by="operator", **kw)
    c.post(f"/api/plans/{plan.id}/approve", headers=_h(c))
    settle(c, plan.id)
    return c.get(f"/api/plans/{plan.id}").json()


def test_a_probe_plan_stores_sanitized_evidence_and_updates_the_host(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    done = _run(c, mode="probe")
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    res = done["steps"][0]["result"]
    assert res["mode"] == "probe" and res["results"][0]["title"] == "Admin Portal"
    raw = Path(c.harness.dir) / "raw" / done["id"]
    assert (raw / "web.json").is_file() and (raw / "web.txt").is_file()
    text = (raw / "web.txt").read_text(encoding="utf-8")
    assert "title='Admin Portal'" in text and "server=nginx/1.25.3" in text
    # evidence_search can quote the sanitized text verbatim
    lines = c.harness.findings.search(done["id"], "web", "Admin Portal")
    assert any("Admin Portal" in line for line in lines)
    # the host now knows the web service
    host = c.harness.store.hosts["10.213.77.10"]
    assert host["ports"]["80/tcp"]["service"] == "http"
    assert host["ports"]["80/tcp"]["product"] == "nginx"
    assert any(src.endswith("/web") for src in host["ports"]["80/tcp"]["sources"])


def test_a_request_plan_reveals_the_depot_password_only_to_the_runner(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    credential = _login(c)
    done = _run(c, mode="request", url="http://10.213.77.10/api/me", auth="bearer",
                credential_id=credential)
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    assert runner.webs[-1].secret == SECRET and runner.webs[-1].auth.value == "bearer"
    assert SECRET not in done["steps"][0]["command"]
    everywhere = ((c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
                  + (c.harness.dir / "state.json").read_text(encoding="utf-8"))
    assert SECRET not in everywhere


def test_the_raw_evidence_names_a_blocked_redirect(settings, runner):
    c = client(settings, runner)
    sign_in(c)

    async def blocked(request):
        return {"mode": request.mode.value, "requests": 1, "truncated": False,
                "blocked_redirects": [{"from": "http://10.213.77.10/", "to": "http://192.0.2.9/",
                                       "why": "redirect blocked: not in the plan's allowed networks"}],
                "results": [{"url": "http://10.213.77.10/", "address": "10.213.77.10", "port": 80,
                             "scheme": "http", "status": 302, "title": None, "server": "",
                             "powered_by": "", "product": "", "version": "", "auth_schemes": [],
                             "sso_redirect": "http://192.0.2.9/", "security_headers": {}, "tls": None,
                             "redirects": [], "blocked_redirects": [{"from": "http://10.213.77.10/",
                             "to": "http://192.0.2.9/", "why": "redirect blocked: not in the plan's allowed networks"}],
                             "truncated": False, "error": None}]}

    runner.run_web = blocked
    done = _run(c, mode="probe")
    text = (Path(c.harness.dir) / "raw" / done["id"] / "web.txt").read_text(encoding="utf-8")
    assert "redirect_blocked_out_of_scope http://192.0.2.9/" in text
    assert c.harness.findings.search(done["id"], "web", "redirect_blocked_out_of_scope")


# -- the transport against a real loopback server -------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    seen: list[dict] = []

    def do_GET(self):
        self.seen.append({"path": self.path, "authorization": self.headers.get("authorization", "")})
        if self.path == "/go":
            self.send_response(302)
            self.send_header("location", "http://192.0.2.9/outside")
            self.end_headers()
            return
        body = b"<html><title>Loopback</title><body>ok</body></html>"
        self.send_response(200)
        self.send_header("server", "lab/1.0")
        self.send_header("www-authenticate", "NTLM")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture()
def loopback():
    _Handler.seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        thread.join(timeout=2)


def test_the_real_transport_reads_a_loopback_page_and_injects_bearer(loopback):
    port = loopback
    req = web.WebRequest(mode="request", url=f"http://127.0.0.1:{port}/", auth="bearer",
                         secret=SECRET, allowed_networks=["127.0.0.1/32"])
    result = __import__("asyncio").run(web.inspect(req))
    row = result["results"][0]
    assert row["status"] == 200 and row["title"] == "Loopback" and row["auth_schemes"] == ["ntlm"]
    assert _Handler.seen[-1]["authorization"] == f"Bearer {SECRET}"
    assert SECRET not in str(result)


def test_a_real_out_of_scope_redirect_never_reaches_the_target(loopback):
    port = loopback
    req = web.WebRequest(mode="request", url=f"http://127.0.0.1:{port}/go",
                         allowed_networks=["127.0.0.1/32"])
    result = __import__("asyncio").run(web.inspect(req))
    row = result["results"][0]
    assert row["blocked_redirects"] and "192.0.2.9" in row["blocked_redirects"][0]["to"]
    assert [entry["path"] for entry in _Handler.seen] == ["/go"]
