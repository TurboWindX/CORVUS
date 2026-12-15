import json
import time

import pytest
from fastapi.testclient import TestClient

from turboharness.api.app import create_app


def client(settings, runner) -> TestClient:
    app = create_app(settings, runner=runner)
    c = TestClient(app, base_url="http://localhost:8787")
    c.harness = app.state.harness
    c.token = ""
    return c


PASSPHRASE = "correct horse battery"


def sign_in(c: TestClient) -> None:
    """First-run setup with the one-time token, then log in."""
    assert c.get("/api/auth").json() == {"setup_required": True, "authenticated": False}
    setup_token = c.harness.auth.setup_token
    assert c.post("/api/setup", json={"setup_token": "x", "passphrase": PASSPHRASE}).status_code == 401
    assert c.post("/api/setup", json={"setup_token": setup_token, "passphrase": PASSPHRASE}).status_code == 200
    assert c.post("/api/setup", json={"setup_token": setup_token, "passphrase": PASSPHRASE}).status_code == 409
    assert c.post("/api/login", json={"passphrase": "wrong wrong wrong"}).status_code == 401
    c.token = c.post("/api/login", json={"passphrase": PASSPHRASE}).json()["token"]
    auth = c.get("/api/auth", headers={"X-Operator-Token": c.token}).json()
    assert auth == {"setup_required": False, "authenticated": True}

    # Mirror GUI reads after login. An explicit header (including an empty one)
    # overrides this. Mutations still require an explicit token in each test.
    def signed_read(request):
        if request.method == "GET" and request.url.path.startswith("/api/"):
            request.headers.setdefault("X-Operator-Token", c.token)

    c.event_hooks["request"].append(signed_read)


def _mcp_headers(c: TestClient) -> dict[str, str]:
    """Use a real test client credential only for requests that expect MCP access."""
    if not hasattr(c, "mcp_token"):
        c.mcp_token = c.harness.mcp_client.issue()
    return {"Authorization": f"Bearer {c.mcp_token}"}


def rpc(c: TestClient, method: str, params: dict | None = None, session: str | None = None, id_: int | None = 1):
    body = {"jsonrpc": "2.0", "method": method, "params": params or {}}
    if id_ is not None:
        body["id"] = id_
    headers = {**_mcp_headers(c), "Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    if session:
        headers["mcp-session-id"] = session
    response = c.post("/mcp", json=body, headers=headers)
    assert response.status_code in (200, 202), response.text
    payload = None
    for line in response.text.splitlines():
        if line.startswith("data:"):
            payload = json.loads(line[5:])
    if payload is None and response.text.strip().startswith("{"):
        payload = response.json()
    return payload, response.headers.get("mcp-session-id")


def mcp_session(c: TestClient) -> str:
    init, session = rpc(
        c,
        "initialize",
        {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}},
    )
    assert init["result"]["serverInfo"]["name"] == "TurboHarness"
    rpc(c, "notifications/initialized", session=session, id_=None)
    return session


def call(c: TestClient, session: str, name: str, arguments: dict) -> dict:
    payload, _ = rpc(c, "tools/call", {"name": name, "arguments": arguments}, session=session, id_=7)
    result = payload["result"]
    assert not result.get("isError"), result
    return result.get("structuredContent") or json.loads(result["content"][0]["text"])


def test_brain_proposes_operator_approves(settings, runner):
    with client(settings, runner) as c:
        sign_in(c)
        session = mcp_session(c)

        tools, _ = rpc(c, "tools/list", session=session, id_=2)
        names = {t["name"] for t in tools["result"]["tools"]}
        assert {"scope_check", "scan_plan", "plan_status", "discovered_hosts", "network_status"} <= names
        # the brain has no way to approve, submit output or touch the kill switch
        banned = ("approve", "reject", "kill", "output", "submit", "confirm", "dismiss", "login", "setup")
        assert not any(w in n for n in names for w in banned)
        assert {"coverage", "evidence_search", "finding_propose", "list_findings"} <= names

        check = call(c, session, "scope_check", {"target": "10.213.77.1"})
        assert check["verdict"] == "deny" and check["tier"] == "excluded"

        plan = call(c, session, "scan_plan", {"targets": ["10.213.77.0/24"], "profile": "fast"})
        assert plan["status"] == "pending_approval"
        assert "approve" in plan["operator_action"]
        pid = plan["plan_id"]

        # no token, wrong token: refused, nothing runs
        assert c.post(f"/api/plans/{pid}/approve").status_code == 401
        assert c.post(f"/api/plans/{pid}/approve", headers={"X-Operator-Token": "nope"}).status_code == 401
        assert runner.requests == []

        ok = c.post(f"/api/plans/{pid}/approve", headers={"X-Operator-Token": c.token})
        assert ok.status_code == 200
        for _ in range(200):
            if c.get(f"/api/plans/{pid}").json()["status"] == "done":
                break
            time.sleep(0.02)
        else:
            raise AssertionError("plan did not finish")
        assert c.post(f"/api/plans/{pid}/approve", headers={"X-Operator-Token": c.token}).status_code == 409

        status = call(c, session, "plan_status", {"plan_id": pid})
        assert [s["status"] for s in status["steps"]] == ["done", "done", "done"]
        hosts = call(c, session, "discovered_hosts", {})
        assert {h["address"] for h in hosts["hosts"]} == {"10.213.77.10", "10.213.77.11", "10.213.77.12"}
        # text that came from targets is fenced with a per-response nonce
        product = next(h for h in hosts["hosts"] if h["address"] == "10.213.77.10")["open_ports"][0]["product"]
        assert product.startswith("<<data:") and "nginx" in product and product.endswith(">>")
        again = call(c, session, "discovered_hosts", {})
        other = next(h for h in again["hosts"] if h["address"] == "10.213.77.10")["open_ports"][0]["product"]
        assert other != product  # new nonce every response
        assert all(isinstance(v, int) for s in status["steps"] for v in s["result"].values())

        # coverage and a finding, proposed by the brain, decided by the operator
        gaps = call(c, session, "coverage", {})["gaps"]
        assert {g["kind"] for g in gaps} == {"ports_partly_scanned"}
        found = call(c, session, "evidence_search", {"plan_id": pid, "step_id": "services", "text": "redis"})
        assert found["lines"] and found["lines"][0].startswith("<<data:")
        refused = call(c, session, "finding_propose", {
            "title": "Invented", "severity": "high", "asset": "10.213.77.11:6379/tcp", "description": "x",
            "evidence": [{"plan_id": pid, "step_id": "services", "quote": "requirepass is not set"}]})
        assert "not found verbatim" in refused["error"]
        filed = call(c, session, "finding_propose", {
            "title": "Redis exposed on the network", "severity": "medium", "asset": "10.213.77.11:6379/tcp",
            "description": "Service reachable from the vantage point.",
            "evidence": [{"plan_id": pid, "step_id": "services", "quote": 'portid="6379"'}]})
        assert filed["status"] == "proposed"
        fid = filed["finding_id"]
        assert c.post(f"/api/findings/{fid}/confirm").status_code == 401
        confirmed = c.post(f"/api/findings/{fid}/confirm", headers={"X-Operator-Token": c.token})
        assert confirmed.json()["status"] == "confirmed" and confirmed.json()["decided_by"] == "operator"
        listed = call(c, session, "list_findings", {})
        listed = listed.get("result", listed) if isinstance(listed, dict) else listed
        assert listed["findings"][0]["finding_id"] == fid and listed["findings"][0]["status"] == "confirmed"
        assert "findings 0 proposed, 1 confirmed" in listed["harness_status"]
        assert c.get("/api/coverage").json()["ranges"][0]["percent"] == 100.0

        graph = c.get("/api/graph").json()
        kinds = [n["kind"] for n in graph["nodes"]]
        assert kinds.count("host") == 3 and kinds.count("service") == 2 and kinds.count("vantage") == 1
        assert kinds.count("finding") == 1

        evidence = c.get("/api/evidence").json()
        assert evidence["intact"] is True


def test_network_overlay_and_kill_switch(settings, runner):
    with client(settings, runner) as c:
        sign_in(c)
        net = c.get("/api/network").json()
        assert net["overlay"]["in_scope_reachable"] == ["10.213.77.0/24"]
        assert net["overlay"]["in_scope_no_route"] == []
        # routed but nobody signed off on it; the control network is hidden
        assert net["overlay"]["reachable_not_in_scope"] == ["192.168.50.0/24"]

        assert c.post("/api/killswitch", json={"engaged": True}).status_code == 401
        auth = {"X-Operator-Token": c.token}
        assert c.post("/api/killswitch", json={"engaged": True}, headers=auth).json() == {"kill_switch": True}
        assert c.get("/api/engagement").json()["kill_switch"] is True
        c.post("/api/killswitch", json={"engaged": False}, headers=auth)
        assert c.get("/api/engagement").json()["kill_switch"] is False


def test_foreign_host_header_rejected(settings, runner):
    app = create_app(settings, runner=runner)
    with TestClient(app, base_url="http://evil.example") as c:
        assert c.get("/api/engagement").status_code == 400


def test_private_reads_require_login_before_any_reconciliation(settings, runner, monkeypatch):
    c = client(settings, runner)
    assert c.get("/api/health").status_code == c.get("/api/auth").status_code == 200
    monkeypatch.setattr(c.harness, "record_murder_views", lambda *_: pytest.fail("unexpected reconciliation"))
    for path in ("engagements", "plans", "loot", "evidence", "budget", "assistant", "assistant/threads",
                 "murder", "directory", "findings", "pivots", "relay/foo", "lab/config"):
        response = c.get("/api/" + path)
        assert response.status_code == 401, path
        assert response.headers["cache-control"] == "no-store"
    sign_in(c)
    assert c.get("/api/engagements").status_code == 200
    assert c.get("/api/engagements", headers={"X-Operator-Token": ""}).status_code == 401


def test_thread_id_is_one_validated_path_segment(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    headers = {"X-Operator-Token": c.token}
    for bad in ("unknown%3Fquery", "not.valid", "x" * 65):
        base = f"/api/assistant/threads/{bad}"
        assert c.get(base + "/events").status_code == 422
        for suffix in ("", "/select", "/delete"):
            assert c.post(base + suffix, headers=headers, json={}).status_code == 422
    assert c.get("/api/assistant/threads/one%2Ftwo/events").status_code == 404


def test_mcp_origin_and_host_rejected_before_token_lookup(settings, runner, monkeypatch):
    c = client(settings, runner)
    monkeypatch.setattr(c.harness.crows, "lookup", lambda *_: pytest.fail("credentials inspected"))
    for key, value, code in (("Host", "foreign.invalid", 400), ("Origin", "https://foreign.invalid", 403)):
        response = c.post("/mcp", headers={key: value, "Authorization": "Bearer synthetic"})
        assert response.status_code == code


def test_no_secret_reaches_disk_or_log(settings, runner, capsys):
    with client(settings, runner) as c:
        sign_in(c)
        c.post("/api/logout", headers={"X-Operator-Token": c.token})
        assert c.get("/api/auth", headers={"X-Operator-Token": c.token}).json()["authenticated"] is False
        everything = "".join(
            p.read_text(encoding="utf-8", errors="ignore") for p in settings.data_dir.rglob("*") if p.is_file()
        )
        assert PASSPHRASE not in everything and c.token not in everything
        assert c.get("/api/evidence").status_code == 401
        kinds = [r["kind"] for r in c.harness.evidence.read()]
        assert "operator_setup" in kinds and "operator_login" in kinds and "auth_failed" in kinds


def test_the_mcp_endpoint_trusts_the_hosts_the_whole_app_trusts(settings, runner):
    """A request's Host header is read twice: by the app (400 Invalid host header, `TH_ALLOWED_HOSTS`)
    and by the MCP transport's own check against DNS rebinding (421), which knows loopback only
    unless told. The assistant reaches core on its address on the brain network, and with the
    second check left alone its own MCP client could not connect (found live on 2026-12-14)."""
    from turboharness.api.app import _MCP_LOOPBACK_HOSTS, mcp_transport_security

    untouched = mcp_transport_security([])
    assert untouched.enable_dns_rebinding_protection is True
    assert untouched.allowed_hosts == list(_MCP_LOOPBACK_HOSTS)
    told = mcp_transport_security(["127.0.0.1", "localhost", "10.213.251.2"])
    assert told.enable_dns_rebinding_protection is True
    assert told.allowed_hosts == ["127.0.0.1:*", "localhost:*", "[::1]:*", "10.213.251.2:*"]
    assert told.allowed_origins[-1] == "http://10.213.251.2:*"

    settings.allowed_hosts = [*settings.allowed_hosts, "10.213.251.2"]

    with client(settings, runner) as c:
        sign_in(c)
        for stranger in ("10.9.9.9:8787", "localhost.example:8787", "evil.test"):
            refused = _mcp(c, stranger)
            assert refused.status_code == 400 and refused.text == "Invalid host header", stranger
        for trusted in ("10.213.251.2:8787", "127.0.0.1:8787", "localhost:8787", "10.213.251.2:99999"):
            let_by = _mcp(c, trusted)
            assert let_by.status_code == 200, (trusted, let_by.status_code, let_by.text[:200])



INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}


def _mcp(c: TestClient, host: str, origin: str | None = None):
    headers = {**_mcp_headers(c), "Host": host}
    if origin is not None:
        headers["Origin"] = origin
    return c.post("/mcp", json=INIT, headers=headers)


def test_a_host_pattern_is_read_the_same_way_by_every_check():
    from turboharness.api.app import host_is_trusted

    listed = ["127.0.0.1", "*.corp.example", " Core.Lab.Example "]
    for name in ("a.corp.example", "A.B.Corp.Example", "core.lab.example", "127.0.0.1"):
        assert host_is_trusted(name, listed), name
    # the domain itself is not under itself, and a name that only ends alike is another domain
    for name in ("corp.example", "evilcorp.example", "corp.example.evil.test", "lab.example", "", " "):
        assert not host_is_trusted(name, listed), name
    assert host_is_trusted("anything.at.all", ["*"]) and not host_is_trusted("anything.at.all", [])
    assert not host_is_trusted("", ["*"])  # no host is not any host
    # only a pattern is matched by its end: a name is matched whole
    for name in ("xore.lab.example", "ore.lab.example", "227.0.0.1", "27.0.0.1"):
        assert not host_is_trusted(name, listed), name


def test_the_mcp_endpoint_answers_a_host_that_matches_a_pattern(settings, runner):
    """The SDK's own check cannot say `*.corp.example`: left on, it answered 421 to every host
    the pattern was written for. With a pattern in the list it is off, and the Host is held by
    the app's check and the Origin by McpOriginCheck."""
    from turboharness.api.app import mcp_transport_security

    assert mcp_transport_security(["127.0.0.1", "*.corp.example"]).enable_dns_rebinding_protection is False
    assert mcp_transport_security(["*"]).enable_dns_rebinding_protection is False

    settings.allowed_hosts = [*settings.allowed_hosts, "10.213.251.2", "*.corp.example"]
    with client(settings, runner) as c:
        sign_in(c)
        for trusted in ("corvus.corp.example", "corvus.corp.example:8787", "a.b.corp.example:443",
                        "10.213.251.2:8787", "127.0.0.1:8787"):
            let_by = _mcp(c, trusted)
            assert let_by.status_code == 200, (trusted, let_by.status_code, let_by.text[:200])
        for stranger in ("corp.example", "evilcorp.example:8787", "corvus.corp.example.evil.test", "10.9.9.9:8787"):
            refused = _mcp(c, stranger)
            assert refused.status_code == 400 and refused.text == "Invalid host header", stranger


@pytest.mark.parametrize("extra", [[], ["*.corp.example"]], ids=["no pattern", "a pattern"])
def test_a_page_of_another_site_cannot_call_the_mcp_endpoint(settings, runner, extra):
    """A browser on the operator's machine is the one client that can be made to send a request
    it did not mean to. It names the page's site in Origin; a site core does not trust is refused,
    with a pattern in the list as without one."""
    settings.allowed_hosts = [*settings.allowed_hosts, "10.213.251.2", *extra]
    with client(settings, runner) as c:
        sign_in(c)
        for origin in ("http://evil.test", "https://evil.test:8787", "http://corp.example", "null",
                       "http://evilcorp.example", "file:///C:/page.html", "ftp://127.0.0.1", "http://", "http://[::1"):
            refused = _mcp(c, "127.0.0.1:8787", origin)
            assert refused.status_code == 403 and refused.text == "Invalid Origin header", origin
        for origin in (None, "http://127.0.0.1:5173", "http://localhost:8787", "http://10.213.251.2:8787"):
            let_by = _mcp(c, "127.0.0.1:8787", origin)
            assert let_by.status_code == 200, (origin, let_by.status_code, let_by.text[:200])
        # the check is the MCP endpoint's: no other route answers differently for an Origin
        other = c.get("/api/state", headers={"Origin": "http://evil.test"})
        assert other.status_code != 403 or other.text != "Invalid Origin header"


def test_with_a_pattern_an_origin_under_it_is_accepted_over_https(settings, runner):
    settings.allowed_hosts = [*settings.allowed_hosts, "*.corp.example"]
    with client(settings, runner) as c:
        sign_in(c)
        for origin in ("https://corvus.corp.example", "http://gui.corp.example:5173", "https://A.Corp.Example"):
            let_by = _mcp(c, "corvus.corp.example", origin)
            assert let_by.status_code == 200, (origin, let_by.status_code, let_by.text[:200])
        assert _mcp(c, "corvus.corp.example", "https://corp.example").status_code == 403


def test_a_page_served_from_the_operators_own_machine_is_accepted_whatever_the_list_holds(settings, runner):
    """Loopback is trusted as an Origin without being listed, as the SDK's own check trusts it:
    such a page is on the operator's machine. As a Host it has to be listed like any other."""
    settings.allowed_hosts = ["localhost", "*.corp.example"]  # the test client's own name, and the pattern
    with client(settings, runner) as c:
        sign_in(c)
        for origin in ("http://127.0.0.1:5173", "https://127.0.0.1", "http://[::1]:8787"):
            let_by = _mcp(c, "corvus.corp.example", origin)
            assert let_by.status_code == 200, (origin, let_by.status_code, let_by.text[:200])
        assert _mcp(c, "corvus.corp.example", "http://127.0.0.2:5173").status_code == 403
        assert _mcp(c, "127.0.0.1:8787").status_code == 400  # not a host this core was told to trust


def test_an_operator_who_trusts_every_host_has_said_so_for_the_mcp_endpoint_too(settings, runner):
    settings.allowed_hosts = ["*"]
    with client(settings, runner) as c:
        sign_in(c)
        assert _mcp(c, "anything.example:8787").status_code == 200
        assert _mcp(c, "anything.example:8787", "https://other.example").status_code == 200
        assert _mcp(c, "anything.example:8787", "null").status_code == 403  # still not a site
