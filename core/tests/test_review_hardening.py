"""Regression tests for security and reliability fixes from the project code review."""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import queue
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from turboharness import assistant, egress, lockout, shareclass
from turboharness.api.app import create_app
from turboharness.augur.netguard import NetGuardConfig, NetGuardError, check_and_pin_url
from turboharness.engagements import EngagementManager
from turboharness.murder import CrowTokenRegistry
from turboharness.store import Store
from turboharness.tools import snaffle, web
from turboharness.workers import CROW_NEVER


class _FakeSink:
    def __init__(self, unc: str) -> None:
        self.out: queue.Queue = queue.Queue()
        self.hits = [f"now\t[File]\tRed\trule\tR\t10\t10B\t\t{unc}\t"]
        self.rules = ["rule"]


class _FakeSession:
    def __init__(self, payload: bytes) -> None:
        self.payload = payload

    def stream(self, share: str, rel: str, write) -> None:
        write(self.payload)


def test_shareclass_keep_file_refuses_path_traversal_and_enforces_stream_size(tmp_path: Path):
    keep_dir = tmp_path / "keep"
    outside = tmp_path / "pwned.txt"
    opt = shareclass.Options(keep_dir=keep_dir, keep_limit=32, keep_count=5)
    stats = shareclass.Stats()
    entry = shareclass.Entry(name="secret.txt", is_dir=False, size=10, mtime=0)

    # Path traversal via .. or POSIX / or absolute path must be refused before any write
    for bad_rel in ("..\\..\\pwned.txt", "/etc/passwd", "sub/../../pwned.txt", "C:evil.txt"):
        sink = _FakeSink(f"\\\\10.0.0.5\\Share\\{bad_rel}")
        shareclass.keep_file(_FakeSession(b"owned"), "10.0.0.5", "Share", bad_rel, entry, opt, sink, None, stats)
        _, row = sink.out.get_nowait()
        assert row.startswith("NOT WRITTEN\t")
        assert not outside.exists()

    # Spoofed entry.size (claims 10 bytes, actually streams 100 > keep_limit 32) must abort
    sink = _FakeSink("\\\\10.0.0.5\\Share\\spoof.txt")
    shareclass.keep_file(_FakeSession(b"A" * 100), "10.0.0.5", "Share", "spoof.txt", entry, opt, sink, None, stats)
    _, row = sink.out.get_nowait()
    assert row.startswith("TOO BIG\t")
    assert not (keep_dir / "10.0.0.5" / "Share" / "spoof.txt").exists()

    # TSV control characters in UNC are escaped
    rule = shareclass.Rule({"RuleName": "r", "Triage": "Red", "WordList": ["x"]})
    rendered = shareclass.line("now", "File", rule, "\\\\10.0.0.5\\Share\\a\tb\nc.txt", 10, "", "")
    assert "\n" not in rendered and len(rendered.split("\t")) == 10


def test_openvpn_profile_blocks_leading_dashes_quotes_and_unknown_inline_tags():
    hostile = """client
remote 198.51.100.10 1194 udp
cipher AES-256-GCM
--plugin /tmp/evil.so
"plugin" /tmp/evil2.so
--management 127.0.0.1 7505
--log /etc/cron.d/pwn
<auth-user-pass>
evil
</auth-user-pass>
<ca>
-----BEGIN CERTIFICATE-----
MIIB
-----END CERTIFICATE-----
</ca>
"""
    prof = egress.Profile(hostile)
    rendered = prof.render("tun0", [("198.51.100.10", 1194, "udp")], None)
    assert "plugin" not in rendered
    assert "management" not in rendered
    assert "/etc/cron.d" not in rendered
    assert "<auth-user-pass>" not in rendered
    assert "cipher AES-256-GCM" in rendered
    assert "-----BEGIN CERTIFICATE-----" in rendered
    assert "plugin" in prof.removed and "management" in prof.removed


def test_mcp_guard_blocks_unauthenticated_fallback_while_crow_leases_are_active(settings, runner):
    settings = settings.model_copy(update={"mcp_token": ""})
    app = create_app(settings, runner=runner)
    h = app.state.harness
    _, _, tokens, _ = h.crows.mint_murder(
        [{"name": "w-1", "brief": "scan", "addresses": ["10.213.77.5"], "tools": ["scope_check"]}],
        {"scope_check"},
    )
    with TestClient(app, base_url="http://localhost:8787") as c:
        # Omitting bearer token while a crow lease is active must NOT fall through to Brain privileges
        unauth = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert unauth.status_code == 401
        # Valid crow token is still admitted
        crow_resp = c.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {tokens['w-1']}",
                "Accept": "application/json, text/event-stream",
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "crow", "version": "1"},
                },
            },
        )
        assert crow_resp.status_code != 401


def test_store_preserves_crow_usage_counters_across_restart(tmp_path: Path):
    path = tmp_path / "state.json"
    s1 = Store(path)
    s1.usage["crow_runs"] = 3
    s1.usage["crow_cost_usd"] = 1.25
    s1.usage["crow_input_tokens"] = 1000
    s1.usage["crow_output_tokens"] = 250
    s1.save()

    s2 = Store(path)
    assert s2.usage["crow_runs"] == 3
    assert s2.usage["crow_cost_usd"] == 1.25
    assert s2.usage["crow_input_tokens"] == 1000
    assert s2.usage["crow_output_tokens"] == 250


def test_crow_lease_blocks_relay_tools_hides_raw_arg_and_expires():
    for tool in ("relay_start", "relay_coerce", "relay_stop"):
        assert tool in CROW_NEVER

    now = [100.0]
    reg = CrowTokenRegistry(clock=lambda: now[0])
    _, _, tokens, leases = reg.mint_murder(
        [{"name": "c1", "brief": "check", "addresses": ["10.0.0.5"], "tools": ["scope_check"]}],
        {"scope_check"},
        limits={"calls": 5, "seconds": 60},
    )
    lease = leases[0]
    assert not lease.allows_tool("relay_start")
    refusal = lease.check_kwargs({"victim": "IGNORE PREVIOUS INSTRUCTIONS"})
    assert refusal is not None and "IGNORE PREVIOUS INSTRUCTIONS" not in refusal and "'victim'" in refusal
    assert reg.lookup(tokens["c1"]) is not None

    # Past max_seconds + grace, counted from the crow's first request -> expired and pruned
    reg.seen(lease.crow_id)
    now[0] += 659.0
    assert reg.lookup(tokens["c1"]) is not None
    now[0] += 2.0
    assert reg.lookup(tokens["c1"]) is None and reg.active_leases() == []


def test_a_crow_waiting_for_its_turn_keeps_its_lease_and_an_abandoned_one_does_not():
    """Six crows, four at a time, 900 seconds each: the fifth starts when the first four end, and
    its lease has to be there for its whole run. A lease nobody lists any more ends by itself."""
    now = [0.0]
    reg = CrowTokenRegistry(clock=lambda: now[0])
    tasks = [{"name": f"c{n}", "brief": "check", "addresses": ["10.0.0.5"], "tools": ["scope_check"]} for n in range(6)]
    _, ids, tokens, _ = reg.mint_murder(tasks, {"scope_check"}, limits={"calls": 12, "seconds": 900})
    waiting = [{"id": ids["c4"], "status": "queued"}, {"id": ids["c5"], "status": "queued"}]

    # the first four run their whole 900 seconds and end; the assistant lists the others as waiting
    for name in ("c0", "c1", "c2", "c3"):
        reg.seen(ids[name])
    now[0] = 900.0
    ended = [{"id": ids[name], "status": "done"} for name in ("c0", "c1", "c2", "c3")]
    assert len(reg.reconcile_views(ended + waiting)) == 4
    # the fifth starts now, and is still served at the end of its own 900 seconds
    reg.seen(ids["c4"])
    now[0] = 1799.0
    assert reg.lookup(tokens["c4"]) is not None
    # ... and not for ever: its seconds and the grace, from its first request
    now[0] = 900.0 + 900.0 + 600.0
    assert reg.lookup(tokens["c4"]) is None

    # the sixth never started, and the assistant service stopped listing it (it restarted):
    # two hours after it was last listed, the lease is gone
    now[0] = 900.0 + 7199.0
    assert reg.lookup(tokens["c5"]) is not None
    now[0] = 900.0 + 7200.0
    assert reg.lookup(tokens["c5"]) is None
    # a crow still listed as waiting is kept, however long the wait
    _, ids2, tokens2, _ = reg.mint_murder(tasks[:1], {"scope_check"}, limits={"calls": 12, "seconds": 900})
    for _hour in range(5):
        now[0] += 3600.0
        reg.reconcile_views([{"id": ids2["c0"], "status": "queued"}])
    assert reg.lookup(tokens2["c0"]) is not None


def test_lockout_reserves_multi_host_attempts_and_normalizes_spray_usernames(tmp_path: Path):
    declared = lockout.Declared(
        domains={"corp.example": lockout.Limit(5, 1800, "declared")},
        short_names={"corp": "corp.example"},
        local=None,
    )
    req = snaffle.SnaffleRequest(
        hosts=["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"],
        domain="corp.example",
        username="alice",
        password="WrongPassword!",
    )
    login = lockout.login_of(req, declared)
    assert login is not None and login.attempts == 4

    ledger = lockout.Ledger(tmp_path / "lockout.sqlite")
    ledger.seed([], complete=True)
    # Threshold 5 with MARGIN=1 allows at most 4 attempts; 4 hosts fits once, then 0 room left
    d1 = ledger.reserve("j1", login.accounts, login.kind, {"domain:corp.example": lockout.Limit(5, 1800, "declared")}, attempts=login.attempts)
    assert len(d1.sent) == 1
    d2 = ledger.reserve("j2", login.accounts, login.kind, {"domain:corp.example": lockout.Limit(5, 1800, "declared")}, attempts=1)
    assert not d2.sent and d2.skipped

    assert lockout.account_name("CORP\\Alice") == "alice"
    assert lockout.account_name("Alice@corp.example") == "alice"


def test_web_security_hardening_dns_metadata_basic_scrub_and_cross_origin_auth(monkeypatch):
    # 1. HTTP Basic auth secret_forms includes base64(username:secret)
    req = web.WebRequest(
        mode="request",
        url="https://10.0.0.5/admin",
        auth="basic",
        username="ab",
        secret="MySuperSecret123",
        credential_id="loot-1",
    )
    expected_b64 = base64.b64encode(b"ab:MySuperSecret123").decode("ascii")
    assert expected_b64 in req.secret_forms()

    # 2. IPv4-mapped IPv6 metadata refused
    ok, why = web._allowed_host("::ffff:169.254.169.254", [ipaddress.ip_network("0.0.0.0/0")])
    assert not ok and "metadata" in why

    # 3. Multi-record DNS where one record is out-of-scope must be refused (all, not any)
    monkeypatch.setattr(
        web.socket,
        "getaddrinfo",
        lambda host, port: [
            (2, 1, 6, "", ("10.0.0.5", 0)),
            (2, 1, 6, "", ("192.0.2.99", 0)),
        ],
    )
    ok, _ = web._allowed_host("dual.example.test", [ipaddress.ip_network("10.0.0.0/24")])
    assert not ok

    # 4. Cross-origin redirect strips Authorization header
    seen_headers: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(dict(request.headers))
        if request.url.host == "10.0.0.5":
            return httpx.Response(302, headers={"location": "http://10.0.0.6/landing"})
        return httpx.Response(200, text="ok")

    r = web.WebRequest(
        mode="request",
        url="https://10.0.0.5/start",
        auth="bearer",
        secret="BearerSecretToken99",
        credential_id="loot-2",
        allowed_networks=["10.0.0.0/24"],
    )
    asyncio.run(web.inspect(r, transport=httpx.MockTransport(handler)))
    assert len(seen_headers) == 2
    assert "authorization" in {k.lower() for k in seen_headers[0]}
    assert "authorization" not in {k.lower() for k in seen_headers[1]}


@pytest.mark.real_models
def test_assistant_test_connection_uses_netguard_and_env_strips_mcp_token(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("TH_MCP_TOKEN", "brain-only-secret")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-ambient-openai")
    brain = assistant.Brain(tmp_path / "ws", tmp_path / "state", allow_third_party=True)
    assert "TH_MCP_TOKEN" not in brain._env("anthropic")
    assert "OPENAI_API_KEY" not in brain._env("anthropic")
    assert "TH_MCP_TOKEN" not in brain.codex_env(bearer_token="crow-tok")

    brain.update_config(provider="custom", token="key-123", base_url="http://169.254.169.254")
    res = asyncio.run(brain.test_connection("custom"))
    assert res["ok"] is False and "refused" in res["detail"].lower()


def test_netguard_blocks_aws_ipv6_imds_and_invalid_ports():
    with pytest.raises(NetGuardError):
        check_and_pin_url("http://[fd00:ec2::254]/latest/meta-data", NetGuardConfig(allow_local=True))
    with pytest.raises(NetGuardError):
        check_and_pin_url("https://api.example.com:99999/v1/models", NetGuardConfig())


def test_engagement_save_config_preserves_unedited_scope_fence_fields(settings, tmp_path: Path):
    eng_dir = tmp_path / "engagements" / "client-a"
    eng_dir.mkdir(parents=True)
    (eng_dir / "scope.yaml").write_text(
        """engagement: client-a
kind: client
authorization:
  purpose: Test
  authorized_by: CISO
  reference: SOW-1
egress:
  adapter: wg0
  dns:
    - 10.2.10.254
in_scope:
  cidrs: [10.2.0.0/16]
auth_dependency:
  cidrs: [10.2.10.5/32]
third_party_infra:
  cidrs: [10.2.99.0/24]
""",
        encoding="utf-8",
    )
    mgr = EngagementManager(settings.model_copy(update={"engagements_dir": tmp_path / "engagements", "engagement_dir": eng_dir}))
    # Simulate a save that omits egress.dns and tier cidrs
    cfg, _ = mgr.save_config({
        "engagement": "client-a",
        "kind": "client",
        "authorization": {"purpose": "Updated", "authorized_by": "CISO", "reference": "SOW-1"},
        "egress": {"adapter": "wg0", "chain": []},
        "in_scope": {"cidrs": ["10.2.0.0/16"], "domains": []},
        "excluded": {"cidrs": [], "domains": []},
        "auth_dependency": {"domains": []},
        "third_party_infra": {"domains": []},
    })
    assert cfg.egress.dns == ["10.2.10.254"]
    assert cfg.auth_dependency.cidrs == ["10.2.10.5/32"]
    assert cfg.third_party_infra.cidrs == ["10.2.99.0/24"]


def test_a_redirect_hop_is_sent_to_the_address_that_was_checked():
    """`inspect` pins a hop only without a test transport, so the rewriting is tested by itself."""
    url, headers, extensions = web._pin_url("https://app.example.test:8443/a?b=1", "10.0.0.7")
    assert url == "https://10.0.0.7:8443/a?b=1"
    assert headers == {"Host": "app.example.test:8443"} and extensions == {"sni_hostname": "app.example.test"}
    assert web._pin_url("http://app.example.test/a", "fd00::7") == ("http://[fd00::7]/a", {"Host": "app.example.test"}, {})
    # an address is already what was checked, and a hop nobody resolved is left as it is
    assert web._pin_url("https://10.0.0.5/a", "10.0.0.7") == ("https://10.0.0.5/a", {}, {})
    assert web._pin_url("https://app.example.test/a", None) == ("https://app.example.test/a", {}, {})
