"""Tests for AUGUR's DNS-rebinding-proof SSRF and redirect guard (`augur/netguard.py`)."""

from __future__ import annotations

import asyncio
import json
import socket

import httpx
import pytest

from turboharness.augur import (
    AugurError,
    NetGuardConfig,
    NetGuardError,
    OpenAIWire,
    ProviderSpec,
    check_and_pin_url,
    reset_wire_cache,
)


def _addrinfo(ip: str, port: int = 443) -> tuple:
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sockaddr = (ip, port, 0, 0) if fam == socket.AF_INET6 else (ip, port)
    return (fam, socket.SOCK_STREAM, 0, "", sockaddr)


def test_netguard_blocks_private_metadata_and_ipv4_mapped_ipv6() -> None:
    # Remote provider cannot hit loopback, RFC1918, metadata, or IPv4-mapped IPv6
    for bad_ip in ("127.0.0.1", "10.0.0.5", "192.168.1.10", "169.254.169.254", "::ffff:10.213.250.2", "fe80::1"):
        with pytest.raises(NetGuardError):
            check_and_pin_url(
                "https://api.example.test/v1/chat/completions",
                NetGuardConfig(allow_local=False),
                resolver=lambda _h, p, ip=bad_ip: [_addrinfo(ip, p)],
            )

    # Every A/AAAA record is checked: one bad record alongside a public IP still fails!
    with pytest.raises(NetGuardError):
        check_and_pin_url(
            "https://dual.example.test/v1/chat/completions",
            NetGuardConfig(allow_local=False),
            resolver=lambda _h, p: [_addrinfo("93.184.216.34", p), _addrinfo("10.213.250.2", p)],
        )


def test_netguard_blocks_control_brain_and_engagement_scope_even_for_local_providers() -> None:
    cfg = NetGuardConfig(
        denied_cidrs=("10.213.250.0/29", "10.213.251.0/24", "10.42.10.0/24"),
        allow_local=True,
    )
    # Local host (e.g. Ollama on host.docker.internal -> 192.168.65.254) is allowed
    pinned = check_and_pin_url(
        "http://host.docker.internal:11434/v1/chat/completions",
        cfg,
        resolver=lambda _h, p: [_addrinfo("192.168.65.254", p)],
    )
    assert pinned.pinned_ip == "192.168.65.254"
    assert pinned.pinned_url == "http://192.168.65.254:11434/v1/chat/completions"
    assert pinned.host_header == "host.docker.internal:11434"

    # Engagement target IP, control net, brain net, and metadata are STILL denied!
    for blocked in ("10.42.10.12", "10.213.250.2", "10.213.251.2", "::ffff:10.42.10.10", "169.254.169.254"):
        with pytest.raises(NetGuardError):
            check_and_pin_url(
                "http://llm.lab.local:8000/v1/chat/completions",
                cfg,
                resolver=lambda _h, p, ip=blocked: [_addrinfo(ip, p)],
            )


def test_netguard_pins_verified_ip_against_dns_rebinding_and_blocks_redirects() -> None:
    reset_wire_cache()
    calls = {"dns": 0}
    seen_requests: list[httpx.Request] = []

    def rebinding_resolver(_host: str, port: int) -> list[tuple]:
        calls["dns"] += 1
        # Call 1 returns a safe public IP; any hypothetical second DNS lookup would return control net!
        return [_addrinfo("93.184.216.34", port)] if calls["dns"] == 1 else [_addrinfo("10.213.250.2", port)]

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        if request.headers.get("X-Test-Redirect"):
            return httpx.Response(302, headers={"Location": "http://10.213.250.2/steal"})
        sse = (
            'data: {"choices":[{"delta":{"content":"ok"},"finish_reason":"stop"}],'
            '"usage":{"prompt_tokens":10,"completion_tokens":2}}\n\n'
            "data: [DONE]\n\n"
        )
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse.encode())

    wire = OpenAIWire(
        netguard_config=NetGuardConfig(denied_cidrs=("10.213.250.0/29",), allow_local=False),
        resolver=rebinding_resolver,
        transport=httpx.MockTransport(handler),
    )
    provider = ProviderSpec(
        name="openai",
        wire="openai",
        base_url="https://api.openai.com/v1",
        model="gpt-4.1-mini",
        api_key="sk-test-secret",
    )

    reply = asyncio.run(wire.complete(provider, [{"role": "user", "content": "hi"}], []))
    assert reply.text == "ok"
    # DNS resolved exactly once and HTTP request went directly to the pinned IP with SNI + Host preserved
    assert calls["dns"] == 1
    req = seen_requests[0]
    assert req.url.host == "93.184.216.34"
    assert req.headers["host"] == "api.openai.com"
    assert req.extensions.get("sni_hostname") == "api.openai.com"

    # Redirects are refused instead of forwarding the Authorization header
    calls["dns"] = 0
    provider_redir = ProviderSpec(
        name="openai",
        wire="openai",
        base_url="https://api.openai.com/v1",
        model="gpt-4.1-mini",
        api_key="sk-test-secret",
        extra_headers={"X-Test-Redirect": "1"},
    )
    with pytest.raises(AugurError, match="redirected"):
        asyncio.run(wire.complete(provider_redir, [{"role": "user", "content": "hi"}], []))
    assert len(seen_requests) == 2
