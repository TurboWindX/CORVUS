"""The addresses of the compose stack stay in step with each other.

Core answers `400 Invalid host header` to any request whose Host header it was not told to trust
(`TH_ALLOWED_HOSTS`), and a client that reaches it on `10.213.251.2:8787` sends that as the Host.
When the assistant is given an address core does not trust, its own MCP client cannot connect: no
AUGUR provider works for either role and the Antigravity route cannot read its tools. That was the
state of the stack until 2026-12-14, found on the first Antigravity turn. Claude Code and Codex
were not affected, because they are given `127.0.0.1:8787`.
"""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

import yaml

COMPOSE = Path(__file__).resolve().parents[2] / "compose.yaml"


def _services() -> dict:
    return yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]


def _shipped(value: str) -> str:
    """What a compose value holds when nothing overrides it: the default of `${VAR:-default}`."""
    value = str(value).strip()
    if value.startswith("${") and ":-" in value:
        return value[2:].split(":-", 1)[1].rstrip("}")
    return value


def test_core_trusts_the_host_of_every_address_it_is_reached_on():
    services = _services()
    core_env = services["core"]["environment"]
    trusted = {host.strip() for host in _shipped(core_env["TH_ALLOWED_HOSTS"]).split(",")}
    assert {"127.0.0.1", "localhost"} <= trusted  # the GUI is published on the host's loopback

    core_ip = services["core"]["networks"]["brain"]["ipv4_address"]
    assert core_ip in trusted

    given = {
        name: str(service["environment"]["TH_CORE_ADDR"])
        for name, service in services.items()
        if name != "core" and (service.get("environment") or {}).get("TH_CORE_ADDR")
    }
    assert {"assistant", "assistant-gate"} <= set(given)
    for name, addr in given.items():
        host = urlsplit(addr if addr.startswith("http") else f"http://{addr}").hostname
        assert host == core_ip, f"{name} is given TH_CORE_ADDR {addr}; core is at {core_ip} on the brain network"
