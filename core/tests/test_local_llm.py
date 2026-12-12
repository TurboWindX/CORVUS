"""Tests for CORVUS one-click local model deployment (local_llm.py + assistant_gate.py)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from turboharness.assistant import Brain, create_assistant_app
from turboharness.assistant_gate import AssistantGate, assistant_ruleset
from turboharness.local_llm import (
    BRAIN_LOCAL_ADVISORY,
    LocalLLMError,
    LocalModelManager,
    is_local_verified_endpoint,
    is_provider_local_verified,
    validate_model_tag,
)
from turboharness.workers import Murder


def _make_brain_and_murder(tmp_path: Path) -> tuple[Brain, Murder]:
    ws = tmp_path / "ws"
    ws.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    brain = Brain(workspace=ws, state_dir=state)
    murder = Murder(brain)
    return brain, murder


def _mock_ollama_client(installed: list[dict], *, fail_host: bool = True, pull_chunks: list[dict] | None = None):
    """Build an httpx.AsyncClient factory backed by a MockTransport emulating Ollama."""
    state = {"installed": list(installed), "deleted": [], "pulled": []}

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if fail_host and host == "host.docker.internal":
            raise httpx.ConnectError("host ollama offline", request=request)
        path = request.url.path
        if request.method == "GET" and path == "/api/version":
            return httpx.Response(200, json={"version": "0.17.7"})
        if request.method == "GET" and path == "/api/tags":
            return httpx.Response(200, json={"models": state["installed"]})
        if request.method == "GET" and path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        if request.method == "POST" and path == "/api/pull":
            body = json.loads(request.content.decode("utf-8"))
            tag = body["name"]
            state["pulled"].append(tag)
            chunks = pull_chunks or [
                {"status": "pulling manifest"},
                {"status": "downloading digest", "total": 1000, "completed": 500},
                {"status": "verifying sha256 digest", "total": 1000, "completed": 1000},
                {"status": "success"},
            ]
            ndjson = "\n".join(json.dumps(c) for c in chunks) + "\n"
            if not any(m["name"] == tag for m in state["installed"]):
                state["installed"].append({"name": tag, "size": 2_600_000_000, "modified_at": "2026-12-11T00:00:00Z"})
            return httpx.Response(200, content=ndjson.encode("utf-8"), headers={"content-type": "application/x-ndjson"})
        if request.method == "DELETE" and path == "/api/delete":
            body = json.loads(request.content.decode("utf-8"))
            tag = body["name"]
            state["deleted"].append(tag)
            state["installed"] = [m for m in state["installed"] if m["name"] != tag]
            return httpx.Response(200, json={"status": "ok"})
        return httpx.Response(404, text="not found")

    transport = httpx.MockTransport(handler)
    return (lambda: httpx.AsyncClient(transport=transport)), state


def test_assistant_gate_allows_bundled_local_llm_before_private_drop(monkeypatch):
    rules = assistant_ruleset(
        core_ip="10.213.251.2",
        core_port=8787,
        local_llm_ip="10.213.251.4",
        local_llm_port=11434,
        host_llm_ips=("192.168.65.254",),
        host_llm_ports=(11434, 1234),
    )
    accept_line = "ip daddr 10.213.251.4 tcp dport 11434 accept"
    drop_line = "ip daddr { 0.0.0.0/8"
    assert accept_line in rules
    assert rules.index(accept_line) < rules.index(drop_line)

    # Loopback / link-local are refused for TH_LOCAL_LLM_ADDR.
    with pytest.raises(ValueError, match="forbidden local LLM IP"):
        assistant_ruleset(core_ip="10.213.251.2", local_llm_ip="169.254.169.254", local_llm_port=11434)

    applied: list[str] = []
    monkeypatch.setenv("TH_CORE_ADDR", "10.213.251.2:8787")
    monkeypatch.setenv("TH_LOCAL_LLM_ADDR", "10.213.251.4:11434")
    monkeypatch.setenv("TH_ASSISTANT_ALLOW_HOST_LLM", "0")
    gate = AssistantGate(apply_fn=lambda text: (applied.append(text), None)[1], counter_fn=lambda: 0)
    st = gate.apply()
    assert st["locked"] is True
    assert st["local_llm"] == "10.213.251.4:11434"
    assert accept_line in applied[0]


def test_validate_model_tag_and_local_verification(tmp_path: Path, monkeypatch):
    assert validate_model_tag("qwen3:4b") == "qwen3:4b"
    assert validate_model_tag("hf.co/Qwen/Qwen3-4B-GGUF:Q4_K_M") == "hf.co/Qwen/Qwen3-4B-GGUF:Q4_K_M"
    for bad in ("", "../etc/passwd", "qwen3:4b;rm -rf /", "model with space", "-flag"):
        with pytest.raises(LocalLLMError):
            validate_model_tag(bad)

    monkeypatch.setenv("TH_LOCAL_LLM_URL", "http://10.213.251.4:11434")
    assert is_local_verified_endpoint("http://10.213.251.4:11434/v1") is True
    assert is_local_verified_endpoint("http://host.docker.internal:11434/v1") is True
    assert is_local_verified_endpoint("http://127.0.0.1:8000/v1") is True
    assert is_local_verified_endpoint("https://api.openai.com/v1") is False
    assert is_local_verified_endpoint("http://10.2.10.12:11434/v1") is False

    brain, _ = _make_brain_and_murder(tmp_path)
    # Default custom_openai URL is host.docker.internal -> verified local.
    assert is_provider_local_verified(brain, "custom_openai") is True
    # Pointing custom_openai at a remote endpoint must NOT pass local verification.
    brain.update_config(provider="custom_openai", base_url="https://remote-vllm.example.com/v1", activate=False)
    assert is_provider_local_verified(brain, "custom_openai") is False
    # Pointing back to bundled sidecar passes.
    brain.update_config(provider="custom_openai", base_url="http://10.213.251.4:11434/v1", activate=False)
    assert is_provider_local_verified(brain, "custom_openai") is True


def test_local_manager_pull_use_crow_brain_and_delete(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("TH_LOCAL_LLM_URL", "http://10.213.251.4:11434")
    brain, murder = _make_brain_and_murder(tmp_path)
    factory, state = _mock_ollama_client(
        installed=[
            {"name": "mistral:7b", "size": 4_100_000_000, "modified_at": "2026-12-10T00:00:00Z", "details": {"parameter_size": "7B"}}
        ]
    )
    mgr = LocalModelManager(
        brain,
        murder,
        bundled_url="http://10.213.251.4:11434",
        host_url="http://host.docker.internal:11434",
        client_factory=factory,
    )

    async def scenario():
        st0 = await mgr.status()
        assert st0["reachable"] is True
        assert st0["selected_endpoint"] == "bundled"
        assert [c["id"] for c in st0["custom_installed"]] == ["mistral:7b"]
        q4 = next(c for c in st0["catalog"] if c["id"] == "qwen3:4b")
        assert q4["installed"] is False

        # Refuses activating an uninstalled model.
        with pytest.raises(LocalLLMError) as exc_info:
            await mgr.use_model("qwen3:4b", "crow")
        assert exc_info.value.status == 409

        # Refuses unknown/arbitrary endpoints (no SSRF).
        with pytest.raises(LocalLLMError):
            await mgr.start_pull("qwen3:4b", endpoint="http://169.254.169.254")

        # One-click pull qwen3:4b.
        pull = await mgr.start_pull("qwen3:4b")
        assert pull["status"] == "pulling"
        assert mgr._pull_task is not None
        await mgr._pull_task
        assert mgr._pull_state is not None
        assert mgr._pull_state["status"] == "done"
        assert mgr._pull_state["percent"] == 100
        assert "qwen3:4b" in state["pulled"]

        # One-click activate for Crows leaves Brain untouched and sets local_verified.
        prev_brain_provider = brain.provider
        res_crow = await mgr.use_model("qwen3:4b", "crow")
        assert res_crow["ok"] is True
        assert res_crow["provider"] == "custom_openai"
        assert res_crow["model"] == "qwen3:4b"
        assert res_crow["openai_url"] == "http://10.213.251.4:11434/v1"
        assert murder.provider == "custom_openai"
        assert murder.model == "qwen3:4b"
        assert brain.provider == prev_brain_provider
        assert murder.role()["local_verified"] is True

        # One-click activate for Brain switches Brain to AUGUR local and returns an advisory.
        res_brain = await mgr.use_model("qwen3:4b", "brain")
        assert res_brain["ok"] is True
        assert brain.provider == "custom_openai"
        assert brain.model == "qwen3:4b"
        assert "4B" in res_brain["advisory"] or res_brain["advisory"] == BRAIN_LOCAL_ADVISORY

        st1 = await mgr.status()
        q4_after = next(c for c in st1["catalog"] if c["id"] == "qwen3:4b")
        assert q4_after["installed"] is True
        assert q4_after["active_crow"] is True
        assert q4_after["active_brain"] is True

        # Delete custom model.
        del_res = await mgr.delete_model("mistral:7b")
        assert del_res["deleted"] is True
        assert "mistral:7b" in state["deleted"]

    asyncio.run(scenario())


def test_assistant_app_mounts_local_llm_routes(tmp_path: Path):
    ws = tmp_path / "ws"
    ws.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    brain = Brain(workspace=ws, state_dir=state)
    app = create_assistant_app(brain=brain, core="")
    factory, _ = _mock_ollama_client(installed=[{"name": "qwen3:4b", "size": 2_600_000_000}])
    app.state.local_llm._client_factory = factory

    with TestClient(app) as client:
        st = client.get("/local-llm/status")
        assert st.status_code == 200
        body = st.json()
        assert body["reachable"] is True
        assert any(c["id"] == "qwen3:4b" and c["installed"] for c in body["catalog"])

        use = client.post("/local-llm/use", json={"model": "qwen3:4b", "role": "crow"})
        assert use.status_code == 200
        assert use.json()["model"] == "qwen3:4b"

        bad = client.post("/local-llm/pull", json={"model": "../bad"})
        assert bad.status_code == 400


def test_catalog_includes_qwen25_7b_for_crows(tmp_path: Path):
    brain, murder = _make_brain_and_murder(tmp_path)
    factory, _ = _mock_ollama_client(installed=[])
    mgr = LocalModelManager(
        brain,
        murder,
        bundled_url="http://10.213.251.4:11434",
        host_url="http://host.docker.internal:11434",
        client_factory=factory,
    )
    st = asyncio.run(mgr.status())
    q25 = next((c for c in st["catalog"] if c["id"] == "qwen2.5:7b"), None)
    assert q25 is not None
    assert q25["tier"] == "cpu"
    assert q25["recommended"] is True
    assert q25["recommended_role"] == "crow"
