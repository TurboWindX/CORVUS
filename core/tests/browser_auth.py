"""T05 browser integration. Run explicitly with pytest after installing GUI dependencies."""

import asyncio
import json
from pathlib import Path
import subprocess

import httpx

from test_api import PASSPHRASE
from test_auth_loopback import _serve
from turboharness.api.app import create_app
from turboharness.assistant_gate import AssistantGate, create_assistant_gate_ctl_app
from turboharness.gate_client import UnixAssistantGateClient


GUI = Path(__file__).resolve().parents[2] / "gui"


def test_browser_session_isolation(settings, runner, tmp_path, monkeypatch):
    # Keep the developer's dist directory and any running stack untouched.
    dist = tmp_path / "gui"
    subprocess.run(
        ["node", "node_modules/vite/bin/vite.js", "build", "--outDir", str(dist)],
        cwd=GUI, check=True, timeout=120,
    )
    # A retired approval with no plugin files exercises revocation without running a plugin.
    approvals = settings.engagement_dir / "approved_plugins.json"
    approvals.write_text(json.dumps({"version": 1, "approved": {
        "ab" * 32: {"plugin_id": "retired", "plugin_version": "1.0.0"},
    }}), encoding="utf-8")
    # Use a real control app and temporary file. Only the transport and firewall are simulated.
    monkeypatch.setenv("TH_ASSISTANT_ALLOW_HOST_LLM", "0")
    monkeypatch.setenv("TH_ASSISTANT_LOCAL_PORTS", "8000")
    monkeypatch.setenv("TH_CORE_ADDR", "10.213.251.2:8787")
    monkeypatch.delenv("TH_LOCAL_LLM_ADDR", raising=False)
    choice = tmp_path / "host-llm.json"
    gate = AssistantGate(state_path=choice, apply_fn=lambda _: None, counter_fn=lambda: 0, resolve_fn=lambda: ())
    gate.set_host_llm(False, [1234])
    control = httpx.ASGITransport(app=create_assistant_gate_ctl_app(gate))
    gate_client = UnixAssistantGateClient(None)
    monkeypatch.setattr(gate_client, "_client", lambda: httpx.AsyncClient(transport=control, base_url="http://gate"))
    app = create_app(settings.model_copy(update={"gui_dir": dist, "plugins_dir": None, "assistant_url": ""}),
                     runner=runner, assistant_gate=gate_client)
    h = app.state.harness

    async def exercise():
        async with _serve(app) as client:
            # Send the one-time fixture credentials over stdin, never through argv.
            config = json.dumps({
                "url": str(client.base_url),
                "setup": h.auth.setup_token,
                "passphrase": PASSPHRASE,
                "engagement": h.config.engagement,
            })
            await asyncio.to_thread(
                subprocess.run, ["node", "tests/browser-auth.mjs"], cwd=GUI,
                input=config, text=True, check=True, timeout=90,
            )

    asyncio.run(exercise())
    assert json.loads(approvals.read_text(encoding="utf-8"))["approved"] == {}
    assert any(entry["kind"] == "plugin_revoked" for entry in h.evidence.read())
    assert not choice.exists() and gate.status()["host_llm_source"] == "environment"
    resets = [e for e in h.evidence.read() if e["kind"] == "assistant_host_llm_reset"]
    assert len(resets) == 1 and resets[0]["payload"]["ports"] == [8000]
