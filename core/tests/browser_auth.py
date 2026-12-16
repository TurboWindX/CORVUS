"""T05 browser integration. Run explicitly with pytest after installing GUI dependencies."""

import asyncio
import json
from pathlib import Path
import subprocess

from test_api import PASSPHRASE
from test_auth_loopback import _serve
from turboharness.api.app import create_app


GUI = Path(__file__).resolve().parents[2] / "gui"


def test_browser_session_isolation(settings, runner, tmp_path):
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
    app = create_app(settings.model_copy(update={"gui_dir": dist, "plugins_dir": None}), runner=runner)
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
