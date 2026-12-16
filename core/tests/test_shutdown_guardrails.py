"""Fail closed on missing emergency-stop acknowledgements and incomplete cleanup."""

import asyncio
from datetime import datetime, timezone

import httpx
import pytest

from turboharness.engagements import EngagementError, resolve_engagement_dir
from turboharness.models import Plan, PlanStatus
from turboharness.runner_client import HttpRunner
from turboharness.service import Harness
from turboharness.store import Store


@pytest.mark.parametrize("failure", ["offline", "refused", "invalid", "missing", "boolean", "negative"])
def test_shutdown_requires_runner_acknowledgement(settings, monkeypatch, caplog, failure):
    runner = HttpRunner("http://127.0.0.1")
    requests = []

    def respond(request):
        requests.append((request.method, request.url.path))
        if failure == "offline":
            raise httpx.ConnectError("private detail", request=request)
        if failure == "refused":
            return httpx.Response(503, text="private detail")
        if failure == "invalid":
            return httpx.Response(200, text="private detail")
        return httpx.Response(200, json={"missing": {}, "boolean": {"killed": False},
                                         "negative": {"killed": -1}}[failure])

    monkeypatch.setattr(runner, "_client", lambda: httpx.AsyncClient(
        base_url=runner.base_url, transport=httpx.MockTransport(respond)))
    h = Harness(settings, runner)
    plan = Plan(id="waiting", playbook="fixture", title="Empty fixture", kind="fixture",
                action_class="passive", transport="render", profile="normal", requested_targets=[],
                targets=[], scope=[], status=PlanStatus.waiting_output, steps=[], created=datetime.now(timezone.utc))
    h.store.plans[plan.id] = plan
    assert asyncio.run(h.kill("operator")) == ["jobs"]
    assert requests == [("POST", "/cancel")]
    saved = Store(h.dir / "state.json")
    assert saved.kill_switch and saved.shutdown_errors == ["jobs"]
    assert saved.plans[plan.id].status == PlanStatus.cancelled
    assert "private detail" not in caplog.text + str(h.evidence.read())


@pytest.mark.parametrize("change", ["switch", "edit", "import"])
def test_incomplete_cleanup_blocks_rebinding_after_restart(settings, tmp_path, runner, change):
    multi = settings.model_copy(update={"engagements_dir": tmp_path / "scopes"})
    original = Harness(multi, runner)
    original.manager.save_config({"engagement": "other"}, create=True)
    original.store.kill_switch = True
    original.store.shutdown_errors = ["interrupted shutdown"]
    original.store.save()
    h = Harness(multi, runner)
    before = h.scope_path.read_bytes()
    with pytest.raises(EngagementError, match="shutdown"):
        if change == "switch":
            h.manager.select_active("other")
        elif change == "edit":
            h.manager.save_config({"engagement": h.config.engagement})
        else:
            h.manager.import_yaml("engagement: third", activate=True)
    assert resolve_engagement_dir(multi) == h.scope_path.parent == original.scope_path.parent
    assert h.scope_path.read_bytes() == before
    assert not (multi.engagements_dir / "third").exists()
