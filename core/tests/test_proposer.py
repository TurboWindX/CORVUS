"""Scheduler tests use synthetic completions, a manual clock and explicit I/O barriers."""

import asyncio
from types import SimpleNamespace

import pytest

from turboharness.models import PlanStatus
from turboharness.proposer import MAX_PER_HOUR, Proposer


def test_nudge_token_rejects_untrusted_prose_and_multiline_input():
    assert Proposer._safe_token(" Design_1 ") == "Design_1"
    for value in ("one two", "first\nsecond", "x" * 121, None):
        assert Proposer._safe_token(value, "safe") == "safe"


def test_objective_nudge_uses_only_validated_labels_and_status(tmp_path):
    scheduler = Fixture(tmp_path).scheduler
    scheduler.harness.objective = lambda: {
        "domains": [
            {"domain": "ok.example", "domain_admin": True},
            {"domain": "untrusted label", "domain_admin": True},
            {"domain": "more\nuntrusted text", "domain_admin": False},
        ],
        "line": "Objective not reached: untrusted label and more untrusted text",
    }
    lines = []
    scheduler._objective(lines)
    scheduler._objective(lines)
    assert len(lines) == 1
    assert "ok.example" in lines[0] and "not yet" in lines[0]
    assert "untrusted" not in lines[0] and "\n" not in lines[0]


class Fixture:
    def __init__(self, path, **options):
        self.now = 100.0
        self.posts = []
        self.audit = []
        self.entered = asyncio.Event()
        self.release = asyncio.Event()
        self.block = None
        self.fail_post = False
        self.crows = []
        self.store = SimpleNamespace(plans={}, hosts={}, kill_switch=False)
        harness = SimpleNamespace(
            dir=path, store=self.store, evidence=SimpleNamespace(append=lambda *args: self.audit.append(args)),
            autonomy=SimpleNamespace(budget_status=lambda usage: {"exceeded": False}),
            record_murder_views=lambda state: state,
        )
        self.scheduler = Proposer(harness, self.call, clock=lambda: self.now, **options)
        self.scheduler.operator_arrived()
        self.scheduler.kicked_off = True
        self.scheduler._after = lambda plans, label: label  # content is outside this scheduling contract

    def finish(self, name):
        self.store.plans[name] = SimpleNamespace(id=name, status=PlanStatus.done)

    async def call(self, method, path, **kwargs):
        if self.block == path:
            self.entered.set()
            await self.release.wait()
        if (method, path) == ("GET", "/state"):
            return {"signed_in": True, "busy": False, "usage": {}}
        if (method, path) == ("GET", "/murder"):
            return {"crows": self.crows}
        assert (method, path) == ("POST", "/turn")
        if self.fail_post:
            raise OSError("acknowledgement lost")
        self.posts.append(kwargs["json"])
        return {"started": True}


def test_completion_burst_across_ticks_has_one_wakeup(tmp_path):
    async def run():
        waiting, release = asyncio.Event(), asyncio.Event()
        delays = []

        async def sleep(delay):
            delays.append(delay)
            waiting.set()
            await release.wait()

        fx = Fixture(tmp_path, sleep=sleep)
        fx.finish("first")
        owner = asyncio.create_task(fx.scheduler.round())
        await asyncio.wait_for(waiting.wait(), 3)

        async def finish(i):
            fx.finish(f"job-{i}")
            assert not await fx.scheduler.round()

        await asyncio.gather(*(finish(i) for i in range(12)))
        assert not fx.posts
        release.set()
        assert await owner
        assert len(fx.posts) == 1 and "plans: 13" in fx.posts[0]["text"]
        assert fx.audit[0][1]["plans"] == list(fx.store.plans)
        assert not await fx.scheduler.round()
        assert delays == [2.0]

    asyncio.run(run())


@pytest.mark.parametrize("where", ["debounce", "/state", "/turn"])
@pytest.mark.parametrize("action", ["stop", "kill", "disable"])
def test_control_transition_invalidates_inflight_round_even_after_resume(tmp_path, where, action):
    async def run():
        async def sleep(delay):
            if where == "debounce":
                fx.entered.set()
                await fx.release.wait()

        fx = Fixture(tmp_path, sleep=sleep)
        prop = fx.scheduler
        fx.block = where
        fx.finish("stale")
        pending = asyncio.create_task(prop.round())
        await asyncio.wait_for(fx.entered.wait(), 3)
        if action == "disable":
            prop.set_enabled(False)
            prop.set_enabled(True)
        else:
            prop.pause_on_stop()  # called synchronously by both operator control endpoints
            if action == "kill":
                fx.store.kill_switch = True
                prop.resume_from_operator()
                assert prop.state()["auto_state"] == "kill_switch"
                fx.store.kill_switch = False
            fx.finish("during-pause")
            prop.resume_from_operator()
        fx.release.set()
        assert not await pending
        assert not await prop.round()
        assert not fx.posts and not fx.audit
        fx.finish("after-resume")
        assert await prop.round()
        assert fx.audit[0][1] == {"reason": "plan_finished", "plans": ["after-resume"]}

    asyncio.run(run())


def test_kill_observed_during_state_read_requires_explicit_resume(tmp_path):
    async def run():
        fx = Fixture(tmp_path, debounce=0)
        fx.block = "/state"
        fx.finish("old")
        pending = asyncio.create_task(fx.scheduler.round())
        await asyncio.wait_for(fx.entered.wait(), 3)
        fx.store.kill_switch = True
        fx.release.set()
        assert not await pending and not fx.posts
        assert fx.scheduler.state()["auto_state"] == "kill_switch"
        fx.store.kill_switch = False
        fx.scheduler.operator_arrived()
        assert not await fx.scheduler.round()
        assert fx.scheduler.state()["auto_state"] == "stopped"
        fx.scheduler.resume_from_operator()
        assert not await fx.scheduler.round()
        fx.finish("new")
        assert await fx.scheduler.round()

    asyncio.run(run())


def test_concurrent_tick_observing_kill_cancels_blocked_transport(tmp_path):
    async def run():
        fx = Fixture(tmp_path, debounce=0)
        fx.block = "/turn"
        fx.finish("old")
        pending = asyncio.create_task(fx.scheduler.round())
        await asyncio.wait_for(fx.entered.wait(), 3)
        fx.store.kill_switch = True
        assert not await fx.scheduler.round()
        fx.release.set()
        assert not await pending and not fx.posts
        assert fx.scheduler.state()["auto_state"] == "kill_switch"

    asyncio.run(run())


def test_hourly_ceiling_counts_attempts_once_and_expires_on_boundary(tmp_path):
    async def run():
        fx = Fixture(tmp_path, debounce=0)
        prop = fx.scheduler
        fx.finish("lost-ack")
        fx.fail_post = True
        assert not await prop.round()
        fx.fail_post = False
        assert not await prop.round()  # receipt unknown; replay could produce a duplicate turn
        for i in range(MAX_PER_HOUR - 1):
            fx.finish(f"next-{i}")
            assert await prop.round()
        fx.finish("waiting")
        fx.now += 3599
        assert not any(await asyncio.gather(*(prop.round() for _ in range(5))))
        assert prop.state()["auto_state"] == "rate_limited"
        prop.resume_from_operator()
        assert not await prop.round()
        fx.now += 1
        assert sum(await asyncio.gather(*(prop.round() for _ in range(5)))) == 1
        assert fx.audit[-1][1]["plans"] == ["waiting"]
        assert not await prop.round()

    asyncio.run(run())


def test_worker_and_plan_completions_share_one_notice(tmp_path):
    async def run():
        fx = Fixture(tmp_path, debounce=0)
        fx.scheduler.harness.crows = SimpleNamespace(active_leases=lambda: True)
        fx.crows = [{"id": "worker-a", "murder_id": "group-a", "status": "done"}]
        fx.finish("job-a")
        assert await fx.scheduler.round()
        assert "plans: 1, worker groups: 1" in fx.posts[0]["text"]
        assert fx.audit[0][1] == {"reason": "jobs_finished", "plans": ["job-a"], "murders": ["group-a"]}
        assert not await fx.scheduler.round()
        assert len(fx.posts) == 1

    asyncio.run(run())


def test_worker_snapshot_returning_after_stop_and_resume_cannot_enqueue_old_news(tmp_path):
    async def run():
        fx = Fixture(tmp_path, debounce=0)
        fx.scheduler.harness.crows = SimpleNamespace(active_leases=lambda: True)
        fx.block = "/murder"
        fx.crows = [{"id": "old-worker", "murder_id": "old-group", "status": "done"}]
        pending = asyncio.create_task(fx.scheduler.round())
        await asyncio.wait_for(fx.entered.wait(), 3)
        fx.scheduler.pause_on_stop()
        fx.scheduler.resume_from_operator()
        fx.release.set()
        assert not await pending
        assert not await fx.scheduler.round() and not fx.posts
        fx.crows.append({"id": "new-worker", "murder_id": "new-group", "status": "done"})
        assert await fx.scheduler.round()
        assert fx.audit[0][1] == {"reason": "crows_finished", "murder": "new-group"}

    asyncio.run(run())


def test_stop_persists_across_restart_and_resume_drops_paused_completions(tmp_path):
    async def run():
        Fixture(tmp_path, debounce=0).scheduler.pause_on_stop()
        fx = Fixture(tmp_path, debounce=0)
        assert fx.scheduler.state()["auto_state"] == "stopped"
        fx.finish("paused")
        assert not await fx.scheduler.round()
        fx.finish("between-ticks")
        fx.scheduler.resume_from_operator()
        assert not await fx.scheduler.round()
        fx.finish("new")
        assert await fx.scheduler.round()
        assert fx.audit[-1][1]["plans"] == ["new"]

    asyncio.run(run())
