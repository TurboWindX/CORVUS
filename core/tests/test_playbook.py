import asyncio

import pytest

from turboharness.models import PlanStatus, StepStatus, Transport
from turboharness.playbooks.engine import PlaybookError
from turboharness.service import Harness
from turboharness.tools.nmap import NmapMode, Profile

from conftest import FakeRunner, nmap_xml


async def settle(harness: Harness, plan_id: str) -> None:
    for _ in range(200):
        if plan_id not in harness.playbooks._tasks:
            return
        await asyncio.sleep(0.01)
    raise AssertionError("plan did not finish")


def nets(targets) -> list:
    """The addresses a list of targets stands for, whatever way each is written."""
    import ipaddress

    return sorted(ipaddress.collapse_addresses(ipaddress.ip_network(target) for target in targets))


def test_sweep_parts_cover_the_range_once():
    import ipaddress

    from turboharness.tools.nmap import sweep_parts

    def addresses(parts):
        return sorted(int(a) for part in parts for t in part for a in ipaddress.ip_network(t))

    whole = ["10.213.77.0/32", "10.213.77.2/31", "10.213.77.4/30", "10.213.77.8/29", "10.213.77.16/28",
             "10.213.77.32/27", "10.213.77.64/26", "10.213.77.128/25"]  # a /24 with .1 cut out
    parts = sweep_parts(whole)
    assert len(parts) == 16 and addresses(parts) == addresses([whole])
    assert max(sum(ipaddress.ip_network(t).num_addresses for t in part) for part in parts) == 16
    assert sweep_parts(["10.0.0.0/16"]) == [[f"10.0.{n}.0/20"] for n in range(0, 256, 16)]  # never more than about 16 runs
    assert sweep_parts(["10.0.0.8/29"]) == [["10.0.0.8/29"]] and sweep_parts(["10.0.0.5/32", "10.0.0.9/32"]) == [["10.0.0.5/32", "10.0.0.9/32"]]


def test_plan_trims_scope_and_waits_for_approval(settings, runner):
    h = Harness(settings, runner=runner)
    plan = h.playbooks.create_plan("network_scan", ["10.213.77.0/24"])
    assert plan.status is PlanStatus.pending_approval
    assert "10.213.77.1/32" not in plan.targets and "10.213.77.0/24" not in plan.targets
    denied = [p.network for part in plan.scope for p in part.pieces if p.verdict.value == "deny"]
    assert denied == ["10.213.77.1/32", "10.213.77.2/32"]
    assert plan.steps[0].command.startswith("nmap -n -oX")
    assert runner.requests == []  # nothing ran


def test_out_of_scope_request_is_blocked(settings, runner):
    h = Harness(settings, runner=runner)
    plan = h.playbooks.create_plan("network_scan", ["192.168.1.0/24"])
    assert plan.status is PlanStatus.blocked and plan.targets == []
    with pytest.raises(PlaybookError):
        h.playbooks.approve(plan.id, "op")
    with pytest.raises(PlaybookError):
        h.playbooks.create_plan("network_scan", ["10.0.0.1; id"])
    assert runner.requests == []


def test_execute_runs_three_stages_on_live_hosts_only(settings, runner):
    async def go():
        h = Harness(settings, runner=runner)
        plan = h.playbooks.create_plan("network_scan", ["10.213.77.0/24"], Profile.fast)
        h.playbooks.approve(plan.id, "op")
        await settle(h, plan.id)
        return h, plan

    h, plan = asyncio.run(go())
    assert plan.status is PlanStatus.done
    assert [s.status for s in plan.steps] == [StepStatus.done] * 3
    # the sweep runs in parts, so that live hosts are known while it is still going
    sweeps = [r for r in runner.requests if r.mode is NmapMode.host_discovery]
    later = runner.requests[len(sweeps):]
    assert len(sweeps) == 16 and nets(t for r in sweeps for t in r.targets) == nets(plan.targets)
    assert [r.mode for r in later] == [NmapMode.port_scan, NmapMode.service_detection]
    assert later[0].targets == ["10.213.77.10", "10.213.77.11", "10.213.77.12"]
    assert later[1].targets == ["10.213.77.10", "10.213.77.11"]  # only hosts with open ports
    assert later[1].ports == [80, 6379]
    # each part's own output is kept, and the joined document holds every live host once
    raw = h.playbooks.raw_dir / plan.id
    assert len(list(raw.glob("discovery.part*.xml"))) == 16
    joined = (raw / "discovery.xml").read_text(encoding="utf-8")
    assert joined.count("<host>") == 3 and "16 nmap runs of one sweep" in joined
    assert plan.steps[0].result["hosts_up"] == 3
    parts = [r for r in h.evidence.read() if r["kind"] == "step_part"]
    assert len(parts) == 16 and sum(r["payload"]["hosts_up"] for r in parts) == 3
    assert len(h.store.hosts["10.213.77.10"]["observations"]) == 3  # sweep, ports, services: once each
    assert h.store.hosts["10.213.77.10"]["ports"]["80/tcp"]["product"] == "nginx"

    kinds = [r["kind"] for r in h.evidence.read()]
    assert kinds.count("step_started") == 3 and kinds.count("step_finished") == 3
    assert "plan_approved" in kinds and h.evidence.verify() == (True, None)
    assert (h.dir / "raw" / plan.id / "discovery.xml").exists()


def test_no_live_hosts_stops_early(settings):
    class Empty:
        requests = []

        async def run_nmap(self, request, progress=None):
            self.requests.append(request)
            return nmap_xml([])

        async def cancel_all(self): ...
        async def info(self):
            return await FakeRunner().info()

    async def go():
        h = Harness(settings, runner=Empty())
        plan = h.playbooks.create_plan("network_scan", ["10.213.77.0/24"])
        h.playbooks.approve(plan.id, "op")
        await settle(h, plan.id)
        return plan

    plan = asyncio.run(go())
    assert plan.status is PlanStatus.done
    assert [s.status for s in plan.steps] == [StepStatus.done, StepStatus.skipped, StepStatus.skipped]
    assert Empty.requests and all(r.mode is NmapMode.host_discovery for r in Empty.requests)


def test_render_transport_and_out_of_plan_hosts_dropped(settings, runner):
    async def go():
        h = Harness(settings, runner=runner)
        plan = h.playbooks.create_plan("network_scan", ["10.213.77.0/24"], transport=Transport.render)
        h.playbooks.approve(plan.id, "op")
        await settle(h, plan.id)
        assert plan.status is PlanStatus.waiting_output
        assert plan.steps[0].command.endswith("10.213.77.128/25") or "10.213.77" in plan.steps[0].command

        with pytest.raises(PlaybookError):
            await h.playbooks.submit_output(plan.id, "discovery", "<nmaprun><host>", "op")
        assert plan.steps[0].status is StepStatus.waiting_output  # bad paste changes nothing

        pasted = nmap_xml([{"addr": "10.213.77.10"}, {"addr": "10.213.77.1"}, {"addr": "172.16.0.9"}])
        await h.playbooks.submit_output(plan.id, "discovery", pasted, "op")
        assert plan.steps[0].outputs["alive_hosts"] == ["10.213.77.10"]
        assert plan.steps[0].result["outside_plan_dropped"] == 2
        assert plan.steps[1].status is StepStatus.waiting_output
        assert plan.steps[1].command.endswith("10.213.77.10")
        with pytest.raises(PlaybookError):
            await h.playbooks.submit_output(plan.id, "services", pasted, "op")  # wrong step
        return h

    h = asyncio.run(go())
    assert runner.requests == []  # render never touches the runner
    assert set(h.store.hosts) == {"10.213.77.10"}


def test_scope_change_after_approval_stops_the_plan(settings, runner):
    async def go():
        h = Harness(settings, runner=runner)
        plan = h.playbooks.create_plan("network_scan", ["10.213.77.0/24"], transport=Transport.render)
        h.playbooks.approve(plan.id, "op")
        await settle(h, plan.id)
        scope = settings.engagement_dir / "scope.yaml"
        text = scope.read_text().replace("- 10.213.77.2/32", "- 10.213.77.2/32\n    - 10.213.77.10/32")
        scope.write_text(text)
        import os, time
        os.utime(scope, (time.time() + 5, time.time() + 5))
        await h.playbooks.submit_output(plan.id, "discovery", nmap_xml([{"addr": "10.213.77.10"}]), "op")
        return plan

    plan = asyncio.run(go())
    assert plan.status is PlanStatus.failed and "no longer allowed" in plan.note


def test_kill_switch(settings, runner):
    async def go():
        h = Harness(settings, runner=runner)
        waiting = h.playbooks.create_plan("network_scan", ["10.213.77.0/24"], transport=Transport.render)
        h.playbooks.approve(waiting.id, "op")
        await settle(h, waiting.id)
        await h.playbooks.kill("op")
        assert waiting.status is PlanStatus.cancelled and runner.cancelled == 1

        blocked = h.playbooks.create_plan("network_scan", ["10.213.77.0/24"])
        assert blocked.status is PlanStatus.blocked  # policy denies everything
        h.playbooks.release("op")
        assert h.playbooks.create_plan("network_scan", ["10.213.77.0/24"]).status is PlanStatus.pending_approval

    asyncio.run(go())


def test_restart_marks_interrupted_plans(settings, runner):
    h = Harness(settings, runner=runner)
    plan = h.playbooks.create_plan("network_scan", ["10.213.77.0/24"])
    plan.status = PlanStatus.running
    h.store.save()
    again = Harness(settings, runner=runner)
    assert again.store.plans[plan.id].status is PlanStatus.failed
