import asyncio
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from turboharness.findings import FindingError, FindingService
from turboharness.models import FindingStatus, StepStatus
from turboharness.service import Harness
from turboharness.tools.nmap import NmapRequest, PortRange, Profile, build_argv

from test_playbook import settle


def scanned(settings, runner, port_range=PortRange.top):
    async def go():
        h = Harness(settings, runner=runner)
        plan = h.playbooks.create_plan("network_scan", ["10.213.77.0/24"], Profile.fast, port_range=port_range)
        h.playbooks.approve(plan.id, "op")
        await settle(h, plan.id)
        return h, plan

    return asyncio.run(go())


def kinds(report):
    return sorted({g["kind"] for g in report["gaps"]})


def test_nothing_done_means_everything_is_a_gap(settings, runner):
    report = Harness(settings, runner=runner).coverage()
    assert report["ranges"] == [
        {"range": "10.213.77.0/24", "testable_addresses": 254, "swept_addresses": 0, "percent": 0.0}
    ]
    assert kinds(report) == ["range_not_swept"] and report["hosts"] == []


def test_coverage_after_default_scan(settings, runner):
    h, plan = scanned(settings, runner)
    report = h.coverage()
    # exclusions are not counted as testable, so the range is fully swept
    assert report["ranges"][0]["percent"] == 100.0 and report["ranges"][0]["swept_addresses"] == 254
    web = next(x for x in report["hosts"] if x["address"] == "10.213.77.10")
    assert web["port_scans"] == ["top-1000"] and web["all_ports_scanned"] is False
    assert web["services_identified"] == ["80/tcp"] and web["services_not_identified"] == []
    # top ports only: the report says so instead of implying the host is done
    assert kinds(report) == ["ports_partly_scanned"]
    assert len(report["gaps"]) == 3
    assert report["checks_completed"] == 3


def test_all_ports_closes_the_gap(settings, runner):
    h, plan = scanned(settings, runner, PortRange.all)
    ports = next(r for r in runner.requests if r.mode.value == "port_scan")
    assert ports.port_range is PortRange.all
    assert "-p-" in build_argv(ports) and "--top-ports" not in build_argv(ports)
    assert h.coverage()["gaps"] == []
    with pytest.raises(ValueError):
        NmapRequest(mode="host_discovery", targets=["10.0.0.1"], port_range="all")


def test_partial_sweep_and_unprobed_service(settings, runner):
    async def go():
        h = Harness(settings, runner=runner)
        plan = h.playbooks.create_plan("network_scan", ["10.213.77.0/25"], Profile.fast)
        h.playbooks.approve(plan.id, "op")
        await settle(h, plan.id)
        return h

    h = asyncio.run(go())
    # a port the service step never probed
    h.store.hosts["10.213.77.10"]["ports"]["8443/tcp"] = {"port": 8443, "protocol": "tcp", "state": "open"}
    report = h.coverage()
    assert report["ranges"][0]["swept_addresses"] == 126  # /25 minus the two exclusions
    assert "range_partly_swept" in kinds(report)
    assert {"kind": "service_not_identified", "target": "10.213.77.10:8443/tcp",
            "detail": "open port, no service detection run"} in report["gaps"]


def test_finding_needs_real_evidence(settings, runner):
    h, plan = scanned(settings, runner)
    lines = h.findings.search(plan.id, "services", "NGINX")
    assert lines and 'product="nginx"' in lines[0]
    good = {"plan_id": plan.id, "step_id": "services", "quote": 'product="nginx" version="1.27.3"'}

    finding = h.findings.propose("Outdated nginx", "low", "10.213.77.10:80/tcp", "Version disclosed.", [good], "brain")
    assert finding.status is FindingStatus.proposed and len(finding.evidence[0].sha256) == 64

    bad_cases = [
        # invented evidence
        dict(asset="10.213.77.10:80/tcp", evidence=[{**good, "quote": 'product="Apache" version="2.2.3"'}]),
        # evidence from a step that does not exist / path tricks
        dict(asset="10.213.77.10:80/tcp", evidence=[{**good, "step_id": "exploit"}]),
        dict(asset="10.213.77.10:80/tcp", evidence=[{**good, "plan_id": "../../etc"}]),
        # no evidence at all
        dict(asset="10.213.77.10:80/tcp", evidence=[]),
        # assets nobody discovered
        dict(asset="10.213.77.200", evidence=[good]),
        dict(asset="10.213.77.10:22/tcp", evidence=[good]),
        dict(asset="8.8.8.8", evidence=[good]),
        dict(asset="not an asset", evidence=[good]),
        # quote too short to mean anything
        dict(asset="10.213.77.10:80/tcp", evidence=[{**good, "quote": "nginx"}]),
    ]
    for case in bad_cases:
        with pytest.raises(FindingError):
            h.findings.propose("Made up", "critical", case["asset"], "x", case["evidence"], "brain")
    with pytest.raises(FindingError):
        h.findings.propose("Bad severity", "apocalyptic", "10.213.77.10", "x", [good], "brain")
    assert len(h.store.findings) == 1

    graph = h.graph()
    node = next(n for n in graph["nodes"] if n["kind"] == "finding")
    assert {"source": "svc:10.213.77.10:80/tcp", "target": node["id"]} in graph["edges"]

    h.findings.decide(finding.id, False, "op")
    assert all(n["kind"] != "finding" for n in h.graph()["nodes"])  # dismissed ones leave the graph
    assert [r["kind"] for r in h.evidence.read()][-2:] == ["finding_proposed", "finding_decided"]

    # survives a restart
    assert Harness(settings, runner=runner).store.findings[finding.id].status is FindingStatus.dismissed


def test_evidence_search_reads_txt_and_json_acting_step_outputs(settings, runner):
    from datetime import datetime, timezone
    from turboharness.models import Plan, PlanStatus, StepState, StepStatus, Transport

    h = Harness(settings, runner=runner)
    plan = Plan(
        id="plan-acting-raw",
        kind="kerberoast",
        playbook="kerberoast",
        title="Kerberoast",
        action_class="intrusive",
        status=PlanStatus.done,
        transport=Transport.execute,
        profile="careful",
        requested_targets=["10.213.77.10"],
        targets=["10.213.77.10/32"],
        scope=[],
        created=datetime(2026, 12, 12, 13, 0, tzinfo=timezone.utc),
        steps=[
            StepState(id="roast", title="Roast", tool="netexec", status=StepStatus.done),
            StepState(id="check", title="Check", tool="zerologon", status=StepStatus.done),
        ],
    )
    h.store.plans[plan.id] = plan
    raw_dir = h.dir / "raw" / plan.id
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / "roast.txt").write_text("kerberoast accounts:\njon.snow\nsansa.stark\n", encoding="utf-8")
    (raw_dir / "check.json").write_text('{"vulnerable": false, "detail": "patched"}\n', encoding="utf-8")

    assert h.findings.search(plan.id, "roast", "jon.snow") == ["jon.snow"]
    assert h.findings.search(plan.id, "check", "patched") == ['{"vulnerable": false, "detail": "patched"}']


def test_evidence_search_reads_a_step_output_once_until_it_changes(settings, runner):
    import os
    import time

    h, plan = scanned(settings, runner)
    path = h.dir / "raw" / plan.id / "services.xml"
    old = time.time_ns() - 3_600_000_000_000
    os.utime(path, ns=(old, old))  # a file just written is read again each time; this one is settled

    good = {"plan_id": plan.id, "step_id": "services", "quote": 'product="nginx" version="1.27.3"'}
    first = h.findings.search(plan.id, "services", "NGINX")
    assert first and h.findings.search(plan.id, "services", "nginx") == first
    h.findings.propose("Outdated nginx", "low", "10.213.77.10:80/tcp", "Version disclosed.", [good], "brain")
    assert h.loot.raw_text(plan.id, "services") == path.read_text(encoding="utf-8")
    assert h.findings.raw_cache.reads == 1 and h.findings.raw_cache.hits == 3

    with open(path, "a", encoding="utf-8") as handle:
        handle.write("<!-- appended.marker after the scan -->\n")
    assert h.findings.search(plan.id, "services", "appended.marker") == ["<!-- appended.marker after the scan -->"]
    assert h.findings.search(plan.id, "services", "nginx") == first
    assert h.findings.raw_cache.reads >= 2


def test_finding_references_checked_against_knowledge_pack(settings, runner):
    h, plan = scanned(settings, runner)
    good = {"plan_id": plan.id, "step_id": "services", "quote": 'product="nginx" version="1.27.3"'}

    # Valid ids across all three taxonomies are stored canonicalized and deduped.
    finding = h.findings.propose(
        "Outdated nginx", "low", "10.213.77.10:80/tcp", "Version disclosed.", [good], "brain",
        references=["cwe-200", "T1190", "WSTG-INFO-02", "CWE-200"],
    )
    assert finding.references == ["CWE-200", "T1190", "WSTG-INFO-02"]
    # The citations ride the evidence log alongside the finding.
    assert h.evidence.read()[-1]["payload"]["references"] == ["CWE-200", "T1190", "WSTG-INFO-02"]

    # A well-formed but absent id, and a shapeless string, are both refused.
    for bad in (["CWE-99999999"], ["T9999"], ["nonsense"], ["CVE-2021-1234"]):
        with pytest.raises(FindingError):
            h.findings.propose(
                "x", "low", "10.213.77.10:80/tcp", "x", [good], "brain", references=bad
            )
    # References are optional; omitting them stores an empty list.
    plain = h.findings.propose(
        "No refs", "info", "10.213.77.10:80/tcp", "y", [good], "brain"
    )
    assert plain.references == []


def _axes(**over) -> dict:
    base = {
        "reachability": "host answered on 80/tcp this run",
        "preconditions": "same unauthenticated request as the original",
        "reproducibility": "the version banner was observed again",
        "scope": "same service 10.213.77.10:80/tcp as filed",
        "impact": "version disclosure still enables targeting",
    }
    base.update(over)
    return base


@pytest.mark.parametrize("stamp", ["missing", "plan_only", "naive", "equal", "older"])
def test_retest_requires_verifiable_step_completion(tmp_path, stamp):
    filed = datetime(2026, 1, 2, tzinfo=timezone.utc)
    later = filed.replace(day=3)
    finished = {"missing": None, "plan_only": None, "naive": later.replace(tzinfo=None),
                "equal": filed, "older": filed.replace(day=1)}[stamp]
    step = SimpleNamespace(id="sample", status=StepStatus.done, finished=finished)
    plan = SimpleNamespace(steps=[step], finished=None if stamp == "missing" else later)
    service = FindingService(SimpleNamespace(plans={"fixture": plan}), None, tmp_path)
    quote = "synthetic observation with a known source"
    (tmp_path / "fixture").mkdir()
    (tmp_path / "fixture" / "sample.txt").write_text(quote, encoding="utf-8")
    evidence = [{"plan_id": "fixture", "step_id": "sample", "quote": quote}]
    assert service._verify_evidence(evidence)  # original evidence need not be a retest
    with pytest.raises(FindingError, match="retest evidence"):
        service._verify_evidence(evidence, after=filed)
    step.finished = later
    assert service._verify_evidence(evidence, after=filed)


def test_retest_is_evidence_bound_and_argues_every_axis(settings, runner):
    h, plan = scanned(settings, runner)
    good = {"plan_id": plan.id, "step_id": "services", "quote": 'product="nginx" version="1.27.3"'}
    finding = h.findings.propose("Outdated nginx", "low", "10.213.77.10:80/tcp", "Version disclosed.", [good], "brain")

    # Can't retest until the operator has confirmed the finding.
    with pytest.raises(FindingError):
        h.findings.retest(finding.id, "reproduced", _axes(), "still there", [good], "brain")
    h.findings.decide(finding.id, True, "op")

    # Re-citing pre-finding evidence is refused: a retest must cite a run completed after filing.
    with pytest.raises(FindingError, match="before the finding was created"):
        h.findings.retest(finding.id, "reproduced", _axes(), "still there", [good], "brain")

    # Run a fresh verification scan after the finding was filed.
    async def _rescan():
        p2 = h.playbooks.create_plan("network_scan", ["10.213.77.0/24"], Profile.fast)
        h.playbooks.approve(p2.id, "op")
        await settle(h, p2.id)
        return p2

    retest_plan = asyncio.run(_rescan())
    fresh = {"plan_id": retest_plan.id, "step_id": "services", "quote": 'product="nginx" version="1.27.3"'}

    # A reproduced verdict with a verified fresh quote and all five axes is recorded,
    # and leaves the finding open.
    rec = h.findings.retest(finding.id, "reproduced", _axes(), "banner seen again", [fresh], "brain")
    stored = h.store.findings[finding.id]
    assert stored.retests[-1].id == rec.id and stored.handling.value == "open"
    assert set(rec.axes.model_dump()) == {"reachability", "preconditions", "reproducibility", "scope", "impact"}

    # Fixed needs evidence too; with it the handling moves to fixed.
    with pytest.raises(FindingError):
        h.findings.retest(finding.id, "fixed", _axes(), "no banner now", [], "brain")  # prose alone
    h.findings.retest(finding.id, "fixed", _axes(), "control ok, banner gone", [fresh], "brain")
    assert h.store.findings[finding.id].handling.value == "fixed"

    # Inconclusive may cite no evidence, but must still argue every axis.
    h.findings.retest(finding.id, "inconclusive", _axes(), "WAF blocked the probe", [], "brain")
    with pytest.raises(FindingError):
        h.findings.retest(finding.id, "inconclusive", _axes(reachability=""), "x", [], "brain")
    with pytest.raises(FindingError):
        h.findings.retest(finding.id, "inconclusive", {"reachability": "only one axis"}, "x", [], "brain")

    # Invented evidence is refused just as for a finding.
    with pytest.raises(FindingError):
        h.findings.retest(finding.id, "reproduced", _axes(),
                          "made up", [{**fresh, "quote": 'product="Apache"'}], "brain")
    with pytest.raises(FindingError):
        h.findings.retest(finding.id, "banished", _axes(), "bad verdict", [fresh], "brain")

    verdicts = [r["payload"]["verdict"] for r in h.evidence.read() if r["kind"] == "finding_retested"]
    assert verdicts == ["reproduced", "fixed", "inconclusive"]  # only the valid ones were recorded

    # survives a restart
    again = Harness(settings, runner=runner).store.findings[finding.id]
    assert again.handling.value == "fixed" and len(again.retests) == 3


def test_status_line_and_resume_are_counted_not_remembered(settings, runner):
    """The assistant gets its numbers from the harness with every answer."""
    import asyncio
    import json

    from turboharness.mcp_server import build_mcp
    from turboharness.service import Harness

    async def go():
        harness = Harness(settings, runner=runner)
        mcp = build_mcp(harness)

        async def call(name: str, **arguments) -> dict:
            result = await mcp.call_tool(name, arguments)
            structured = getattr(result, "structured_content", None) or getattr(result, "structuredContent", None)
            if isinstance(structured, dict):
                return structured
            parts = result if isinstance(result, (list, tuple)) else [result]
            for part in parts:
                if isinstance(part, dict):
                    return part
                blocks = part if isinstance(part, list) else getattr(part, "content", None) or []
                for block in blocks:
                    if getattr(block, "text", None):
                        return json.loads(block.text)
            raise AssertionError(f"no answer from {name}: {result!r}")

        names = {tool.name for tool in await mcp.list_tools()}
        assert {"resume_brief", "coverage", "list_plans", "scan_plan"} <= names

        before = await call("coverage")
        assert before["verdict"] == "nothing checked yet"
        assert before["harness_status"].startswith("[demo-lab] coverage nothing checked yet, ")
        assert "plans 0: 0 running, 0 waiting on operator" in before["harness_status"]

        plan = await call("scan_plan", targets=["10.213.77.0/24"])
        assert plan["status"] == "pending_approval"  # the plan's own status is not overwritten
        assert "plans 1: 0 running, 1 waiting on operator" in plan["harness_status"]
        brief = await call("resume_brief")
        assert brief["unfinished_plans"] == [
            {"plan_id": plan["plan_id"], "title": plan["title"], "status": "pending_approval", "waiting_for": "operator approval"}
        ]
        assert brief["last_events"][-1]["what"] == "plan_created" and brief["depot"].startswith("locked")

        harness.playbooks.approve(plan["plan_id"], "op")
        for _ in range(300):
            if plan["plan_id"] not in harness.playbooks._tasks:
                break
            await asyncio.sleep(0.01)
        after = await call("coverage")
        assert after["verdict"] == "not covered" and after["gap_counts"]["ports_partly_scanned"] == 3
        assert f"coverage not covered, {len(after['gaps'])} gaps | hosts up 3" in after["harness_status"]
        assert (await call("list_plans"))["plans"][0]["status"] == "done"
        started = [r for r in harness.evidence.read() if r["kind"] == "step_started"]
        assert started and started[0]["payload"]["tools"] == {"nmap": "Nmap version 7.95 (fake)"}

    asyncio.run(go())
