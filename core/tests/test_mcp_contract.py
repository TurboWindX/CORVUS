"""Layer-1 contract ratchet for the MCP tool surface.

An MCP tool's description is its interface contract -- what the parameters mean and the hard
rules for calling it -- not a tradecraft essay. The deep "when to reach for it, how to pick the
variant, what it chains to" belongs in the playbook definition's ``tradecraft`` field, served on
demand by the ``playbook`` tool, so it is not re-read on every turn in every tool's always-on
description.

This test keeps that line and ratchets it tighter over time:

* ``SOFT_TARGET`` is the budget a contract-only description should fit in.
* ``GRANDFATHERED`` lists the tools that still carry legacy prose, each with an allowance. A tool
  may exceed ``SOFT_TARGET`` only if it is grandfathered, and only up to its allowance.
* ``HARD_MAX`` catches a new tradecraft dump in any tool, grandfathered or not.

The ratchet: when a tool's tradecraft is migrated into its playbook def, delete its entry here.
The test then holds it under ``SOFT_TARGET`` forever. Allowances only ever come down -- never add a
new entry or raise one to make room for prose; move the prose to the def instead.
"""

from __future__ import annotations

import asyncio
import inspect
import json

from mcp.types import ListToolsResult

from turboharness.mcp_server import build_mcp
from turboharness.service import Harness

SOFT_TARGET = 700
HARD_MAX = 2000
# Compact UTF-8 tools/list result, including names, descriptions and input/output schemas.
CATALOG_BUDGET_BYTES = 83_500

# Tools still carrying legacy tradecraft in their description, with a per-tool allowance (chars).
# Shrink this dict as tradecraft moves into playbook defs; do not grow it.
GRANDFATHERED = {
    "adcs_adwrite": 1200,
    "adcs_exploit": 950,
    "adcs_find": 850,
    "collect_directory": 1350,

    "dcsync": 1350,
    "dpapi": 800,
    "finding_retest": 800,
    "gpp_hunt": 1050,
    "kerberoast": 1250,
    "recon_asrep": 1100,
    "relay_coerce": 950,
    "relay_start": 1800,
    "spider_shares": 1250,
    "spray": 1600,
    "ticketer": 1000,
    "trust_abuse": 950,
    "zerologon_check": 800,
}


def _descriptions(settings, runner) -> dict[str, int]:
    async def go() -> dict[str, int]:
        mcp = build_mcp(Harness(settings, runner=runner))
        return {t.name: len(inspect.cleandoc(t.description or "")) for t in await mcp.list_tools()}

    return asyncio.run(go())


def _call(mcp, name: str, **arguments) -> dict:
    """Unwrap an MCP tool answer to its dict, the way the GUI/assistant receive it."""

    async def go() -> dict:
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

    return asyncio.run(go())


def test_tool_descriptions_stay_within_the_contract_budget(settings, runner):
    lengths = _descriptions(settings, runner)
    too_long = []
    for name, length in sorted(lengths.items()):
        allowance = GRANDFATHERED.get(name, SOFT_TARGET)
        if length > allowance:
            too_long.append(f"{name}: {length} > {allowance}")
    assert not too_long, (
        "MCP tool descriptions over budget (move tradecraft to the playbook def's "
        "tradecraft field, or -- for a grandfathered tool being migrated -- lower/remove its "
        f"entry in GRANDFATHERED):\n  " + "\n  ".join(too_long)
    )


def test_no_tool_description_is_a_tradecraft_dump(settings, runner):
    lengths = _descriptions(settings, runner)
    dumps = [f"{n}: {c}" for n, c in sorted(lengths.items()) if c > HARD_MAX]
    assert not dumps, (
        f"tool descriptions over the hard ceiling {HARD_MAX}; this is a contract, not an essay:\n  "
        + "\n  ".join(dumps)
    )


def test_serialized_tool_catalog_stays_within_budget(settings, runner):
    mcp = build_mcp(Harness(settings, runner=runner))
    catalog = ListToolsResult(tools=asyncio.run(mcp.list_tools()))
    size = len(catalog.model_dump_json(by_alias=True, exclude_none=True).encode("utf-8"))
    assert size < CATALOG_BUDGET_BYTES, f"Serialized MCP catalog uses {size:,} bytes"


def test_grandfather_list_has_no_stale_entries(settings, runner):
    """Every grandfathered tool must still exist and still exceed SOFT_TARGET. The moment a tool is
    thinned under the target, its entry must be deleted -- otherwise the ratchet stops biting."""
    lengths = _descriptions(settings, runner)
    stale = []
    for name, allowance in sorted(GRANDFATHERED.items()):
        if name not in lengths:
            stale.append(f"{name}: no such tool")
        elif lengths[name] <= SOFT_TARGET:
            stale.append(f"{name}: now {lengths[name]} <= {SOFT_TARGET}, remove it from GRANDFATHERED")
    assert not stale, "stale GRANDFATHERED entries:\n  " + "\n  ".join(stale)


def test_allowances_never_exceed_the_hard_ceiling():
    over = {n: a for n, a in GRANDFATHERED.items() if a > HARD_MAX}
    assert not over, f"grandfather allowances above HARD_MAX {HARD_MAX}: {over}"


def test_the_playbook_tool_is_exposed(settings, runner):
    lengths = _descriptions(settings, runner)
    assert "playbook" in lengths, "the playbook tradecraft tool must be registered"


def test_playbook_tool_lists_and_serves_tradecraft(settings, runner):
    mcp = build_mcp(Harness(settings, runner=runner))

    listing = _call(mcp, "playbook")
    ids = {row["id"] for row in listing["playbooks"]}
    assert {"adcs_find", "adcs_exploit", "adcs_adwrite"} <= ids
    assert all({"id", "action_class", "title"} <= row.keys() for row in listing["playbooks"])

    entry = _call(mcp, "playbook", id="adcs_exploit")
    assert entry["id"] == "adcs_exploit"
    assert entry["action_class"] == "intrusive"
    tc = entry["tradecraft"]
    assert tc["when"].strip()
    assert tc["prerequisites"] and tc["selection"]  # ESC -> options matrix moved here
    # the thing the thinned description no longer spells out is retrievable on demand
    assert any("ESC3" in line for line in tc["selection"])

    unknown = _call(mcp, "playbook", id="does_not_exist")
    assert "error" in unknown


def test_migrated_playbooks_carry_tradecraft(settings, runner):
    """The ADCS family is migrated: its tradecraft lives in the def, not the tool description."""
    registry = Harness(settings, runner=runner).playbooks.playbooks
    for pid in ("adcs_find", "adcs_exploit", "adcs_adwrite"):
        tc = registry[pid].tradecraft
        assert tc is not None, f"{pid} lost its tradecraft block"
        assert tc.when.strip(), f"{pid} tradecraft has no 'when'"
        assert tc.prerequisites, f"{pid} tradecraft has no prerequisites"
    assert registry["adcs_exploit"].tradecraft.selection, "adcs_exploit should list ESC selection"
    assert registry["adcs_adwrite"].tradecraft.selection, "adcs_adwrite should list variant selection"


def test_plan_status_returns_wait_hint_and_throttles_busy_polling(settings, runner):
    from datetime import datetime, timezone
    from turboharness.models import Plan, PlanStatus, Transport

    h = Harness(settings, runner=runner)
    mcp = build_mcp(h)
    plan = Plan(
        id="plan-running-1",
        kind="network_scan",
        playbook="network_scan",
        title="Scan lab",
        action_class="active_safe",
        status=PlanStatus.running,
        transport=Transport.execute,
        profile="careful",
        requested_targets=["10.213.77.10"],
        targets=["10.213.77.10/32"],
        scope=[],
        created=datetime(2026, 12, 12, 13, 0, tzinfo=timezone.utc),
        steps=[],
    )
    h.store.plans[plan.id] = plan

    first = _call(mcp, "plan_status", plan_id=plan.id)
    assert first["status"] == "running"
    assert "do NOT poll" in first["wait_hint"]
    assert "throttled" not in first

    # Immediate re-poll while still running gets a compact throttled stop-polling response.
    second = _call(mcp, "plan_status", plan_id=plan.id)
    assert second["throttled"] is True
    assert "STOP POLLING" in second["wait_hint"]
    for view in (first, second):
        assert len(view["wait_hint"].encode("utf-8")) <= 64

    # Once finished, reading status is never throttled and wait_hint disappears.
    plan.status = PlanStatus.done
    done = _call(mcp, "plan_status", plan_id=plan.id)
    assert done["status"] == "done"
    assert "throttled" not in done
    assert "wait_hint" not in done
