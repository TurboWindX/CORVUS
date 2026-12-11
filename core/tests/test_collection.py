"""The SharpHound collection path: runner job, autonomy, automatic ingest."""

from __future__ import annotations

import asyncio

from turboharness.autonomy import MandateRequest
from turboharness.service import Harness
from turboharness.tools.sharphound import CollectionMethod

from conftest import bloodhound_zip
from test_api import PASSPHRASE, client, sign_in
from test_mission import settle


def _add_credential(c, kind="password", value="S3cret-Pass!", account="svc_bh", realm="corp.example") -> str:
    headers = {"X-Operator-Token": c.token}
    item = c.post(
        "/api/loot",
        json={"kind": kind, "value": value, "account": account, "realm": realm},
        headers=headers,
    ).json()
    return item["id"]


def test_collection_runs_approved_and_ingests(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    headers = {"X-Operator-Token": c.token}
    loot_id = _add_credential(c)

    created = c.post(
        "/api/collections",
        json={
            "domain_controller_ip": "10.213.77.10",
            "domain": "corp.example",
            "username": "svc_bh",
            "credential_id": loot_id,
            "methods": ["DCOnly"],
        },
        headers=headers,
    )
    assert created.status_code == 200, created.text
    plan = created.json()
    assert plan["kind"] == "collect" and plan["status"] == "pending_approval"
    # DC-only is pure LDAP: it runs as auth_traverse, not active_safe
    assert plan["action_class"] == "auth_traverse"
    assert plan["targets"] == ["10.213.77.10/32"]

    c.post(f"/api/plans/{plan['id']}/approve", headers=headers)
    settle(c, plan["id"])
    done = c.get(f"/api/plans/{plan['id']}").json()
    assert done["status"] == "done"
    assert done["steps"][0]["result"]["objects"] == {"users": 1, "computers": 1, "domains": 1}

    # the runner was handed the real secret, resolved from the depot
    assert len(runner.collections) == 1
    sent = runner.collections[0]
    assert sent.nameserver == "10.213.77.10" and sent.password == "S3cret-Pass!"
    assert sent.domain == "corp.example" and sent.method_label() == "DCOnly"

    # automatic ingest: the directory layer now holds the collection
    summary = c.get("/api/directory").json()
    assert summary["loaded"] and summary["counts"]["users"] == 1 and summary["counts"]["computers"] == 1


def test_collection_never_persists_or_logs_the_secret(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    headers = {"X-Operator-Token": c.token}
    loot_id = _add_credential(c, value="Tr0ub4dour&3")

    plan = c.post(
        "/api/collections",
        json={"domain_controller_ip": "10.213.77.10", "domain": "corp.example",
              "username": "svc_bh", "credential_id": loot_id, "methods": ["DCOnly"]},
        headers=headers,
    ).json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=headers)
    settle(c, plan["id"])

    # the secret is in neither the stored plan nor the evidence log; the command is masked
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    assert "Tr0ub4dour&3" not in state and "Tr0ub4dour&3" not in evidence
    step = c.get(f"/api/plans/{plan['id']}").json()["steps"][0]
    assert step["collect"]["credential_id"] == loot_id and "password" not in step["collect"]
    assert "********" in step["command"] and "Tr0ub4dour&3" not in step["command"]


def test_out_of_scope_dc_is_blocked(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    headers = {"X-Operator-Token": c.token}
    loot_id = _add_credential(c)
    plan = c.post(
        "/api/collections",
        json={"domain_controller_ip": "10.9.9.9", "domain": "corp.example",
              "username": "svc_bh", "credential_id": loot_id},
        headers=headers,
    ).json()
    assert plan["status"] == "blocked" and "scope" in plan["note"].lower()
    assert runner.collections == []


def test_wrong_credential_kind_is_refused_before_the_plan_exists(settings, runner):
    """A bearer token is not something the collector can authenticate with. The plan used to be
    created and approved anyway, and fail at run time; it is now refused when it is created, with
    the reason, and nothing is left for the operator to approve."""
    c = client(settings, runner)
    sign_in(c)
    headers = {"X-Operator-Token": c.token}
    loot_id = _add_credential(c, kind="token", value="eyJ0eXAiabc", account="", realm="")

    refused = c.post(
        "/api/collections",
        json={"domain_controller_ip": "10.213.77.10", "domain": "corp.example",
              "username": "svc_bh", "credential_id": loot_id, "methods": ["DCOnly"]},
        headers=headers,
    )
    assert refused.status_code == 422
    assert "collect cannot use depot item" in refused.json()["detail"]
    assert "token" in refused.json()["detail"]
    assert runner.collections == []  # nothing was sent, and no plan was left to approve


def test_invalid_request_is_rejected_before_a_plan(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    headers = {"X-Operator-Token": c.token}
    loot_id = _add_credential(c)
    # domain that is not an FQDN
    bad = c.post(
        "/api/collections",
        json={"domain_controller_ip": "10.213.77.10", "domain": "corp",
              "username": "svc_bh", "credential_id": loot_id},
        headers=headers,
    )
    assert bad.status_code == 422


def test_nt_hash_credential_becomes_pass_the_hash(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    headers = {"X-Operator-Token": c.token}
    loot_id = _add_credential(c, kind="hash", value="31d6cfe0d16ae931b73c59d7e0c089c0",
                              account="svc_bh", realm="corp.example")

    plan = c.post(
        "/api/collections",
        json={"domain_controller_ip": "10.213.77.10", "domain": "corp.example",
              "username": "svc_bh", "credential_id": loot_id, "methods": ["DCOnly"]},
        headers=headers,
    ).json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=headers)
    settle(c, plan["id"])
    assert c.get(f"/api/plans/{plan['id']}").json()["status"] == "done"
    assert runner.collections[0].nt_hash == "31d6cfe0d16ae931b73c59d7e0c089c0"


def test_autonomy_mandate_runs_collection_hands_off(settings, runner):
    """L0..L3: a mandate the operator signed approves a brain-proposed collection with no
    per-run click, and it ingests the same way."""

    async def scenario() -> Harness:
        harness = Harness(settings, runner=runner)
        harness.loot.unlock(PASSPHRASE)
        loot = harness.loot.add_manual("password", "S3cret-Pass!", account="svc_bh", realm="corp.example")
        harness.autonomy.set_level(2, "operator")
        harness.autonomy.create(
            MandateRequest(
                name="lab collection", targets=["10.213.77.0/24"], playbooks=["collection"],
                ceiling="active_safe", max_profile="careful", hours=1, max_plans=5,
                roe_reference="n/a (lab)",
            ),
            "operator",
        )
        plan = harness.playbooks.create_collection(
            domain_controller_ip="10.213.77.10", domain="corp.example", username="svc_bh",
            credential_id=loot["id"], methods=[CollectionMethod.dc_only], requested_by="brain",
        )
        task = harness.playbooks._tasks.get(plan.id)
        if task is not None:
            await task
        return harness, plan

    harness, plan = asyncio.run(scenario())
    stored = harness.store.plans[plan.id]
    assert stored.decided_by.startswith("mandate:")
    assert stored.status.value == "done"
    assert harness.directory.loaded and runner.collections


def test_collect_directory_is_exposed_to_the_assistant(settings, runner):
    """The assistant can start a SharpHound collection itself, not only read one the operator fed."""
    import json

    from turboharness.mcp_server import build_mcp

    c = client(settings, runner)
    sign_in(c)
    loot_id = _add_credential(c)

    async def go():
        mcp = build_mcp(c.harness)
        names = {t.name for t in await mcp.list_tools()}
        assert "collect_directory" in names  # the collection tool reaches the assistant, not just the GUI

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

        plan = await call(
            "collect_directory",
            domain_controller_ip="10.213.77.10",
            domain="corp.example",
            username="svc_bh",
            credential_id=loot_id,
            methods=["DCOnly"],
        )
        assert plan["status"] == "pending_approval" and plan["plan_id"]
        assert c.harness.store.plans[plan["plan_id"]].kind == "collect"

    asyncio.run(go())
