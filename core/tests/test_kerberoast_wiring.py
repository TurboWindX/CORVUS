"""The Kerberoast acting path end to end: intrusive plan, reveal-in, TGS hashes -> depot,
and the evidence-hygiene guarantee (no $krb5tgs$ value, no login secret, in the log)."""

from __future__ import annotations

# importing the API registers the kerberoast acting descriptor (via create_kerberoast)
from turboharness.api import app as _app  # noqa: F401

from test_api import PASSPHRASE, client, sign_in
from test_mission import settle


def _add_credential(c, kind="password", value="S3cret-Pass!", account="svc_bh", realm="corp.example") -> str:
    item = c.post(
        "/api/loot",
        json={"kind": kind, "value": value, "account": account, "realm": realm},
        headers={"X-Operator-Token": c.token},
    ).json()
    return item["id"]


def test_kerberoast_is_intrusive_reveals_in_and_stores_tgs(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    h = {"X-Operator-Token": c.token}
    c.harness.loot.unlock(PASSPHRASE)
    loot_id = _add_credential(c)

    created = c.post(
        "/api/kerberoast",
        json={"domain_controller_ip": "10.213.77.10", "domain": "corp.example",
              "username": "svc_bh", "credential_id": loot_id},
        headers=h,
    )
    assert created.status_code == 200, created.text
    plan = created.json()
    assert plan["kind"] == "kerberoast" and plan["action_class"] == "intrusive"
    # intrusive on an in-scope host is an ASK: allowed as a target, but gated on approval
    assert plan["targets"] == ["10.213.77.10/32"]
    assert plan["status"] == "pending_approval"  # not auto-run; the operator (or a mandate) must approve

    c.post(f"/api/plans/{plan['id']}/approve", headers=h)
    settle(c, plan["id"])
    done = c.get(f"/api/plans/{plan['id']}").json()
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    assert done["steps"][0]["result"] == {"hashes": 1, "accounts": ["svc_sql"]}

    # the runner was handed the resolved login secret (reveal-in), once
    assert len(runner.kerberoasts) == 1
    sent = runner.kerberoasts[0]
    assert sent.domain_controller == "10.213.77.10" and sent.password == "S3cret-Pass!"

    # the roasted TGS hash landed in the depot, classified krb5tgs, tied to svc_sql
    items = [i for i in c.harness.loot.items.values() if i.account.lower() == "svc_sql"]
    assert len(items) == 1
    assert items[0].kind.value == "hash" and items[0].hash_type.startswith("krb5tgs")
    assert items[0].realm.lower() == "corp.local"


def test_kerberoast_leaks_neither_the_tgs_nor_the_login(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    h = {"X-Operator-Token": c.token}
    c.harness.loot.unlock(PASSPHRASE)
    loot_id = _add_credential(c, value="Tr0ub4dour&3")
    plan = c.post(
        "/api/kerberoast",
        json={"domain_controller_ip": "10.213.77.10", "domain": "corp.example",
              "username": "svc_bh", "credential_id": loot_id},
        headers=h,
    ).json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=h)
    settle(c, plan["id"])

    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    # neither the TGS hash value nor the login password reaches the evidence log or the plan
    assert "$krb5tgs$" not in evidence and "bb22ccdd" not in evidence
    assert "$krb5tgs$" not in state and "bb22ccdd" not in state
    assert "Tr0ub4dour&3" not in evidence and "Tr0ub4dour&3" not in state
    # but the roasted account name is recorded (metadata, not a secret)
    assert "svc_sql" in evidence
    # the stored step keeps the credential_id, never the password, and the command is masked
    step = c.get(f"/api/plans/{plan['id']}").json()["steps"][0]
    assert step["acting"]["credential_id"] == loot_id and "password" not in step["acting"]
    assert "********" in step["command"] and "Tr0ub4dour&3" not in step["command"]
