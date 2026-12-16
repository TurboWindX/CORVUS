import time

from test_api import PASSPHRASE, client, sign_in


def settle(c, plan_id: str, tries: int = 200) -> dict:
    for _ in range(tries):
        plan = c.get(f"/api/plans/{plan_id}").json()
        if plan["status"] in ("done", "failed", "cancelled", "blocked"):
            return plan
        time.sleep(0.02)
    raise AssertionError(f"plan {plan_id} did not settle")


def test_enum_roasts_and_stores_the_hash_without_a_credential(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    h = {"X-Operator-Token": c.token}
    c.harness.loot.unlock(PASSPHRASE)

    created = c.post("/api/enum", json={"domain_controller_ip": "10.213.77.10", "domain": "corp.example"}, headers=h)
    assert created.status_code == 200, created.text
    plan = created.json()
    assert plan["kind"] == "enum" and plan["status"] == "pending_approval"
    assert plan["action_class"] == "active_safe" and plan["targets"] == ["10.213.77.10/32"]

    c.post(f"/api/plans/{plan['id']}/approve", headers=h)
    done = settle(c, plan["id"])
    assert done["status"] == "done"
    assert done["steps"][0]["result"] == {"users": 3, "hashes": 1, "accounts": ["carol"]}

    # the runner ran an unauthenticated enum: no secret was handed to it
    assert len(runner.enums) == 1 and runner.enums[0].domain_controller == "10.213.77.10"

    # the AS-REP hash landed in the depot, classified as krb5asrep, tied to carol
    loot = c.get("/api/depot").json() if False else None  # depot items via the harness
    items = list(c.harness.loot.items.values())
    asrep = [i for i in items if i.account.lower() == "carol"]
    assert len(asrep) == 1
    item = asrep[0]
    assert item.kind.value == "hash" and item.hash_type.startswith("krb5asrep")
    assert item.realm.lower() == "corp.local"


def test_enum_never_writes_the_hash_value_to_evidence(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    h = {"X-Operator-Token": c.token}
    c.harness.loot.unlock(PASSPHRASE)
    plan = c.post("/api/enum", json={"domain_controller_ip": "10.213.77.10", "domain": "corp.example"}, headers=h).json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=h)
    settle(c, plan["id"])

    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    # the raw $krb5asrep$ hash value is in neither the evidence log nor the stored plan
    assert "$krb5asrep$" not in evidence and "ccddeeff0011" not in evidence
    assert "$krb5asrep$" not in state and "ccddeeff0011" not in state
    # but the roasted account name is recorded (metadata, not the secret)
    assert "carol" in evidence


def test_enum_outside_scope_is_blocked(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    h = {"X-Operator-Token": c.token}
    # 192.0.2.9 is not in the demo-lab scope
    created = c.post("/api/enum", json={"domain_controller_ip": "192.0.2.9", "domain": "corp.example"}, headers=h)
    assert created.status_code in (200, 422)
    if created.status_code == 200:
        plan = created.json()
        assert plan["status"] == "blocked" and not runner.enums


def test_an_empty_listing_keeps_what_the_tool_said(settings, runner):
    """The first live lab run lost the reason of three empty enumerations. The tool's own lines now
    go to the artifact, and a short sample on the plan; a line that could carry a hash never does."""
    from turboharness.tools import netexec
    from pathlib import Path

    said = netexec.tool_said(
        "[*] 10.213.77.10:445 joined\r\n" + chr(27) + "[92m[+]\r\n" + "[0M-SMB 10.213.77.10:445 - [+] Running RID bracketing\r\n"
        "$krb5asrep$23$carol@CORP.LOCAL:aa11$bb\r\n[-] Error validating user login via SMB2: STATUS_ACCESS_DENIED\r\n")
    assert said.endswith("[-] Error validating user login via SMB2: STATUS_ACCESS_DENIED")
    assert "krb5asrep" not in said and "joined" in said and chr(27) not in said and "\r" not in said
    assert len(netexec.tool_said("\n".join("line %d" % i for i in range(500))).splitlines()) <= netexec.MAX_SAID_LINES
    assert netexec.tool_said("owner:aad3b435b51404eeaad3b435b51404ee:32ed87bd") == ""
    assert netexec.tool_said("") == ""

    async def answer(request):
        return {"users": [], "hashes": [], "tool_said": said}
    runner.run_enum = answer
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    h = {"X-Operator-Token": c.token}
    plan = c.post("/api/enum", json={"domain_controller_ip": "10.213.77.10", "domain": "corp.example"}, headers=h).json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=h)
    done = settle(c, plan["id"])
    got = done["steps"][0]["result"]
    assert got["users"] == 0 and got["came_back_empty"] == "domain users"
    assert got["completeness"] == {"state": "unverified", "reason": "ambiguous_empty"}
    assert got["tool_said"].endswith("STATUS_ACCESS_DENIED")
    artifact = next(Path(c.harness.dir).rglob("enum.txt")).read_text(encoding="utf-8")
    assert "--- what the tool said ---" in artifact and "STATUS_ACCESS_DENIED" in artifact
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    assert "STATUS_ACCESS_DENIED" not in evidence and '"tool_said_lines": 4' in evidence   # the log: a count


def test_a_listing_that_found_users_carries_no_sample(settings, runner):
    async def answer(request):
        return {"users": ["alice", "carol"], "hashes": [], "tool_said": "[+] Found 2 usernames"}
    runner.run_enum = answer
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    h = {"X-Operator-Token": c.token}
    plan = c.post("/api/enum", json={"domain_controller_ip": "10.213.77.10", "domain": "corp.example"}, headers=h).json()
    c.post(f"/api/plans/{plan['id']}/approve", headers=h)
    done = settle(c, plan["id"])
    assert done["steps"][0]["result"] == {"users": 2, "hashes": 0, "accounts": []}
