"""Account attributes (certipy account): the argument vectors are the ones certipy documents
(checked by the tool-usage manifest), the parsers read certipy's own lines, a read keeps naming
metadata only, a created account's password reaches the depot and nothing else, a write that stays
says so on the plan with the command that undoes it, and the login reaches the runner and nothing
else."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from turboharness.api import app as _app  # noqa: F401
from turboharness.policy.scope import ActionClass
from turboharness.tools import adaccount

from conftest import FakeRunner
from test_api import PASSPHRASE, call, client, mcp_session, sign_in
from test_mission import settle

LOGIN = "Winterfel1-P@ss"
DC = "10.213.77.10"
DOMAIN = "north.sevenkingdoms.local"


def _h(c):
    return {"X-Operator-Token": c.token}


def _login(c) -> str:
    return c.post("/api/loot", json={"kind": "password", "value": LOGIN, "account": "jon.snow",
                                     "realm": DOMAIN}, headers=_h(c)).json()["id"]


def _base(**extra) -> dict:
    return {"dc_ip": DC, "username": "jon.snow", "domain": DOMAIN, "user": "DESKTOP-ABC12345$",
            "credential_id": "x", **extra}


def _req(action: adaccount.Action, **extra) -> adaccount.AccountRequest:
    return adaccount.AccountRequest(**{
        "dc_ip": DC, "username": "jon.snow", "domain": DOMAIN, "user": "DESKTOP-ABC12345$",
        "password": "P@ss", "action": action, **extra})


def _attr(key: str, *values) -> str:
    """One attribute exactly as certipy's lib/formatting.py prints a block printed with indent=2:
    the key indented two spaces and padded to 40 characters, then `: `, then the value; the second
    and later items of a list on lines of their own, indented 42 spaces."""
    return "\n".join([f"{'  ' + key}".ljust(40) + ": " + str(values[0])]
                     + [" " * 42 + str(v) for v in values[1:]]) + "\n"


# certipy's own lines
READ = ("[*] Reading attributes for 'DESKTOP-ABC12345$':\n"
        + _attr("cn", "DESKTOP-ABC12345")
        + _attr("distinguishedName", "CN=DESKTOP-ABC12345,CN=Computers,DC=north,DC=sevenkingdoms,DC=local")
        + _attr("name", "DESKTOP-ABC12345")
        + _attr("objectSid", "S-1-5-21-638448100-4005671799-261795860-1127")
        + _attr("sAMAccountName", "DESKTOP-ABC12345$")
        + _attr("dNSHostName", "DESKTOP-ABC12345.north.sevenkingdoms.local")
        + _attr("servicePrincipalName", "HOST/DESKTOP-ABC12345", "RestrictedKrbHost/DESKTOP-ABC12345")
        + _attr("userAccountControl", 4096)
        + _attr("whenCreated", "2026-12-10T10:00:00+00:00"))
CREATED = ("[*] Creating new account:\n"
           + _attr("sAMAccountName", "CERTIFRIEDPC$")
           + _attr("unicodePwd", "Made-By-Runner-123")
           + _attr("userAccountControl", 4096)
           + _attr("servicePrincipalName", "HOST/CERTIFRIEDPC", "RestrictedKrbHost/CERTIFRIEDPC")
           + _attr("dnsHostName", "meereen.essos.local")
           + "[*] Successfully created account 'CERTIFRIEDPC$' with password 'Made-By-Runner-123'\n")
UPDATED = ("[*] Updating user 'DESKTOP-ABC12345$':\n" + _attr("sAMAccountName", "winterfell")
           + "[*] Successfully updated 'DESKTOP-ABC12345$'\n")
CLEARED = ("[*] Updating user 'DESKTOP-ABC12345$':\n" + _attr("servicePrincipalName", "*DELETED*")
           + "[*] Successfully updated 'DESKTOP-ABC12345$'\n")


def test_the_vectors_are_certipys():
    r = _req(adaccount.Action.read)
    assert adaccount.render_command(r) == (
        f"certipy account read -u jon.snow@{DOMAIN} -dc-ip {DC} -timeout 5 -user DESKTOP-ABC12345$ -p ********")
    renamed = _req(adaccount.Action.update, sam="winterfell")
    assert adaccount.render_command(renamed).endswith("-user DESKTOP-ABC12345$ -sam winterfell -p ********")
    cleared = _req(adaccount.Action.update, spns=[])
    assert adaccount.render_command(cleared).endswith("-user DESKTOP-ABC12345$ -spns  -p ********")
    assert adaccount.build_argv(cleared)[-4:-2] == ["-spns", ""]
    set_dns = _req(adaccount.Action.update, dns="")
    assert adaccount.build_argv(set_dns)[-4:-2] == ["-dns", ""]
    made = _req(adaccount.Action.create, user="certifriedpc$", dns="meereen.essos.local",
                computer_password="Made-By-Runner-123")
    argv = adaccount.build_argv(made)
    assert argv[:3] == ["certipy", "account", "create"] and argv[-6:] == [
        "-pass", "Made-By-Runner-123", "-dns", "meereen.essos.local", "-p", "P@ss"]
    assert adaccount.render_command(made).count("********") == 2      # the login and the new password
    assert "Made-By-Runner" not in adaccount.render_command(made)
    with_spns = _req(adaccount.Action.create, user="rbcd01$", spns=["HOST/rbcd01", "RestrictedKrbHost/rbcd01"],
                     computer_password="x")
    assert adaccount.build_argv(with_spns)[-4:-2] == ["-spns", "HOST/rbcd01,RestrictedKrbHost/rbcd01"]
    hashed = _req(adaccount.Action.read, password=None, nt_hash="a" * 32)
    assert adaccount.build_argv(hashed)[-2:] == ["-hashes", f"aad3b435b51404eeaad3b435b51404ee:{'a' * 32}"]
    plain = _req(adaccount.Action.read, ldap_scheme="ldap")
    argv = adaccount.build_argv(plain)
    assert argv[argv.index("-ldap-scheme"):argv.index("-ldap-scheme") + 2] == ["-ldap-scheme", "ldap"]
    one_of_each = {
        adaccount.Action.read: _req(adaccount.Action.read),
        adaccount.Action.create: _req(adaccount.Action.create, user="pc$", computer_password="x"),
        adaccount.Action.update: _req(adaccount.Action.update, sam="winterfell"),
    }
    for action, request in one_of_each.items():
        assert request.action_class() is (
            ActionClass.auth_traverse if action in adaccount.READS else ActionClass.intrusive), action


def test_what_the_request_refuses():
    import pytest
    base = {k: v for k, v in _base(action="read").items() if k != "credential_id"}
    base["password"] = "P@ss"
    adaccount.AccountRequest(**base)                                  # the base itself is accepted
    for bad in ({"action": "delete"}, {"action": "read", "sam": "x"}, {"action": "read", "dns": ""},
                {"action": "update"}, {"action": "update", "sam": "DESKTOP-ABC12345$"},
                {"action": "update", "computer_password": "x"}, {"action": "create", "user": "certifriedpc"},
                {"action": "create", "sam": "x", "computer_password": "p"},
                {"action": "update", "spns": ["HOST/a b"]},
                {"action": "update", "dns": "meereen essos"},
                {"action": "update", "sam": "winter fell"},
                {"action": "update", "sam": "a" * 21},
                {"action": "read", "dc_ip": "dc01.corp.example"}, {"action": "read", "user": "a b"},
                {"action": "read", "ldap_scheme": "tls"}, {"action": "read", "password": None},
                {"action": "read", "password": None, "nt_hash": "a" * 32, "aes_key": "b" * 32},
                {"action": "read", "password": None, "use_ccache": True}):
        with pytest.raises(ValueError):
            adaccount.AccountRequest(**{**base, **bad})
    with pytest.raises(ValueError):   # a create has no password to give until the runner makes one
        adaccount.build_argv(_req(adaccount.Action.create, user="certifriedpc$"))


def test_the_parsers_read_certipys_own_lines():
    read = adaccount.parse_read(READ)
    assert read == {
        "action": "read", "found": True, "sam": "DESKTOP-ABC12345$", "dns": "DESKTOP-ABC12345.north.sevenkingdoms.local",
        "upn": "", "sid": "S-1-5-21-638448100-4005671799-261795860-1127",
        "dn": "CN=DESKTOP-ABC12345,CN=Computers,DC=north,DC=sevenkingdoms,DC=local", "cn": "DESKTOP-ABC12345",
        "name": "DESKTOP-ABC12345", "created": "2026-12-10T10:00:00+00:00", "changed": "",
        "uac": 4096, "spns": ["HOST/DESKTOP-ABC12345", "RestrictedKrbHost/DESKTOP-ABC12345"], "error": None}
    missing = adaccount.parse_read("[-] Could not find user 'ghost'\n")
    assert missing["found"] is False and missing["error"] == "Could not find user 'ghost'"
    assert adaccount.parse_read("[*] something else\n")["error"]

    created = adaccount.parse_create(CREATED)
    assert created == {"action": "create", "created": True, "account": "CERTIFRIEDPC$",
                       "computer_password": "Made-By-Runner-123", "dns": "meereen.essos.local",
                       "spns": ["HOST/CERTIFRIEDPC", "RestrictedKrbHost/CERTIFRIEDPC"], "error": None}
    refused = adaccount.parse_create("[-] User 'jon.snow' doesn't have the right to create a machine account\n")
    assert refused["created"] is False and refused["computer_password"] is None and "right to create" in refused["error"]
    quota = adaccount.parse_create("[-] Machine account quota exceeded for 'jon.snow'\n")
    assert "quota exceeded" in quota["error"]

    updated = adaccount.parse_update(UPDATED)
    assert updated == {"action": "update", "updated": True, "account": "DESKTOP-ABC12345$",
                       "cleared": [], "set": ["sAMAccountName"], "error": None}
    cleared = adaccount.parse_update(CLEARED)
    assert cleared["cleared"] == ["servicePrincipalName"] and cleared["set"] == []
    denied = adaccount.parse_update(
        "[*] Updating user 'DESKTOP-ABC12345$':\n  sAMAccountName                       winterfell\n"
        "[-] User 'jon.snow' doesn't have permission to update these attributes on 'DESKTOP-ABC12345$'\n")
    assert denied["updated"] is False and "permission to update" in denied["error"] and denied["set"] == []


def test_the_way_back_is_written_down():
    renamed = _req(adaccount.Action.update, sam="winterfell")
    back = adaccount.revert_command(renamed, {"sam": "DESKTOP-ABC12345$", "dns": "pc.north.sevenkingdoms.local",
                                              "spns": ["HOST/pc"]})
    assert back == (f"certipy account update -u jon.snow@{DOMAIN} -dc-ip {DC} -timeout 5 -user winterfell "
                    "-sam DESKTOP-ABC12345$ -p ********")
    cleared = _req(adaccount.Action.update, spns=[])
    assert adaccount.revert_command(cleared, {"sam": "DESKTOP-ABC12345$", "dns": "", "spns": ["HOST/pc", "W/pc"]}).endswith(
        "-user DESKTOP-ABC12345$ -spns HOST/pc,W/pc -p ********")
    # an account that could not be read has nothing to put back
    assert adaccount.revert_command(cleared, {}) == ""
    assert adaccount.revert_command(_req(adaccount.Action.read), {"sam": "x"}) == ""


def _answers(request) -> list[str]:
    if request.action is adaccount.Action.read:
        return [READ]
    if request.action is adaccount.Action.create:
        return [CREATED]
    return [READ, CLEARED if request.spns is not None else UPDATED]


def test_through_the_stack(settings, runner):
    calls: list = []

    async def answer(request):
        calls.append(request)
        outs = _answers(request)
        # the real runner reads the account first on an update, in the same job
        if request.action is adaccount.Action.update:
            held = adaccount.parse_read(outs[0])
            result = adaccount.parse_account(request, outs[1])
            result["before"] = adaccount._before_of(held)
            result["renamed_to"] = request.sam or ""
            result["manual_revert"] = adaccount.revert_command(request, result["before"])
        else:
            result = adaccount.parse_account(request, outs[0])
        return result
    runner.run_ad_account = answer
    c = client(settings, runner)
    sign_in(c)
    c.harness.loot.unlock(PASSPHRASE)
    cred = _login(c)

    def run(body, **extra):
        made = c.post("/api/ad_account", json={"action": "read", "dc_ip": DC, "username": "jon.snow",
                                               "domain": DOMAIN, "user": "DESKTOP-ABC12345$",
                                               "credential_id": cred, **body}, headers=_h(c))
        assert made.status_code == 200, made.text
        plan = made.json()
        c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
        settle(c, plan["id"])
        return c.get(f"/api/plans/{plan['id']}").json()

    read = run({})
    assert read["status"] == "done" and read["action_class"] == "auth_traverse", read.get("note")
    assert read["steps"][0]["result"]["spns"] == ["HOST/DESKTOP-ABC12345", "RestrictedKrbHost/DESKTOP-ABC12345"]
    assert read["steps"][0]["result"]["sid"].endswith("-1127")

    renamed = run({"action": "update", "sam": "winterfell"})
    assert renamed["status"] == "done" and renamed["action_class"] == "intrusive", renamed.get("note")
    result = renamed["steps"][0]["result"]
    assert result["updated"] and result["left_so"] and result["before"]["sam"] == "DESKTOP-ABC12345$"
    assert "RENAMED from DESKTOP-ABC12345$ to winterfell" in renamed["note"]
    assert "-user winterfell -sam DESKTOP-ABC12345$ -p ********" in renamed["note"]
    assert "Changed, and left so on purpose" in renamed["note"]

    cleared = run({"action": "update", "spns": []})
    assert cleared["steps"][0]["result"]["cleared"] == ["servicePrincipalName"]
    assert "were set to none (they were: HOST/DESKTOP-ABC12345, RestrictedKrbHost/DESKTOP-ABC12345)" in cleared["note"]
    assert "-spns HOST/DESKTOP-ABC12345,RestrictedKrbHost/DESKTOP-ABC12345 -p ********" in cleared["note"]

    created = run({"action": "create", "user": "certifriedpc$", "dns": "meereen.essos.local"})
    assert created["status"] == "done", created.get("note")
    got = created["steps"][0]["result"]
    assert got["created"] and got["account"] == "CERTIFRIEDPC$" and got["password_stored"] and got["left_in_domain"]
    assert "computer_password" not in got and "Made-By-Runner" not in str(created)
    assert "is LEFT THERE" in created["note"] and "addcomputer, operation delete" in created["note"]
    stored = [i for i in c.harness.loot.items.values() if (i.account or "").lower() == "certifriedpc$"]
    assert stored and stored[0].realm == DOMAIN
    assert c.harness.loot.reveal([stored[0].id], "t")[0]["value"] == "Made-By-Runner-123"
    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    assert "Made-By-Runner" not in evidence + state            # the depot (encrypted) and nowhere else
    assert LOGIN not in evidence + state + str(created) + str(renamed)
    artifacts = [p.read_text(encoding="utf-8") for p in Path(c.harness.dir).rglob("ad_account.txt")]
    assert any("Computer account creation (certipy account create)" in a and "Made-By-Runner" not in a
               for a in artifacts)
    assert any("to put it back:" in a for a in artifacts)

    asked = [r for r in calls if r.action is adaccount.Action.update]
    assert asked[0].dc_ip == DC and asked[0].sam == "winterfell" and asked[0].computer_password is None
    assert all(r.password == LOGIN for r in calls)


def test_the_scope_gates_the_dc_and_the_assistant_can_ask(settings, runner):
    with client(settings, runner) as c:
        sign_in(c)
        c.harness.loot.unlock(PASSPHRASE)
        cred = _login(c)
        body = {"action": "read", "dc_ip": DC, "username": "jon.snow", "domain": DOMAIN,
                "user": "DESKTOP-ABC12345$", "credential_id": cred}
        outside = c.post("/api/ad_account", json={**body, "dc_ip": "192.0.2.9"}, headers=_h(c)).json()
        assert outside["status"] in ("blocked", "pending_approval") and "scope" in outside
        assert c.post("/api/ad_account", json={**body, "action": "delete"}, headers=_h(c)).status_code == 422
        # the API has no field for a new account's password: the runner makes it, and a body that
        # tries to give one is ignored rather than honoured (the plan carries no password)
        given = c.post("/api/ad_account", json={**body, "action": "create", "user": "certifriedpc$",
                                                "computer_password": "chosen-by-callers"}, headers=_h(c)).json()
        assert "chosen-by-callers" not in str(given)
        asked = call(c, mcp_session(c), "ad_account", {"action": "update", "dc_ip": DC, "username": "jon.snow",
                                                        "domain": DOMAIN, "user": "DESKTOP-ABC12345$",
                                                        "credential_id": cred, "spns": []})
        assert asked["plan_id"] and asked["status"] == "pending_approval", asked
        bad = call(c, mcp_session(c), "ad_account", {"action": "update", "dc_ip": DC, "username": "jon.snow",
                                                     "domain": DOMAIN, "user": "DESKTOP-ABC12345$",
                                                     "credential_id": "nope"})
        assert "error" in bad and FakeRunner


# -- the runner job itself: the real coroutine, the tool's output faked -----------------------------
class _FakeProc:
    def __init__(self, text: str):
        self.returncode = 0
        self._out = text.encode("utf-8")

    async def communicate(self):
        return self._out, b""


def _runner_client(settings, monkeypatch, answer):
    """The runner's own app, with the process launch replaced by `answer(argv, cwd) -> text`."""
    import turboharness.runner as runner_module
    from turboharness.runner import create_runner_app

    async def fake_exec(*argv, **kwargs):
        return _FakeProc(answer(list(argv), kwargs["cwd"]))

    monkeypatch.setattr(runner_module.asyncio, "create_subprocess_exec", fake_exec)
    locked = {"locked": True, "selected": "10.213.77.0/24", "interface": "eth1", "problem": "", "generation": 1}

    async def gate():
        return locked

    async def table():
        return [{"dst": "10.213.77.0/24", "dev": "eth1"}]

    return create_runner_app(settings, gate=gate, routes=table)


def _finish(c, path, body):
    posted = c.post(path, json=body)
    assert posted.status_code == 200, posted.text
    for _ in range(200):
        state = c.get(f"/jobs/{posted.json()['id']}").json()
        if state["status"] != "running":
            break
    return state


def test_the_runner_reads_before_it_changes_and_names_the_way_back(settings, monkeypatch):
    from fastapi.testclient import TestClient
    seen: list[list[str]] = []

    def answer(argv, cwd):
        seen.append(argv)
        return UPDATED if "-sam" in argv else READ

    with TestClient(_runner_client(settings, monkeypatch, answer)) as c:
        state = _finish(c, "/ad_account", {
            "action": "update", "dc_ip": DC, "username": "jon.snow", "domain": DOMAIN,
            "user": "DESKTOP-ABC12345$", "sam": "winterfell", "password": "P@ss"})
    assert state["status"] == "done", state.get("stderr")
    assert seen[0][:3] == ["certipy", "account", "read"] and "-sam" not in seen[0]
    assert seen[1][:3] == ["certipy", "account", "update"] and seen[1][seen[1].index("-sam") + 1] == "winterfell"
    got = state["ad_account"]
    assert got["updated"] and got["renamed_to"] == "winterfell"
    assert got["before"] == {"sam": "DESKTOP-ABC12345$", "dns": "DESKTOP-ABC12345.north.sevenkingdoms.local",
                             "spns": ["HOST/DESKTOP-ABC12345", "RestrictedKrbHost/DESKTOP-ABC12345"]}
    assert got["manual_revert"].endswith("-user winterfell -sam DESKTOP-ABC12345$ -p ********")
    assert got["change"]["reverted"] is False and got["left_open"] and got["change"]["object"] == "DESKTOP-ABC12345$"
    assert "P@ss" not in " ".join(state["argv"]) and "P@ss" not in str(got)


def test_the_runner_makes_the_new_accounts_password_and_hands_only_the_name_back(settings, monkeypatch):
    seen: list[list[str]] = []

    def answer(argv, cwd):
        seen.append(argv)
        password = argv[argv.index("-pass") + 1]
        return CREATED.replace("Made-By-Runner-123", password)

    with TestClient(_runner_client(settings, monkeypatch, answer)) as c:
        state = _finish(c, "/ad_account", {
            "action": "create", "dc_ip": DC, "username": "jon.snow", "domain": DOMAIN,
            "user": "certifriedpc$", "dns": "meereen.essos.local", "password": "P@ss"})
    assert state["status"] == "done", state.get("stderr")
    made = seen[0][seen[0].index("-pass") + 1]
    assert made and made != "P@ss" and len(made) >= 24
    assert state["ad_account"]["created"] and state["ad_account"]["computer_password"] == made
    assert state["ad_account"]["account"] == "CERTIFRIEDPC$" and state["ad_account"]["left_open"]
    assert "addcomputer.py" in state["ad_account"]["manual_revert"]
    assert made not in " ".join(state["argv"]) and "P@ss" not in " ".join(state["argv"])   # the job's command is masked


def test_the_runner_does_not_change_an_account_it_could_not_read(settings, monkeypatch):
    seen: list[list[str]] = []

    def answer(argv, cwd):
        seen.append(argv)
        return "[-] Could not find user 'ghost$'\n"

    with TestClient(_runner_client(settings, monkeypatch, answer)) as c:
        state = _finish(c, "/ad_account", {
            "action": "update", "dc_ip": DC, "username": "jon.snow", "domain": DOMAIN,
            "user": "ghost$", "spns": [], "password": "P@ss"})
    assert state["status"] == "failed" and len(seen) == 1 and seen[0][2] == "read"
    assert "Could not find user" in state["stderr"] or "could not be read" in state["stderr"]
