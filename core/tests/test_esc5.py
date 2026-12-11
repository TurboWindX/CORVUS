"""ESC5, the golden certificate: the three argument vectors are the ones certipy documents (checked
by the tool-usage manifest), the parsers read certipy's own lines, the runner takes each file only
from where the tool said it wrote it and only inside its workspace, both certificates reach the
depot and nothing else, and the plan says what was written on the CA host."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from turboharness.api import app as _app  # noqa: F401
from turboharness.policy.scope import ActionClass
from turboharness.runner import create_runner_app
from turboharness.tools import esc5

from conftest import FakeRunner
from test_api import PASSPHRASE, call, client, mcp_session, sign_in
from test_mission import settle

LOGIN = "Khal-Dr0go-P@ss"
CA_HOST, DC = "10.213.77.23", "10.213.77.12"
DOMAIN = "essos.local"
CA_KEY = b"\x05\x04not-a-pfx-the-ca-key"
FORGED = b"\x05\x04not-a-pfx-forged"
TEMPLATE = b"\x05\x04not-a-pfx-template"
CCACHE = base64.b64encode(b"\x05\x04not-a-real-cache").decode("ascii")

BACKUP_OUT = (
    "[*] Creating new service for backup operation\n[*] Creating backup\n[*] Got certificate and private key\n"
    "[*] Backed up original PFX/P12 to 'pfx.p12'\n"
    "[*] Wrote certificate and private key to 'ESSOS-CA.pfx'\n[*] Cleaning up\n")
REQ_OUT = "[*] Wrote certificate and private key to 'ca_template.pfx'\n"
FORGE_OUT = "[*] Saving forged certificate and private key to 'forged.pfx'\n[*] Wrote forged certificate and private key to 'forged.pfx'\n"


def _req(**extra) -> esc5.Esc5Request:
    return esc5.Esc5Request(**{"ca": "ESSOS-CA", "ca_host": CA_HOST, "dc_ip": DC, "domain": DOMAIN,
                               "username": "khal.drogo", "upn": "administrator@essos.local",
                               "password": LOGIN, **extra})


def test_the_three_vectors_are_certipys():
    backup = esc5.build_backup_argv(_req())
    assert backup == ["certipy", "ca", "-ca", "ESSOS-CA", "-backup", "-u", "khal.drogo@essos.local",
                      "-dc-ip", DC, "-target-ip", CA_HOST, "-timeout", "10", "-p", LOGIN]
    masked = esc5.build_backup_argv(_req(), mask=True)
    assert masked[-1] == "********" and LOGIN not in " ".join(masked)
    assert esc5.render_command(_req()).startswith("certipy ca -ca ESSOS-CA -backup -u khal.drogo@essos.local")
    template = esc5.build_template_argv(_req(), mask=True)
    assert template[:3] == ["certipy", "req", "-u"] and template[template.index("-template") + 1] == "User"
    assert template[template.index("-out") + 1] == "ca_template" and template[-1] == "********"
    forge = esc5.build_forge_argv("work/ESSOS-CA.pfx", _req(), template_path="work/ca_template.pfx")
    assert forge == ["certipy", "forge", "-ca-pfx", "work/ESSOS-CA.pfx", "-upn",
                     "administrator@essos.local", "-template", "work/ca_template.pfx", "-out", "forged.pfx"]
    assert "-template" not in esc5.build_forge_argv("work/ESSOS-CA.pfx", _req())
    plain = esc5.build_template_argv(_req(template=""), mask=True)
    assert "-template" not in plain or plain[plain.index("-template") + 1] == ""   # "" names no template
    hashed = esc5.build_backup_argv(_req(password=None, nt_hash="a" * 32), mask=True)
    assert hashed[-2:] == ["-hashes", "********"]
    kerb = esc5.build_backup_argv(_req(password=None, ccache_b64=CCACHE), mask=True)
    assert kerb[-2:] == ["-k", "-no-pass"] and kerb[-4] != "-p"
    assert _req().action_class() is ActionClass.intrusive


def test_what_the_request_refuses():
    _req()
    for bad in ({"ca": "ESSOS;CA"}, {"template": "User/x"}, {"ca_host": "braavos.essos.local"},
                {"dc_ip": "10.0.0.999"}, {"upn": "administrator"}, {"upn": "administrator@north.sevenkingdoms.local"},
                {"upn": "Administrator@Essos.Local!"}, {"timeout": 0}, {"password": None},
                {"password": None, "nt_hash": "a" * 32, "aes_key": "b" * 32}, {"use_ccache": True},
                {"ccache_b64": "bm90IGEgY2FjaGU="}, {"password": ""}):
        with pytest.raises(ValidationError):
            _req(**bad)
    with pytest.raises(ValidationError):
        esc5.Esc5Spec(ca="ESSOS-CA", ca_host=CA_HOST, dc_ip=DC, domain=DOMAIN, username="khal.drogo",
                      upn="administrator@essos.local", credential_id="not an id")


def test_the_parsers_read_certipys_own_lines():
    done = esc5.parse_backup(BACKUP_OUT)
    assert done == {"backed_up": True, "key_path": "ESSOS-CA.pfx", "cleaned_up": True, "error": None}
    unfinished = esc5.parse_backup(BACKUP_OUT.replace("[*] Cleaning up\n", ""))
    assert unfinished["backed_up"] and unfinished["cleaned_up"] is False
    refused = esc5.parse_backup("[-] Failed to create service: access denied\n")
    assert refused["backed_up"] is False and "access denied" in refused["error"]
    nothing = esc5.parse_backup("[*] Creating backup\n[-] Could not find the certificate and private key. "
                                "This most likely means that the backup failed\n")
    assert "most likely means that the backup failed" in nothing["error"]
    assert esc5.parse_template_request(REQ_OUT) == {"issued": True, "template_path": "ca_template.pfx",
                                                    "pending": None, "error": None}
    pending = esc5.parse_template_request("[*] Request ID is 7\n[-] Certificate request failed\n")
    assert pending["issued"] is False and "request 7" in pending["error"]
    assert esc5.parse_forge(FORGE_OUT) == {"forged": True, "forged_path": "forged.pfx", "error": None}
    failed = esc5.parse_forge("[-] Certificate forgery failed: no key\n")
    assert failed["forged"] is False and "Certificate forgery failed" in failed["error"]


def test_a_file_is_taken_only_from_inside_the_workspace(tmp_path):
    (tmp_path / "ESSOS-CA.pfx").write_bytes(CA_KEY)
    outside = tmp_path.parent / "outside-esc5.pfx"
    outside.write_bytes(b"x")
    try:
        inside = esc5.file_inside(tmp_path, "ESSOS-CA.pfx")
        assert inside is not None and esc5.file_b64(inside) == base64.b64encode(CA_KEY).decode()
        assert esc5.file_inside(tmp_path, str(outside)) is None          # an absolute path outside
        assert esc5.file_inside(tmp_path, "../outside-esc5.pfx") is None  # a relative one that climbs out
        assert esc5.file_inside(tmp_path, "C:\\Windows\\Tasks\\certipy.pfx") is None
        assert esc5.file_inside(tmp_path, "missing.pfx") is None and esc5.file_b64(None) is None
    finally:
        outside.unlink()


def test_the_change_record_names_what_the_backup_wrote():
    record = esc5.host_change_record(_req(), cleaned_up=False)
    assert record["kind"] == "ca_backup_service" and record["object"] == CA_HOST
    assert "service named Certipy" in record["value"] and "certipy.pfx" in record["value"]
    assert record["reverted"] is False and "sc.exe delete Certipy" in record["revert_hint"]
    assert esc5.host_change_record(_req(), cleaned_up=True)["reverted"] is True


# -- the runner job: the real coroutine, certipy's output and files faked ----------------------------
class _Proc:
    returncode = 0

    def __init__(self, text: str):
        self._out = text.encode("utf-8")

    async def communicate(self):
        return self._out, b""


def _runner(settings, monkeypatch, runs: dict, *, cleaned: bool = True):
    import turboharness.runner as runner_module

    async def fake_exec(*argv, **kwargs):
        from pathlib import Path
        step = argv[1]
        runs.setdefault("calls", []).append(list(argv))
        if step == "ca":
            if runs.get("refuse_backup"):
                return _Proc("[-] Failed to create service: access denied\n")
            Path(kwargs["cwd"], "ESSOS-CA.pfx").write_bytes(CA_KEY)
            return _Proc(BACKUP_OUT if cleaned else BACKUP_OUT.replace("[*] Cleaning up\n", ""))
        if step == "req":
            Path(kwargs["cwd"], "ca_template.pfx").write_bytes(TEMPLATE)
            return _Proc(REQ_OUT)
        assert step == "forge", argv
        runs["forge_argv"] = list(argv)
        # the forged file is written where the tool was told to, and the job reads it back from there
        Path(kwargs["cwd"], "forged.pfx").write_bytes(FORGED)
        return _Proc(FORGE_OUT)

    monkeypatch.setattr(runner_module.asyncio, "create_subprocess_exec", fake_exec)
    locked = {"locked": True, "selected": "10.213.77.0/24", "interface": "eth1", "problem": "", "generation": 1}

    async def gate():
        return locked

    async def table():
        return [{"dst": "10.213.77.0/24", "dev": "eth1"}]

    return create_runner_app(settings, gate=gate, routes=table)


BODY = {"ca": "ESSOS-CA", "ca_host": CA_HOST, "dc_ip": DC, "domain": DOMAIN, "username": "khal.drogo",
        "upn": "administrator@essos.local", "password": LOGIN}


def _finish(c, body):
    posted = c.post("/esc5", json=body)
    assert posted.status_code == 200, posted.text
    for _ in range(200):
        state = c.get(f"/jobs/{posted.json()['id']}").json()
        if state["status"] != "running":
            break
    return state


def test_the_runner_runs_the_three_steps_and_hands_both_certificates_back(settings, monkeypatch):
    runs: dict = {}
    with TestClient(_runner(settings, monkeypatch, runs)) as c:
        state = _finish(c, BODY)
    assert state["status"] == "done", state.get("stderr")
    backup, template, forge = runs["calls"]
    assert backup[1] == "ca" and "-backup" in backup and LOGIN in backup     # the real argv, the secret in it
    assert template[1] == "req" and forge[1] == "forge" and LOGIN not in forge  # forge is offline: no login
    assert forge[forge.index("-ca-pfx") + 1].endswith("ESSOS-CA.pfx")
    assert forge[forge.index("-template") + 1].endswith("ca_template.pfx")
    got = state["esc5"]
    assert base64.b64decode(got["ca_key_b64"]) == CA_KEY and base64.b64decode(got["forged_b64"]) == FORGED
    assert got["backed_up"] and got["forged"] and got["cleaned_up"] and got["template"] == "User"
    assert got["change"]["kind"] == "ca_backup_service" and got["change"]["reverted"] is True
    assert LOGIN not in " ".join(state["argv"]) and LOGIN not in str(got)     # the job's command is masked


def test_the_runner_stops_at_the_first_step_that_failed(settings, monkeypatch):
    runs: dict = {"refuse_backup": True}
    with TestClient(_runner(settings, monkeypatch, runs)) as c:
        state = _finish(c, BODY)
    assert state["status"] == "failed" and "access denied" in state["stderr"]
    assert len(runs["calls"]) == 1 and "esc5" not in state or state["esc5"] == {}


def test_the_runner_says_when_the_tools_clean_up_was_not_seen(settings, monkeypatch):
    runs: dict = {}
    with TestClient(_runner(settings, monkeypatch, runs, cleaned=False)) as c:
        state = _finish(c, {**BODY, "template": ""})
    assert state["status"] == "done", state.get("stderr")
    assert state["esc5"]["cleaned_up"] is False and state["esc5"]["change"]["reverted"] is False
    assert "-template" not in runs["forge_argv"] and len(runs["calls"]) == 2


# -- through the stack ------------------------------------------------------------------------------
def _h(c):
    return {"X-Operator-Token": c.token}


def _login(c) -> str:
    return c.post("/api/loot", json={"kind": "password", "value": LOGIN, "account": "khal.drogo",
                                     "realm": DOMAIN}, headers=_h(c)).json()["id"]


def _answer(request) -> dict:
    return {"ca": request.ca, "upn": request.upn, "backed_up": True, "forged": True, "template": request.template,
            "cleaned_up": True,
            "ca_key_b64": base64.b64encode(CA_KEY).decode(), "forged_b64": base64.b64encode(FORGED).decode(),
            "change": esc5.host_change_record(request, True)}


def test_through_the_stack(settings, runner):
    async def answer(request):
        return _answer(request)
    runner.run_esc5 = answer
    with client(settings, runner) as c:
        sign_in(c)
        c.harness.loot.unlock(PASSPHRASE)
        made = c.post("/api/esc5", json={**BODY, "credential_id": _login(c)}, headers=_h(c))
        assert made.status_code == 200, made.text
        plan = made.json()
        assert plan["status"] in ("pending_approval", "approved") and plan["action_class"] == "intrusive"
        assert "********" in plan["steps"][0]["command"] and LOGIN not in str(plan)
        assert {CA_HOST + "/32", DC + "/32"} <= set(plan["targets"]) and len(plan["scope"]) == 2
        c.post(f"/api/plans/{plan['id']}/approve", headers=_h(c))
        settle(c, plan["id"])
        done = c.get(f"/api/plans/{plan['id']}").json()
        assert done["status"] == "done", done.get("note")
        got = done["steps"][0]["result"]
        assert got["ca_key_stored"] and got["forged_stored"] and got["cleaned_up"] and got["left_on_host"] == []
        assert "b64" not in str(got).replace("ccache_b64", "") and "not-a-pfx" not in str(done)
        assert "private key of the certificate authority ESSOS-CA is in the depot" in done["note"]
        assert "cert_auth on administrator@essos.local" in done["note"] and "renewed" in done["note"]
        certs = [i for i in c.harness.loot.items.values() if i.kind.value == "certificate"]
        assert {i.account for i in certs} == {"ESSOS-CA (CA key)", "administrator"}
        evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
        state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
        artifacts = "".join(p.read_text(encoding="utf-8") for p in Path(c.harness.dir).rglob("esc5.txt"))
        for text in (evidence, state, artifacts, str(done)):
            assert LOGIN not in text and "not-a-pfx" not in text
        assert "written on the host: a service named Certipy" in artifacts
        # a second run for another account, the clean-up not seen
        async def again(request):
            return {**_answer(request), "cleaned_up": False, "forged": False, "forged_b64": None}
        runner.run_esc5 = again
        again = c.post("/api/esc5", json={**BODY, "upn": "daenerys.targaryen@essos.local",
                                          "credential_id": _login(c)}, headers=_h(c)).json()
        c.post(f"/api/plans/{again['id']}/approve", headers=_h(c))
        settle(c, again["id"])
        second = c.get(f"/api/plans/{again['id']}").json()
        assert second["steps"][0]["result"]["forged_stored"] is False
        assert "was not seen to finish" in second["note"] and "sc.exe delete Certipy" in second["note"]
        # the scope gates both addresses
        outside = c.post("/api/esc5", json={**BODY, "ca_host": "192.0.2.9", "credential_id": _login(c)},
                         headers=_h(c)).json()
        assert outside["status"] in ("blocked", "pending_approval") and "scope" in outside
        dc_outside = c.post("/api/esc5", json={**BODY, "dc_ip": "192.0.2.9", "credential_id": _login(c)},
                            headers=_h(c)).json()
        assert dc_outside["status"] == "blocked" and "domain controller 192.0.2.9" in dc_outside["note"]
        assert c.post("/api/esc5", json={**BODY, "upn": "administrator", "credential_id": _login(c)},
                      headers=_h(c)).status_code == 422
        asked = call(c, mcp_session(c), "adcs_esc5", {**BODY, "credential_id": _login(c)})
        assert asked.get("plan_id") and asked.get("status") == "pending_approval", asked
        bad = call(c, mcp_session(c), "adcs_esc5", {**BODY, "credential_id": "nope"})
        assert "error" in bad and FakeRunner
