"""The SMB share spider: classification + parsing + argv masking, and the acting path end to end
(auth_traverse plan, reveal-in, interesting-file findings on the plan, no depot write, no secret
in the log). Read-only: the module never downloads, so there are no file contents to protect."""

from __future__ import annotations

from turboharness.tools import spider

# importing the API registers the spider acting descriptor (via create_spider)
from turboharness.api import app as _app  # noqa: F401

from test_api import PASSPHRASE, client, sign_in
from test_mission import settle


# -- the tool module ---------------------------------------------------------------------------

def test_classify_buckets():
    assert spider.classify("IT/vault.kdbx")[0] is spider.Severity.high
    assert spider.classify("u/.ssh/id_rsa")[0] is spider.Severity.high
    assert spider.classify("web/web.config")[0] is spider.Severity.high
    assert spider.classify("x/password_backup.txt")[0] is spider.Severity.high
    assert spider.classify("scripts/deploy.ps1")[0] is spider.Severity.medium
    assert spider.classify("share/holiday.jpg") is None
    assert spider.classify("readme.txt") is None


def test_parse_sorts_high_first_and_sanitises():
    index = {
        "NETLOGON": {"logon.bat": {"size": "1.0 KB"}, "pic.png": {"size": "2 MB"}},
        "Users$": {"admin/id_rsa": {"size": "3 KB"}, "admin/vault.kdbx": {"size": "5 KB"}},
    }
    files = spider.parse_spider(index, host="10.0.0.5")
    assert [f["severity"] for f in files] == ["high", "high", "medium"]  # high before medium
    assert all(f["host"] == "10.0.0.5" for f in files)
    # a control character in a path is stripped before it can reach a log
    dirty = spider.parse_spider({"S": {"a/\x00evil.kdbx": {"size": "1 KB"}}})
    assert dirty and "\x00" not in dirty[0]["path"]


def test_argv_masks_secret_and_is_read_only():
    req = spider.SpiderRequest(domain="corp.example", username="alice", target="10.0.0.5", password="pw!")
    argv = spider.build_argv(req, output_folder="/work")
    assert argv[-4:] == ["-M", "spider_plus", "-o", "OUTPUT_FOLDER=/work"]
    assert "pw!" not in spider.render_command(req) and "********" in spider.render_command(req)
    # the read-only guard: any output folder that would smuggle a DOWNLOAD option is refused
    try:
        spider.build_argv(req, output_folder="/tmp/DOWNLOAD_me")
    except ValueError as exc:
        assert "download" in str(exc).lower()
    else:
        raise AssertionError("an output folder containing DOWNLOAD must be refused")


def test_target_must_be_an_ip():
    try:
        spider.SpiderRequest(domain="corp.example", username="a", target="fileserver.corp.example", password="x")
    except ValueError as exc:
        assert "IP" in str(exc)
    else:
        raise AssertionError("a hostname target should be rejected")


# -- the acting path end to end ----------------------------------------------------------------

def _add_login(c, value="Sp1der-Login!") -> str:
    return c.post("/api/loot", json={"kind": "password", "value": value, "account": "alice",
                                     "realm": "corp.example"}, headers={"X-Operator-Token": c.token}).json()["id"]


def test_spider_is_auth_traverse_records_findings_and_writes_no_loot(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    h = {"X-Operator-Token": c.token}
    c.harness.loot.unlock(PASSPHRASE)
    cid = _add_login(c)
    before = len(c.harness.loot.items)

    created = c.post("/api/spider", json={"target": "10.213.77.11", "domain": "corp.example",
                                          "username": "alice", "credential_id": cid}, headers=h)
    assert created.status_code == 200, created.text
    plan = created.json()
    assert plan["kind"] == "spider" and plan["action_class"] == "auth_traverse"
    assert plan["targets"] == ["10.213.77.11/32"]

    if plan["status"] == "pending_approval":
        c.post(f"/api/plans/{plan['id']}/approve", headers=h)
    settle(c, plan["id"])
    done = c.get(f"/api/plans/{plan['id']}").json()
    assert done["status"] == "done", done.get("note") or done["steps"][0].get("error")
    result = done["steps"][0]["result"]
    assert result["interesting"] == 2 and result["high"] == 1 and result["medium"] == 1
    assert any(f["path"] == "admin/vault.kdbx" and f["severity"] == "high" for f in result["files"])

    assert runner.spiders[0].target == "10.213.77.11" and runner.spiders[0].password == "Sp1der-Login!"
    # the spider finds files, it does not read them: no new depot items
    assert len(c.harness.loot.items) == before


def test_spider_does_not_leak_the_login_secret(settings, runner):
    c = client(settings, runner)
    sign_in(c)
    h = {"X-Operator-Token": c.token}
    c.harness.loot.unlock(PASSPHRASE)
    cid = _add_login(c, value="Sp1der-Secret-77")
    plan = c.post("/api/spider", json={"target": "10.213.77.11", "domain": "corp.example",
                                       "username": "alice", "credential_id": cid}, headers=h).json()
    if plan["status"] == "pending_approval":
        c.post(f"/api/plans/{plan['id']}/approve", headers=h)
    settle(c, plan["id"])

    evidence = (c.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")
    state = (c.harness.dir / "state.json").read_text(encoding="utf-8")
    assert "Sp1der-Secret-77" not in evidence and "Sp1der-Secret-77" not in state
    step = c.get(f"/api/plans/{plan['id']}").json()["steps"][0]
    assert step["acting"]["credential_id"] == cid and "password" not in step["acting"]
    assert "********" in step["command"] and "Sp1der-Secret-77" not in step["command"]
