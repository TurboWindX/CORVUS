"""The depot's file routes: the quota an operator sets, and a file item's content as a download
that was checked whole before its first byte."""

import hashlib
import json

import pytest

from turboharness import lootfiles
from turboharness.lootfiles import HEADER

from test_api import PASSPHRASE, sign_in
from test_api import client as make_client


@pytest.fixture
def client(settings, runner):
    return make_client(settings, runner)

def auth(client) -> dict:
    return {"X-Operator-Token": client.token}


def get(client, path: str, **kw):
    return client.get(path, headers=auth(client), **kw)


def post(client, path: str, **kw):
    return client.post(path, headers=auth(client), **kw)


DATA = bytes(range(256)) * 3_000  # 768 KB: a file item, never a value


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ready(client, name: str = "backup.bak", data: bytes = DATA) -> str:
    sign_in(client)
    loot = client.app.state.harness.loot
    assert loot.unlock(PASSPHRASE)
    view, new = loot.add_file([data[i : i + 100_000] for i in range(0, len(data), 100_000)], name=name, kind="pulled",
                              path=r"\\fs01\backups\backup.bak", found_on="10.213.77.20", tool="pull_file",
                              size=len(data), sha256=digest(data))
    assert new
    return view["id"]


# -- the quota ------------------------------------------------------------------------------


def test_the_file_quota_is_read_and_set_by_an_operator(client):
    sign_in(client)
    assert get(client, "/api/loot/files/quota").json() == {
        "quota_gb": 20, "quota_bytes": 20 * 1024 ** 3, "stored_bytes": 0, "files": 0}
    said = post(client, "/api/loot/files/quota", json={"gb": 50})
    assert said.status_code == 200 and said.json()["quota_gb"] == 50
    assert get(client, "/api/loot/files/quota").json()["quota_gb"] == 50
    for bad in ({"gb": 0}, {"gb": -3}, {"gb": "20"}, {"gb": 2.5}, {}):
        assert post(client, "/api/loot/files/quota", json=bad).status_code in (400, 422), bad
    assert get(client, "/api/loot/files/quota").json()["quota_gb"] == 50  # a bad set changes nothing
    kinds = [json.loads(line)["kind"] for line in (client.app.state.harness.dir / "evidence.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    assert kinds.count("depot_file_quota_set") == 1


def test_the_quota_routes_need_the_operator(client):
    # reading it is like reading the listing (numbers, no content); setting it is the operator's
    assert client.get("/api/loot/files/quota").status_code == 200 and client.get("/api/loot/files/quota").json()["quota_gb"] == 20
    assert client.post("/api/loot/files/quota", json={"gb": 5}).status_code == 401


def test_what_is_stored_is_counted_against_the_quota(client):
    loot_id = ready(client)
    usage = get(client, "/api/loot/files/quota").json()
    assert usage["files"] == 1 and usage["stored_bytes"] >= len(DATA)


# -- the download ----------------------------------------------------------------------------


def test_a_file_item_downloads_whole_with_what_it_is(client):
    loot_id = ready(client)
    got = get(client, f"/api/loot/{loot_id}/file")
    assert got.status_code == 200 and got.content == DATA
    assert got.headers["content-length"] == str(len(DATA)) and got.headers["x-th-sha256"] == digest(DATA)
    assert got.headers["content-disposition"] == 'attachment; filename="backup.bak"'
    assert got.headers["cache-control"] == "no-store" and got.headers["content-type"].startswith("application/octet-stream")
    entries = [json.loads(line) for line in (client.app.state.harness.dir / "evidence.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    reads = [e for e in entries if e["kind"] == "loot_file_read"]
    assert len(reads) == 1 and reads[0]["payload"] == {
        "item": loot_id, "name": "backup.bak", "size": len(DATA), "sha256": digest(DATA)}


def test_an_empty_file_downloads_as_nothing(client):
    loot_id = ready(client, data=b"")
    got = get(client, f"/api/loot/{loot_id}/file")
    assert got.status_code == 200 and got.content == b"" and got.headers["content-length"] == "0"


def test_the_download_name_is_the_files_name_and_never_a_path(client):
    loot_id = ready(client, name=r"..\..\windows\system32: evil<name>.dmp")
    got = get(client, f"/api/loot/{loot_id}/file")
    assert got.status_code == 200
    assert got.headers["content-disposition"] == 'attachment; filename="system32_ evil_name_.dmp"'
    loot = client.app.state.harness.loot
    assert loot.items[loot_id].file.name == r"..\..\windows\system32: evil<name>.dmp"  # the item keeps its own name


def test_a_damaged_seal_is_an_error_and_never_a_short_download(client):
    loot_id = ready(client)
    loot = client.app.state.harness.loot
    path = loot._path(loot_id) if hasattr(loot, "_path") else loot.files._path(loot_id)
    raw = bytearray(path.read_bytes())
    raw[HEADER + 4 + 700] ^= 0x01  # one bit, inside the first sealed chunk
    path.write_bytes(bytes(raw))
    got = get(client, f"/api/loot/{loot_id}/file")
    assert got.status_code == 409 and got.content == b'{"detail":"the sealed file would not open: a chunk does not open: the file was changed, moved, or sealed elsewhere"}'
    assert "loot_file_read" not in (client.app.state.harness.dir / "evidence.jsonl").read_text(encoding="utf-8")


def test_a_file_taken_away_cannot_be_downloaded(client):
    loot_id = ready(client)
    assert post(client, f"/api/loot/{loot_id}/delete").status_code == 200
    got = get(client, f"/api/loot/{loot_id}/file")
    assert got.status_code == 404 and "unknown loot item" in got.json()["detail"]


def test_an_item_that_is_not_a_file_has_no_download(client):
    sign_in(client)
    loot = client.app.state.harness.loot
    assert loot.unlock(PASSPHRASE)
    plain = loot.add_manual("password", "Winter-is-coming")
    got = get(client, f"/api/loot/{plain['id']}/file")
    assert got.status_code == 409 and "holds no file" in got.json()["detail"]
    assert get(client, "/api/loot/loot-nosuchitem/file").status_code == 404


def test_nothing_downloads_while_the_depot_is_locked(client):
    loot_id = ready(client)
    client.app.state.harness.loot._key = None
    got = get(client, f"/api/loot/{loot_id}/file")
    assert got.status_code == 423 and "depot locked" in got.text  # refused whole: no bytes leave


def test_the_download_needs_the_operator(client):
    sign_in(client)
    loot = client.app.state.harness.loot
    assert loot.unlock(PASSPHRASE)
    view, _ = loot.add_file([DATA], name="x.bak", size=len(DATA), sha256=digest(DATA))
    token, client.token = client.token, ""
    assert get(client, f"/api/loot/{view['id']}/file").status_code == 401  # no token: a stranger
    client.token = "not-a-token"
    assert get(client, f"/api/loot/{view['id']}/file").status_code == 401  # a wrong one
    client.token = token
    assert get(client, f"/api/loot/{view['id']}/file").content == DATA


def test_a_file_item_is_listed_with_what_it_is_and_never_its_content(client):
    loot_id = ready(client)
    listed = get(client, "/api/loot", params={"kind": "file"}).json()["items"]
    assert [row["id"] for row in listed] == [loot_id]
    assert listed[0]["file"] == {"name": "backup.bak", "size": len(DATA), "sha256": digest(DATA), "kind": "pulled",
                                 "path": r"\\fs01\backups\backup.bak", "mime": ""}
    assert "sealed" not in listed[0] and "value" not in listed[0]
    import base64
    assert base64.b64encode(DATA[:48]).decode() not in json.dumps(listed)


def test_wiping_the_depot_removes_the_files_and_keeps_the_quota_the_operator_set(client):
    loot_id = ready(client)
    assert post(client, "/api/loot/files/quota", json={"gb": 7}).status_code == 200
    assert post(client, "/api/loot/wipe", json={"passphrase": PASSPHRASE}).status_code == 200
    assert get(client, f"/api/loot/{loot_id}/file").status_code == 404
    usage = get(client, "/api/loot/files/quota").json()
    assert usage == {"quota_gb": 7, "quota_bytes": 7 * 1024 ** 3, "stored_bytes": 0, "files": 0}
