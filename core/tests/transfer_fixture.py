"""T03 fixture shared by pytest and the disposable containers. Producer needs only stdlib."""

import asyncio
import errno
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch


MIB = 1024**2
SIZES = {"zero": 0, "below": MIB - 1, "exact": MIB, "above": MIB + 1, "multi": 8 * MIB + 17}
BROKEN = {"short": 6 * MIB, "corrupt": MIB + 13}
JOBS = {"sample": {**BROKEN, **SIZES}, "capacity": {"full": MIB}}
PASSPHRASE = "disposable transfer fixture"


def payload(name, size):
    return hashlib.shake_256(name.encode()).digest(size)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def serve(directory, ready=None):
    # Resolve requests only through the fixed table. No caller-supplied filesystem paths.
    routes = {}
    jobs = JOBS if ready is None else {"sample": JOBS["sample"]}
    for job, files in jobs.items():
        for name, size in files.items():
            path = directory / name
            path.write_bytes(payload(name, size))
            routes[f"/jobs/{job}/files/{name}"] = path

    class Producer(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/remaining":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps(sorted(p.name for p in directory.iterdir())).encode())
                return
            path = routes.get(self.path)
            if path is None or not path.is_file():
                self.send_error(404)
                return
            data = path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-TH-Size", str(len(data)))
            self.send_header("X-TH-Sha256", digest(data))
            self.end_headers()
            if path.name == "short":
                data = data[:5 * MIB]  # disconnect after the first sealed chunk was written
            elif path.name == "corrupt":
                data = bytes([data[0] ^ 1]) + data[1:]
            self.wfile.write(data)

        def do_POST(self):
            for job, files in jobs.items():
                if self.path == f"/jobs/{job}/files/release":
                    for name in files:
                        (directory / name).unlink()
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(json.dumps({"released": len(files)}).encode())
                    return
            self.send_error(404)

    with HTTPServer(("127.0.0.1", 0 if ready else 8790), Producer) as server:
        if ready:
            ready.send(server.server_port)
            ready.close()
        server.serve_forever()


async def receive(harness, job):
    rows = [{"status": "pulled", "id": name, "name": name, "size": size,
             "sha256": digest(payload(name, size))} for name, size in JOBS[job].items()]
    return await harness.playbooks._take_files(
        SimpleNamespace(id="plan-fixture", kind="fixture"), SimpleNamespace(id="step-fixture"),
        SimpleNamespace(tool="fixture"), {"job_id": job, "files": rows},
    )


async def capacity_failure(harness):
    from turboharness import depot

    # Only in Docker. The plaintext fits this empty tmpfs exactly. Encryption pushes it over.
    files = harness.loot.files
    with patch.object(files, "directory", Path("/small")):
        space = os.statvfs(files.directory)
        assert space.f_bavail * space.f_frsize == MIB
        assert "not enough disk" in harness.loot.file_room(MIB)
        with patch.object(depot, "FILE_RESERVE", 0):
            assert harness.loot.file_room(MIB) is None
            try:
                await receive(harness, "capacity")
            except OSError as exc:
                assert exc.errno == errno.ENOSPC, exc
            else:
                raise AssertionError("expected a real ENOSPC on the bounded tmpfs")
        assert not files.ids() and not files.leftovers()
        assert harness.loot._in_flight_bytes == 0


async def exercise(work, engagement, port, *, ingest, bounded):
    import httpx
    import turboharness
    from turboharness.api.app import create_app
    from turboharness.lootfiles import CHUNK
    from turboharness.runner_client import FILE_CHUNK, HttpRunner
    from turboharness.settings import Settings

    if bounded:
        assert Path(turboharness.__file__).resolve().is_relative_to("/app/src")
    assert FILE_CHUNK == MIB and CHUNK == 4 * MIB, "update fixture boundaries"
    url = f"http://127.0.0.1:{port}"
    settings = Settings(engagement_dir=engagement, data_dir=work / "data", control_net="10.213.250.0/29")
    app = create_app(settings, runner=HttpRunner(url))
    harness = app.state.harness
    depot = harness.loot
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost:8787") as api:
        credentials = {"passphrase": PASSPHRASE}
        if ingest:
            setup = await api.post("/api/setup", json={**credentials, "setup_token": harness.auth.setup_token})
            setup.raise_for_status()
        login = await api.post("/api/login", json=credentials)
        api.headers["X-Operator-Token"] = login.raise_for_status().json()["token"]
        if ingest:
            if bounded:
                await capacity_failure(harness)
            result = await receive(harness, "sample")
            rows = {row["id"]: row for row in result["files"]}
            for name, why in (("short", "broke off"), ("corrupt", "digest differs")):
                row = rows[name]
                assert not row["file_kept"] and "loot_id" not in row and why in row["file_why"], row
            assert all(rows[name]["file_kept"] for name in SIZES)
            async with httpx.AsyncClient(trust_env=False) as client:
                remaining = await client.get(url + "/remaining")
                assert remaining.raise_for_status().json() == []

        # A fresh process must see exactly the committed items and the same bytes on disk.
        assert not depot.files.leftovers() and depot._in_flight_bytes == 0
        assert len(depot.items) == len(SIZES)
        assert {item.file.name for item in depot.items.values()} == set(SIZES)
        blobs = list(depot.files.directory.rglob("*.blob"))
        assert sorted(p.stem for p in blobs) == sorted(depot.items)
        quota = (await api.get("/api/loot/files/quota")).raise_for_status().json()
        assert quota["files"] == len(SIZES) and quota["stored_bytes"] == sum(p.stat().st_size for p in blobs)
        for item in depot.items.values():
            name = item.file.name
            expected = payload(name, SIZES[name])
            response = (await api.get(f"/api/loot/{item.id}/file")).raise_for_status()
            assert response.content == expected, name
            assert response.headers["x-th-sha256"] == item.file.sha256 == digest(expected)
        snapshot = work / "before.json"
        state = {"ids": sorted(depot.items), "quota": quota}
        if ingest:
            snapshot.write_text(json.dumps(state), encoding="utf-8")
        else:
            assert state == json.loads(snapshot.read_text(encoding="utf-8"))


def check(work, engagement, port, bounded=False):
    # Wait for the writer to exit before loading any application state in the reader.
    subprocess.run([sys.executable, __file__, "ingest", str(work), str(engagement), str(port), str(int(bounded))],
                   check=True, timeout=90)
    asyncio.run(exercise(work, engagement, port, ingest=False, bounded=bounded))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("fixture requires assertions")
    if sys.argv[1] == "ingest":
        _, _, root, scope, endpoint, small = sys.argv
        asyncio.run(exercise(Path(root), Path(scope), int(endpoint), ingest=True, bounded=bool(int(small))))
    elif sys.argv[1] == "serve":
        with tempfile.TemporaryDirectory() as folder:
            serve(Path(folder))
    elif sys.argv[1] == "check":
        with tempfile.TemporaryDirectory() as folder:
            check(Path(folder), Path("/engagement"), 8790, bounded=True)
    else:
        raise SystemExit("expected serve, ingest or check")
