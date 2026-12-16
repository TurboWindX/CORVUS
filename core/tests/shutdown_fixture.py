"""T04. Crash core during a real HTTP cancellation while an inert child is still alive."""

from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import httpx


@contextmanager
def waiting_runner(port):
    """Own one sleeping process. There is no endpoint to start work or supply a PID."""
    from turboharness.runner import kill_process_group

    attempts = 0

    class Handler(BaseHTTPRequestHandler):
        def reply(self, data, code=200):
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(data).encode())

        def do_GET(self):
            if self.path == "/status":
                self.reply({"attempts": attempts, "exit": child.poll()})
            elif self.path == "/info":
                self.reply({})
            else:
                self.send_error(404)

        def do_POST(self):
            nonlocal attempts
            if self.path != "/cancel":
                self.send_error(404)
                return
            attempts += 1
            if attempts == 1:
                # Keep the request pending until the parent kills the core process.
                self.connection.settimeout(30)
                self.rfile.read(1)
                return
            if attempts == 2:
                self.reply({"error": "fixture unavailable"}, 503)
                return
            killed = 0
            if child.poll() is None:
                kill_process_group(child)
                child.wait(timeout=5)
                killed = 1
            self.reply({"killed": killed})

    with ThreadingHTTPServer(("127.0.0.1", port), Handler) as server:
        with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(180)"],
                              start_new_session=os.name == "posix") as child:
            try:
                yield server
            finally:
                if child.poll() is None:
                    child.kill()


def phase(work, url, name):
    from fastapi.testclient import TestClient
    from turboharness.api.app import create_app
    from turboharness.engagements import resolve_engagement_dir
    from turboharness.models import Plan
    from turboharness.settings import Settings

    settings = Settings(engagement_dir=work / "seed", engagements_dir=work / "scopes",
                        data_dir=work / "data", runner_url=url)
    app = create_app(settings)
    h = app.state.harness
    api = TestClient(app, base_url="http://localhost:8787")
    credentials = {"passphrase": "synthetic shutdown test"}
    if name == "interrupt":
        api.post("/api/setup", json={**credentials, "setup_token": h.auth.setup_token}).raise_for_status()
    login = api.post("/api/login", json=credentials).raise_for_status()
    api.headers["X-Operator-Token"] = login.json()["token"]

    def stop():
        return api.post("/api/killswitch", json={"engaged": True}).raise_for_status().json()

    def check_scope(expected):
        assert resolve_engagement_dir(settings).name == h.config.engagement == expected
        records = h.evidence.read()
        assert {r["engagement"] for r in records} == {expected}
        assert [r["payload"]["name"] for r in records if r["kind"] == "fixture"] == [expected]
        assert set(h.store.plans) == ({"pending"} if expected == "alpha" else set())

    if name == "interrupt":
        h.manager.save_config({"engagement": "beta"}, create=True)
        h.evidence.append("fixture", {"name": "alpha"})
        h.store.plans["pending"] = Plan(
            id="pending", playbook="fixture", title="Empty fixture", kind="fixture",
            action_class="passive", transport="render", profile="normal", requested_targets=[],
            targets=[], scope=[], status="pending_approval", steps=[], created=datetime.now(timezone.utc),
        )
        h.store.save()
        stop()
        raise AssertionError("first shutdown returned before interruption")

    if name == "verify":
        check_scope("beta")
        assert not h.store.kill_switch and not h.store.shutdown_errors
        api.post("/api/engagements/alpha/select").raise_for_status()
        check_scope("alpha")
        assert h.store.kill_switch and not h.store.shutdown_errors
        assert h.store.plans["pending"].status.value == "pending_approval"
        events = [r["payload"]["component"] for r in h.evidence.read() if r["kind"] == "kill_switch_error"]
        assert events == ["jobs"]
        return

    check_scope("alpha")
    current = api.get("/api/engagement").raise_for_status().json()
    expected = ["interrupted shutdown"] if name == "refused" else ["jobs"]
    assert current["kill_switch"] and not current["stopping"] and current["shutdown_errors"] == expected
    assert api.post("/api/killswitch", json={"engaged": False}).status_code == 409
    approval = api.post("/api/plans/pending/approve")
    assert approval.status_code == 409 and "kill switch" in approval.text
    for route in ("beta/select", "alpha/reset"):
        denied = api.post("/api/engagements/" + route)
        assert denied.status_code == 400 and "shutdown" in denied.text, denied.text
    check_scope("alpha")
    assert not list(settings.data_dir.glob("alpha-archived-*"))
    if name == "refused":
        assert stop() == {"kill_switch": True, "shutdown_errors": ["jobs"]}
        return

    assert name == "retry"
    assert stop() == {"kill_switch": True}
    with httpx.Client(base_url=url, trust_env=False) as runner:
        status = runner.get("/status").raise_for_status().json()
        assert status["attempts"] == 3 and status["exit"] not in (None, 0), status
    assert stop() == {"kill_switch": True}  # already stopped, zero killed
    api.post("/api/engagements/beta/select").raise_for_status()
    h.evidence.append("fixture", {"name": "beta"})
    check_scope("beta")


def check(work, port):
    seed = work / "seed"
    seed.mkdir()
    (seed / "scope.yaml").write_text("engagement: alpha\nkind: lab\n", encoding="utf-8")
    url = f"http://127.0.0.1:{port}"
    command = [sys.executable, __file__, "phase", str(work), url]
    with httpx.Client(base_url=url, trust_env=False, timeout=3) as runner:
        # Docker starts the two containers independently. Wait for the actual child.
        deadline = time.monotonic() + 20
        while True:
            try:
                initial = runner.get("/status").raise_for_status().json()
                assert initial == {"attempts": 0, "exit": None}
                break
            except httpx.ConnectError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.1)
        with subprocess.Popen([*command, "interrupt"]) as core:
            try:
                deadline = time.monotonic() + 25
                while core.poll() is None and time.monotonic() < deadline:
                    status = runner.get("/status").raise_for_status().json()
                    if status == {"attempts": 1, "exit": None}:
                        break
                    time.sleep(0.05)
                else:
                    raise AssertionError("core never reached the cancellation request")
            finally:
                core.kill()
                core.wait(timeout=5)
        for attempt, name in enumerate(("refused", "retry", "verify"), start=1):
            if name != "verify":
                status = runner.get("/status").raise_for_status().json()
                assert status == {"attempts": attempt, "exit": None}, status
            subprocess.run([*command, name], timeout=40, check=True)
        status = runner.get("/status").raise_for_status().json()
        assert status["attempts"] == 4 and status["exit"] not in (None, 0)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("fixture requires assertions")
    if sys.argv[1] == "serve":
        with waiting_runner(8790) as server:
            server.serve_forever()
    elif sys.argv[1] == "check":
        with tempfile.TemporaryDirectory() as folder:
            check(Path(folder), 8790)
    elif sys.argv[1] == "phase":
        phase(Path(sys.argv[2]), sys.argv[3], sys.argv[4])
    else:
        raise SystemExit("expected serve, check or phase")
