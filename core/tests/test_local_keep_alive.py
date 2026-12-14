"""How long a model of the bundled engine stays loaded, set by the operator in the GUI
(local_llm.py), where it was OLLAMA_KEEP_ALIVE in Compose and a restart.

The engine here is a stand-in that does what Ollama's scheduler does (server/sched.go, read
2026-12-14): a loaded model has one time, a request that names one replaces it, and the expiry is
counted from the end of the last request."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from test_api import client as core_client, sign_in
from turboharness.assistant import Brain, create_assistant_app
from turboharness.local_llm import (
    KEEP_ALIVE_MAX_S,
    KEEP_ALIVE_MIN_S,
    LocalLLMError,
    LocalModelManager,
    check_keep_alive,
    expiry_epoch,
    keep_alive_due,
)
from turboharness.workers import Murder

BUNDLED = "http://10.213.252.3:11434"
ENGINE_OWN_S = 7200


class Engine:
    """Loaded models, each with its time; `now` is the test's clock."""

    def __init__(self) -> None:
        self.now = 1_800_000_000.0
        self.loaded: dict[str, list[float]] = {}     # name -> [its time in seconds, expiry]
        self.named: list[tuple[str, str]] = []        # (model, keep_alive) of each request that named one
        self.down = False
        self.refuse = False
        self.hosts: set[str] = set()

    def use(self, name: str) -> None:
        """A turn of the brain or a crow: no time named."""
        entry = self.loaded.setdefault(name, [float(ENGINE_OWN_S), 0.0])
        entry[1] = self.now + entry[0]

    def unload(self, name: str) -> None:
        self.loaded.pop(name, None)

    def remaining(self, name: str) -> float:
        return self.loaded[name][1] - self.now

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.hosts.add(request.url.host)
        if self.down:
            raise httpx.ConnectError("engine is down", request=request)
        if request.method == "GET" and request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": [
                {"name": name, "expires_at": datetime.fromtimestamp(expiry, timezone.utc).isoformat()}
                for name, (_, expiry) in self.loaded.items()]})
        if request.method == "POST" and request.url.path == "/api/generate":
            body = json.loads(request.content)
            assert "prompt" not in body and body["stream"] is False
            if self.refuse:
                return httpx.Response(500, text="busy")
            self.named.append((body["model"], body["keep_alive"]))
            seconds = float(body["keep_alive"].removesuffix("s"))
            self.loaded[body["model"]] = [seconds, self.now + seconds]
            return httpx.Response(200, json={"done": True})
        return httpx.Response(404)


def manager(tmp_path: Path, engine: Engine, *, bundled: str = BUNDLED) -> LocalModelManager:
    (tmp_path / "ws").mkdir(exist_ok=True)
    (tmp_path / "state").mkdir(exist_ok=True)
    brain = Brain(workspace=tmp_path / "ws", state_dir=tmp_path / "state")
    transport = httpx.MockTransport(engine.handler)
    return LocalModelManager(
        brain, Murder(brain), bundled_url=bundled, host_url="http://host.docker.internal:11434",
        client_factory=lambda: httpx.AsyncClient(transport=transport),
        state_file=tmp_path / "state" / "local-llm.json", wall=lambda: engine.now)


def look(mgr: LocalModelManager, engine: Engine, after: float = 20.0) -> list[str]:
    engine.now += after
    return asyncio.run(mgr.keep_alive_tick())


def test_what_the_operator_may_set():
    assert check_keep_alive(None) is None and check_keep_alive(300) == 300
    assert check_keep_alive(KEEP_ALIVE_MIN_S) == 60 and check_keep_alive(KEEP_ALIVE_MAX_S) == 7 * 86400
    for bad in (0, -1, 59, KEEP_ALIVE_MAX_S + 1, "300", 300.0, True):
        with pytest.raises(LocalLLMError):
            check_keep_alive(bad)


def test_the_expiry_of_a_loaded_model_is_read_as_a_time():
    assert expiry_epoch("2026-12-14T15:00:00Z") == 1797260400.0
    assert expiry_epoch("2026-12-14T08:00:00.123456789-07:00") == pytest.approx(1797260400.123456)
    assert expiry_epoch("2026-12-14T15:00:00+00:00") == 1797260400.0
    for bad in ("", None, 5, "soon", "2026-12-14T15:00:00"):
        assert expiry_epoch(bad) is None


def test_when_a_loaded_model_is_given_the_time():
    # never given it: now
    assert keep_alive_due(1800, known=False, changed=False, remaining=7000)
    # given it and idle since: left alone, so that the count runs out
    assert not keep_alive_due(1800, known=True, changed=False, remaining=1700)
    assert not keep_alive_due(1800, known=True, changed=False, remaining=5)
    # used since, and counted with the operator's time: left alone
    assert not keep_alive_due(1800, known=True, changed=True, remaining=1795)
    # loaded again between two looks: the engine's own time is back, longer or shorter
    assert keep_alive_due(1800, known=True, changed=True, remaining=7190)
    assert keep_alive_due(1800, known=True, changed=False, remaining=7190)
    assert keep_alive_due(28800, known=True, changed=True, remaining=7190)
    # an expiry that cannot be read: given once, then left alone
    assert not keep_alive_due(1800, known=True, changed=False, remaining=None)


def test_nothing_is_asked_of_the_engine_until_the_operator_sets_a_time(tmp_path):
    engine = Engine()
    mgr = manager(tmp_path, engine)
    engine.use("qwen3:4b")
    assert mgr.keep_alive_s is None and look(mgr, engine) == []
    assert engine.hosts == set() and engine.remaining("qwen3:4b") == ENGINE_OWN_S - 20


def test_a_loaded_model_is_given_the_operators_time_once_and_then_runs_out(tmp_path):
    engine = Engine()
    mgr = manager(tmp_path, engine)
    assert mgr.set_keep_alive(1800)["seconds"] == 1800
    assert look(mgr, engine) == []                       # nothing loaded: nothing to give

    engine.use("qwen3:4b")
    assert look(mgr, engine) == ["qwen3:4b"]
    assert engine.named == [("qwen3:4b", "1800s")] and engine.remaining("qwen3:4b") == 1800

    # idle: it is not given again, or it would never be unloaded
    for _ in range(30):
        assert look(mgr, engine) == []
    assert engine.remaining("qwen3:4b") == 1800 - 600 and len(engine.named) == 1

    # used: the engine counts with the time it was given, and nothing more is asked
    engine.use("qwen3:4b")
    assert engine.remaining("qwen3:4b") == 1800
    assert look(mgr, engine) == [] and look(mgr, engine) == [] and len(engine.named) == 1
    assert engine.hosts == {"10.213.252.3"}              # the bundled engine only, never the host's


def test_a_model_loaded_again_is_given_the_time_again(tmp_path):
    engine = Engine()
    mgr = manager(tmp_path, engine)
    mgr.set_keep_alive(1800)
    engine.use("qwen3:4b")
    assert look(mgr, engine) == ["qwen3:4b"]

    # unloaded and seen unloaded, then loaded by a turn
    engine.unload("qwen3:4b")
    assert look(mgr, engine) == []
    engine.use("qwen3:4b")
    assert look(mgr, engine) == ["qwen3:4b"] and engine.remaining("qwen3:4b") == 1800

    # unloaded and loaded again between two looks: its expiry tells
    engine.unload("qwen3:4b")
    engine.use("qwen3:4b")
    assert engine.remaining("qwen3:4b") == ENGINE_OWN_S
    assert look(mgr, engine) == ["qwen3:4b"] and engine.remaining("qwen3:4b") == 1800

    # the same with a time longer than the engine's own
    mgr.set_keep_alive(28800)
    assert look(mgr, engine) == ["qwen3:4b"] and engine.remaining("qwen3:4b") == 28800
    engine.unload("qwen3:4b")
    engine.use("qwen3:4b")
    assert look(mgr, engine) == ["qwen3:4b"] and engine.remaining("qwen3:4b") == 28800
    assert look(mgr, engine) == []


def test_every_loaded_model_is_given_it_and_a_new_time_replaces_the_old(tmp_path):
    engine = Engine()
    mgr = manager(tmp_path, engine)
    mgr.set_keep_alive(300)
    engine.use("qwen3:4b")
    engine.use("qwen2.5:7b")
    assert sorted(look(mgr, engine)) == ["qwen2.5:7b", "qwen3:4b"]
    assert look(mgr, engine) == []
    mgr.set_keep_alive(3600)
    assert sorted(look(mgr, engine)) == ["qwen2.5:7b", "qwen3:4b"]
    assert {keep for _, keep in engine.named[-2:]} == {"3600s"}

    # back to the engine's own: nothing more is asked; a loaded model keeps its time until unloaded
    assert mgr.set_keep_alive(None)["seconds"] is None
    assert look(mgr, engine) == [] and len(engine.named) == 4


def test_an_engine_that_is_down_or_refuses_is_asked_again(tmp_path):
    engine = Engine()
    mgr = manager(tmp_path, engine)
    mgr.set_keep_alive(1800)
    engine.use("qwen3:4b")
    engine.refuse = True
    assert look(mgr, engine) == [] and look(mgr, engine) == []
    engine.refuse = False
    assert look(mgr, engine) == ["qwen3:4b"]
    engine.down = True
    with pytest.raises(httpx.ConnectError):
        look(mgr, engine)
    engine.down = False
    assert look(mgr, engine) == []                       # it kept its time through that


def test_the_setting_is_kept_and_a_bad_one_changes_nothing(tmp_path):
    engine = Engine()
    mgr = manager(tmp_path, engine)
    mgr.set_keep_alive(1800)
    for bad in (0, 30, "1h", KEEP_ALIVE_MAX_S + 1):
        with pytest.raises(LocalLLMError):
            mgr.set_keep_alive(bad)
    assert manager(tmp_path, engine).keep_alive_s == 1800
    assert asyncio.run(manager(tmp_path, engine).status())["keep_alive"] == {
        "seconds": 1800, "min_seconds": 60, "max_seconds": 604800, "applies_to": "bundled"}
    (tmp_path / "state" / "local-llm.json").write_text('{"keep_alive_s": 5}', encoding="utf-8")
    assert manager(tmp_path, engine).keep_alive_s is None


def test_a_stack_with_no_bundled_engine_gives_no_model_a_time(tmp_path):
    engine = Engine()
    mgr = manager(tmp_path, engine, bundled="")
    assert mgr.set_keep_alive(1800)["applies_to"] == ""
    engine.use("qwen3:4b")
    assert look(mgr, engine) == [] and engine.hosts == set()


def test_the_assistant_service_takes_the_setting_and_looks_while_it_runs(tmp_path, monkeypatch):
    (tmp_path / "ws").mkdir()
    brain = Brain(workspace=tmp_path / "ws", state_dir=tmp_path / "state")
    app = create_assistant_app(brain=brain, core="")
    engine = Engine()
    transport = httpx.MockTransport(engine.handler)
    app.state.local_llm._client_factory = lambda: httpx.AsyncClient(transport=transport)
    with TestClient(app) as service:
        assert app.state.local_llm._keep_task is not None and not app.state.local_llm._keep_task.done()
        assert service.post("/local-llm/keep-alive", json={"seconds": 5}).status_code == 400
        assert service.post("/local-llm/keep-alive", json={"seconds": 1800}).json()["seconds"] == 1800
        assert service.post("/local-llm/keep-alive", json={"seconds": None}).json()["seconds"] is None
        assert service.post("/local-llm/keep-alive", json={"seconds": 7200}).json()["seconds"] == 7200
    assert app.state.local_llm._keep_task is None
    assert json.loads((tmp_path / "state" / "local-llm.json").read_text(encoding="utf-8")) == {"keep_alive_s": 7200}


def test_only_the_operator_sets_it_and_it_is_in_the_evidence_log(settings, runner, monkeypatch):
    sent: list[tuple[str, str, dict]] = []

    class Reply:
        status_code = 200

        def json(self) -> dict:
            return {"seconds": sent[-1][2]["seconds"], "min_seconds": 60, "max_seconds": 604800, "applies_to": "bundled"}

    class Service:
        def __init__(self, **_: object) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_: object) -> None:
            return None

        async def request(self, method: str, path: str, **kwargs):
            sent.append((method, path, kwargs.get("json") or {}))
            return Reply()

    settings = settings.model_copy(update={"assistant_url": "http://10.213.251.3:8792"})
    with core_client(settings, runner) as c:
        assert c.post("/api/local-llm/keep-alive", json={"seconds": 1800}).status_code == 401
        sign_in(c)
        monkeypatch.setattr("turboharness.api.app.httpx.AsyncClient", Service)
        auth = {"X-Operator-Token": c.token}
        assert c.post("/api/local-llm/keep-alive", json={"seconds": 1800}, headers=auth).json()["seconds"] == 1800
        assert ("POST", "/local-llm/keep-alive", {"seconds": 1800}) in sent
        last = c.harness.evidence.read()[-1]
        assert last["kind"] == "local_llm_keep_alive_set" and last["payload"] == {"seconds": 1800}
        assert c.post("/api/local-llm/keep-alive", json={"seconds": "soon"}, headers=auth).status_code == 422
