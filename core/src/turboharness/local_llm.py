"""Turnkey local model management for CORVUS (one-click pull, delete, and role activation).

Talks to Ollama over verified local endpoints only:
  1. The bundled CORVUS `local-llm` sidecar (`TH_LOCAL_LLM_URL`, default `http://10.213.252.3:11434`)
  2. A native host Ollama instance (`TH_HOST_OLLAMA_URL`, default `http://host.docker.internal:11434`)

Never accepts arbitrary URLs from callers (zero SSRF surface). One-click activation wires the
built-in `custom_openai` AUGUR provider (`<endpoint>/v1`) so installed local models work
immediately for both Murder of Crows workers and (with an explicit advisory) the main Brain.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from .assistant import PROVIDERS, Brain, ModelError

_MODEL_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
DEFAULT_BUNDLED_URL = "http://10.213.252.3:11434"
DEFAULT_HOST_URL = "http://host.docker.internal:11434"
BRAIN_LOCAL_ADVISORY = (
    "Local models are best suited for bounded Crow worker tasks (log/config triage, "
    "summarization, and file analysis). Using a local model as the main Raven planner "
    "can reduce multi-step planning accuracy and tool-calling reliability — especially below 14B."
)


# How long a model of the bundled engine stays loaded after its last use, when the operator sets
# it in the GUI. Ollama keeps that time for each loaded model: it is the engine's own
# (OLLAMA_KEEP_ALIVE) when a model is loaded by a request that names none, and a request that
# names one replaces it until the model is unloaded (server/sched.go, read 2026-12-14). The
# brain and the crows reach the engine through three clients that name none, so this module
# names it for them: it looks at the loaded models every KEEP_ALIVE_TICK_S and gives each the
# operator's time once, with a request that has no prompt. Naming it restarts the count, which
# is why it is not done on every look.
KEEP_ALIVE_MIN_S = 60
KEEP_ALIVE_MAX_S = 7 * 86400
KEEP_ALIVE_TICK_S = 20.0
KEEP_ALIVE_SLACK_S = 30.0
_FRACTION_RE = re.compile(r"\.(\d+)")


def check_keep_alive(seconds: Any) -> int | None:
    """The operator's time in seconds, None for the engine's own, or `LocalLLMError`."""
    if seconds is None:
        return None
    if isinstance(seconds, bool) or not isinstance(seconds, int):
        raise LocalLLMError("keep-alive is a whole number of seconds")
    if not KEEP_ALIVE_MIN_S <= seconds <= KEEP_ALIVE_MAX_S:
        raise LocalLLMError(f"keep-alive is between {KEEP_ALIVE_MIN_S} and {KEEP_ALIVE_MAX_S} seconds")
    return seconds


def expiry_epoch(raw: Any) -> float | None:
    """`expires_at` of a loaded model (RFC 3339, up to nine digits of a second) as a time."""
    if not isinstance(raw, str) or not raw:
        return None
    text = _FRACTION_RE.sub(lambda m: "." + m.group(1)[:6], raw.strip(), count=1)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        return None
    if when.tzinfo is None:
        return None
    return when.timestamp()


def keep_alive_due(seconds: int, *, known: bool, changed: bool, remaining: float | None,
                   tick: float = KEEP_ALIVE_TICK_S) -> bool:
    """Whether a loaded model is to be given the operator's time now.

    `known`: it was given this time at an earlier look and has been loaded at every look since.
    `changed`: its expiry is not the one of the look before (it was used, or loaded again).
    `remaining`: seconds until that expiry, None when it cannot be read.

    A model unloaded and loaded again between two looks has the engine's own time back and is
    still `known`; its expiry tells: later than the operator's time allows, or, after a use,
    sooner than a count that started within the last look would be."""
    if not known:
        return True
    if remaining is None:
        return False
    if remaining > seconds + KEEP_ALIVE_SLACK_S:
        return True
    return changed and remaining < seconds - tick - KEEP_ALIVE_SLACK_S


class LocalLLMError(ValueError):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class CatalogModel:
    id: str
    label: str
    tier: Literal["cpu", "gpu_mid", "gpu_high"]
    hardware: str
    size_gb: float
    params: str
    recommended_role: Literal["crow", "both"]
    summary: str
    brain_note: str
    recommended: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "tier": self.tier,
            "hardware": self.hardware,
            "size_gb": self.size_gb,
            "params": self.params,
            "recommended_role": self.recommended_role,
            "summary": self.summary,
            "brain_note": self.brain_note,
            "recommended": self.recommended,
        }


# Curated models spanning CPU-only laptops up to 24 GB+ GPUs.
# All tags match official Ollama library names and support tool calling / structured output.
MODEL_CATALOG: tuple[CatalogModel, ...] = (
    CatalogModel(
        id="qwen2.5:7b",
        label="Qwen 2.5 7B",
        tier="cpu",
        hardware="CPU (12 GB RAM) or 8 GB GPU",
        size_gb=4.7,
        params="7B",
        recommended_role="crow",
        summary="Fast non-thinking 7B model with reliable tool calling (proven 6/6 on CPU in seconds). Top local Crow pick without thinking overhead.",
        brain_note="Strong local Crow worker; still best paired with a frontier Raven planner.",
        recommended=True,
    ),
    CatalogModel(
        id="qwen3:4b",
        label="Qwen 3 4B",
        tier="cpu",
        hardware="CPU only · 8 GB RAM",
        size_gb=2.6,
        params="4B",
        recommended_role="crow",
        summary="Compact CPU-friendly model with structured output and tool use. Turn off thinking in the Crow role for faster CPU runs.",
        brain_note="Small 4B model: great for Crow triage, not recommended as the main Raven planner.",
        recommended=True,
    ),
    CatalogModel(
        id="qwen2.5-coder:3b",
        label="Qwen 2.5 Coder 3B",
        tier="cpu",
        hardware="CPU only · 6 GB RAM",
        size_gb=1.9,
        params="3B",
        recommended_role="crow",
        summary="Ultra-lightweight code and config specialist for low-RAM machines. Fast at filtering scripts, XML, and YAML.",
        brain_note="Very small 3B model: intended for simple Crow classification tasks, not Raven orchestration.",
    ),
    CatalogModel(
        id="llama3.2:3b",
        label="Llama 3.2 3B",
        tier="cpu",
        hardware="CPU only · 6 GB RAM",
        size_gb=2.0,
        params="3B",
        recommended_role="crow",
        summary="Compact general-purpose CPU model for quick summaries and lightweight Crow tasks.",
        brain_note="Very small 3B model: intended for simple Crow tasks, not Raven orchestration.",
    ),
    CatalogModel(
        id="qwen3:8b",
        label="Qwen 3 8B",
        tier="gpu_mid",
        hardware="8-12 GB VRAM GPU or 16 GB Mac",
        size_gb=5.2,
        params="8B",
        recommended_role="crow",
        summary="Best all-around balance of speed, accuracy, and tool-calling reliability for local Crows on a mid-range GPU.",
        brain_note="Capable for simple lab runs as Raven, but still much stronger as a Crow worker paired with a cloud Raven.",
        recommended=True,
    ),
    CatalogModel(
        id="qwen2.5-coder:7b",
        label="Qwen 2.5 Coder 7B",
        tier="gpu_mid",
        hardware="8-12 GB VRAM GPU or 16 GB Mac",
        size_gb=4.7,
        params="7B",
        recommended_role="crow",
        summary="Code and config specialist — excels at spotting real credentials vs. template boilerplate in share files.",
        brain_note="Best used as a Crow analyst rather than the main Raven planner.",
    ),
    CatalogModel(
        id="qwen3:14b",
        label="Qwen 3 14B",
        tier="gpu_high",
        hardware="16-24 GB VRAM GPU",
        size_gb=9.3,
        params="14B",
        recommended_role="both",
        summary="High-accuracy local model for nuanced Crow triage and offline/air-gapped Raven sessions.",
        brain_note="Workable local Raven for straightforward engagements; frontier cloud models still outperform on complex chains.",
        recommended=True,
    ),
    CatalogModel(
        id="qwen2.5-coder:14b",
        label="Qwen 2.5 Coder 14B",
        tier="gpu_high",
        hardware="16-24 GB VRAM GPU",
        size_gb=9.0,
        params="14B",
        recommended_role="both",
        summary="Heavy code, script, and configuration analyst with low false-positive rates on complex outputs.",
        brain_note="Strong code/config Crow; usable as an offline Raven with simpler tool plans.",
    ),
    CatalogModel(
        id="qwen3:30b-a3b",
        label="Qwen 3 30B-A3B (MoE)",
        tier="gpu_high",
        hardware="24 GB VRAM GPU or 32 GB RAM",
        size_gb=18.6,
        params="30B (3B active)",
        recommended_role="both",
        summary="Mixture-of-Experts model with 30B capacity at 3B inference speed — top offline choice for Raven or Crows.",
        brain_note="Strongest local Raven option here, though frontier models remain better for intricate multi-hop plans.",
    ),
)

_CATALOG_BY_ID: dict[str, CatalogModel] = {m.id: m for m in MODEL_CATALOG}


@dataclass(frozen=True)
class LocalEndpoint:
    id: Literal["bundled", "host"]
    label: str
    base_url: str

    @property
    def openai_url(self) -> str:
        return f"{self.base_url.rstrip('/')}/v1"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def validate_model_tag(raw: str) -> str:
    tag = (raw or "").strip()
    if not tag or ".." in tag or not _MODEL_TAG_RE.fullmatch(tag):
        raise LocalLLMError(
            "Invalid Ollama model tag: use letters, digits, '.', '_', ':', '/', or '-' (max 128 chars)."
        )
    return tag


def _model_matches(installed_name: str, target: str) -> bool:
    """Match Ollama tags where `foo` and `foo:latest` refer to the same model."""
    a = installed_name.strip().lower()
    b = target.strip().lower()
    if a == b:
        return True
    if ":" not in b and a == f"{b}:latest":
        return True
    if ":" not in a and b == f"{a}:latest":
        return True
    return False


def _host_of_url(raw: str) -> str:
    try:
        return (urlsplit((raw or "").strip()).hostname or "").strip().lower()
    except ValueError:
        return ""


def is_local_verified_endpoint(url: str, *, bundled_url: str | None = None) -> bool:
    """Return True strictly when `url` points to loopback, host.docker.internal, or the bundled local-llm host."""
    host = _host_of_url(url)
    if not host:
        return False
    if host in ("localhost", "host.docker.internal"):
        return True
    bundled = bundled_url if bundled_url is not None else os.environ.get("TH_LOCAL_LLM_URL", DEFAULT_BUNDLED_URL)
    bundled_host = _host_of_url(bundled)
    if bundled_host and host == bundled_host:
        return True
    with contextlib.suppress(ValueError):
        ip = ipaddress.ip_address(host)
        if ip.is_loopback:
            return True
    return False


def is_provider_local_verified(brain: Brain, provider_name: str) -> bool:
    """True when `provider_name` is a local provider AND its resolved endpoint is verified local."""
    spec = PROVIDERS.get((provider_name or "").strip())
    if spec is None or not spec.local:
        return False
    url, _ = brain._resolved_base_url(spec)
    effective = url or spec.default_base_url
    return is_local_verified_endpoint(effective)


class LocalModelManager:
    """Manages local Ollama models (discovery, streaming pull, cancel, delete, one-click use)."""

    def __init__(
        self,
        brain: Brain,
        murder: Any,
        *,
        bundled_url: str | None = None,
        host_url: str | None = None,
        client_factory: Callable[[], httpx.AsyncClient] | None = None,
        state_file: Path | None = None,
        wall: Callable[[], float] = time.time,
    ) -> None:
        self.brain = brain
        self.murder = murder
        raw_bundled = (
            bundled_url
            if bundled_url is not None
            else os.environ.get("TH_LOCAL_LLM_URL", DEFAULT_BUNDLED_URL)
        ).strip().rstrip("/")
        raw_host = (
            host_url
            if host_url is not None
            else os.environ.get("TH_HOST_OLLAMA_URL", DEFAULT_HOST_URL)
        ).strip().rstrip("/")
        self._endpoints: dict[str, LocalEndpoint] = {}
        if raw_bundled:
            self._endpoints["bundled"] = LocalEndpoint("bundled", "CORVUS Engine (Bundled Ollama)", raw_bundled)
        if raw_host:
            self._endpoints["host"] = LocalEndpoint("host", "Host Ollama (Native)", raw_host)
        self._client_factory = client_factory or (lambda: httpx.AsyncClient(follow_redirects=False))
        self._pull_task: asyncio.Task[None] | None = None
        self._pull_state: dict[str, Any] | None = None
        # the operator's keep-alive (None: the engine's own), and for each loaded model the expiry
        # seen at the last look and the time it was given
        self._state_file = state_file
        self._wall = wall
        self._keep_alive_s: int | None = self._load_keep_alive()
        self._kept: dict[str, tuple[str, int]] = {}
        self._keep_task: asyncio.Task[None] | None = None

    def _load_keep_alive(self) -> int | None:
        if self._state_file is None:
            return None
        try:
            saved = json.loads(self._state_file.read_text(encoding="utf-8"))
            return check_keep_alive(saved.get("keep_alive_s")) if isinstance(saved, dict) else None
        except (OSError, ValueError):
            return None

    @property
    def keep_alive_s(self) -> int | None:
        return self._keep_alive_s

    def set_keep_alive(self, seconds: Any) -> dict[str, Any]:
        """Keep the operator's time (None: back to the engine's own). Loaded models get it at
        the next look; one that was given a time keeps that one until it is unloaded."""
        clean = check_keep_alive(seconds)
        if self._state_file is not None:
            try:
                self._state_file.parent.mkdir(parents=True, exist_ok=True)
                tmp = self._state_file.with_suffix(".tmp")
                tmp.write_text(json.dumps({"keep_alive_s": clean}), encoding="utf-8")
                os.replace(tmp, self._state_file)
            except OSError as exc:
                raise LocalLLMError(f"the setting could not be stored ({type(exc).__name__})", status=500) from exc
        self._keep_alive_s = clean
        self._kept.clear()
        return self.keep_alive_view()

    def keep_alive_view(self) -> dict[str, Any]:
        return {"seconds": self._keep_alive_s, "min_seconds": KEEP_ALIVE_MIN_S, "max_seconds": KEEP_ALIVE_MAX_S,
                "applies_to": "bundled" if "bundled" in self._endpoints else ""}

    async def keep_alive_tick(self) -> list[str]:
        """One look at the bundled engine's loaded models. Returns the models given the time."""
        seconds = self._keep_alive_s
        ep = self._endpoints.get("bundled")
        if seconds is None or ep is None:
            self._kept.clear()
            return []
        given: list[str] = []
        async with self._client_factory() as client:
            res = await client.get(f"{ep.base_url}/api/ps", timeout=3.0)
            if res.status_code != 200:
                return []
            loaded: dict[str, str] = {}
            for m in (res.json() or {}).get("models") or []:
                if isinstance(m, dict) and m.get("name"):
                    loaded[str(m["name"])] = str(m.get("expires_at") or "")
            for name in [n for n in self._kept if n not in loaded]:
                del self._kept[name]
            now = self._wall()
            for name, raw in loaded.items():
                last = self._kept.get(name)
                known = last is not None and last[1] == seconds
                expires = expiry_epoch(raw)
                due = keep_alive_due(
                    seconds, known=known, changed=known and last[0] != raw,
                    remaining=None if expires is None else expires - now)
                if due:
                    # no prompt: nothing is generated, the loaded model is given the time
                    reply = await client.post(
                        f"{ep.base_url}/api/generate",
                        json={"model": name, "keep_alive": f"{seconds}s", "stream": False}, timeout=10.0)
                    if reply.status_code != 200:
                        continue                      # not given: it is tried again at the next look
                    given.append(name)
                self._kept[name] = (raw, seconds)
        return given

    async def _keep_alive_loop(self) -> None:
        while True:
            with contextlib.suppress(Exception):      # an engine that is down is looked at again
                await self.keep_alive_tick()
            await asyncio.sleep(KEEP_ALIVE_TICK_S)

    def start(self) -> None:
        """Start looking at the loaded models. Called once, by the assistant service."""
        if self._keep_task is None or self._keep_task.done():
            self._keep_task = asyncio.get_running_loop().create_task(self._keep_alive_loop())

    def _endpoint(self, endpoint_id: str | None) -> LocalEndpoint:
        if endpoint_id:
            ep = self._endpoints.get(endpoint_id.strip().lower())
            if ep is None:
                raise LocalLLMError(f"Unknown local endpoint: {endpoint_id!r} (expected 'bundled' or 'host').")
            return ep
        if "bundled" in self._endpoints:
            return self._endpoints["bundled"]
        if "host" in self._endpoints:
            return self._endpoints["host"]
        raise LocalLLMError("No local Ollama endpoints are configured.", status=503)

    async def _probe_endpoint(self, ep: LocalEndpoint) -> dict[str, Any]:
        info: dict[str, Any] = {
            "id": ep.id,
            "label": ep.label,
            "base_url": ep.base_url,
            "openai_url": ep.openai_url,
            "reachable": False,
            "version": "",
            "installed": [],
            "running": [],
            "error": "",
        }
        try:
            async with self._client_factory() as client:
                ver_res = await client.get(f"{ep.base_url}/api/version", timeout=2.0)
                if ver_res.status_code != 200:
                    info["error"] = f"HTTP {ver_res.status_code}"
                    return info
                info["reachable"] = True
                with contextlib.suppress(ValueError):
                    info["version"] = str((ver_res.json() or {}).get("version") or "")

                tags_res = await client.get(f"{ep.base_url}/api/tags", timeout=3.0)
                if tags_res.status_code == 200:
                    data = tags_res.json() or {}
                    models = []
                    for m in data.get("models") or []:
                        if not isinstance(m, dict) or not m.get("name"):
                            continue
                        details = m.get("details") if isinstance(m.get("details"), dict) else {}
                        models.append(
                            {
                                "name": str(m["name"]),
                                "size_bytes": int(m.get("size") or 0),
                                "modified_at": str(m.get("modified_at") or ""),
                                "parameter_size": str(details.get("parameter_size") or ""),
                                "quantization": str(details.get("quantization_level") or ""),
                                "family": str(details.get("family") or ""),
                            }
                        )
                    info["installed"] = models

                with contextlib.suppress(Exception):
                    ps_res = await client.get(f"{ep.base_url}/api/ps", timeout=2.0)
                    if ps_res.status_code == 200:
                        ps_data = ps_res.json() or {}
                        info["running"] = [
                            {
                                "name": str(m.get("name") or ""),
                                "size_vram": int(m.get("size_vram") or 0),
                                "size": int(m.get("size") or 0),
                            }
                            for m in (ps_data.get("models") or [])
                            if isinstance(m, dict) and m.get("name")
                        ]
        except Exception as exc:
            info["error"] = str(exc)[:180]
        return info

    async def status(self, endpoint: str | None = None) -> dict[str, Any]:
        eps = list(self._endpoints.values())
        probed = await asyncio.gather(*(self._probe_endpoint(ep) for ep in eps))
        by_id = {p["id"]: p for p in probed}

        selected_id = ""
        if endpoint and endpoint.strip().lower() in by_id:
            selected_id = endpoint.strip().lower()
        else:
            for candidate in ("bundled", "host"):
                if candidate in by_id and by_id[candidate]["reachable"]:
                    selected_id = candidate
                    break
            if not selected_id and probed:
                selected_id = probed[0]["id"]

        active_ep = by_id.get(selected_id) if selected_id else None
        installed_list: list[dict[str, Any]] = list(active_ep["installed"]) if active_ep else []
        running_names = [str(r.get("name") or "") for r in (active_ep["running"] if active_ep else [])]

        brain_is_local = self.brain.provider in ("custom_openai", "ollama", "lmstudio")
        brain_model = self.brain.model if brain_is_local else ""
        crow_is_local = self.murder.provider in ("custom_openai", "ollama", "lmstudio")
        crow_model = self.murder.model if crow_is_local else ""

        catalog_views: list[dict[str, Any]] = []
        matched_installed: set[str] = set()
        for entry in MODEL_CATALOG:
            inst = next((m for m in installed_list if _model_matches(m["name"], entry.id)), None)
            if inst is not None:
                matched_installed.add(inst["name"])
            is_running = any(_model_matches(r, entry.id) for r in running_names)
            catalog_views.append(
                {
                    **entry.to_dict(),
                    "installed": inst is not None,
                    "installed_name": inst["name"] if inst else "",
                    "installed_size_bytes": inst["size_bytes"] if inst else None,
                    "running": is_running,
                    "active_brain": bool(brain_model and _model_matches(brain_model, entry.id)),
                    "active_crow": bool(crow_model and _model_matches(crow_model, entry.id)),
                }
            )

        custom_installed: list[dict[str, Any]] = []
        for inst in installed_list:
            if inst["name"] in matched_installed:
                continue
            custom_installed.append(
                {
                    "id": inst["name"],
                    "label": inst["name"],
                    "size_bytes": inst["size_bytes"],
                    "parameter_size": inst.get("parameter_size", ""),
                    "quantization": inst.get("quantization", ""),
                    "running": any(_model_matches(r, inst["name"]) for r in running_names),
                    "active_brain": bool(brain_model and _model_matches(brain_model, inst["name"])),
                    "active_crow": bool(crow_model and _model_matches(crow_model, inst["name"])),
                }
            )

        return {
            "configured": True,
            "selected_endpoint": selected_id,
            "reachable": bool(active_ep and active_ep["reachable"]),
            "endpoints": probed,
            "catalog": catalog_views,
            "custom_installed": custom_installed,
            "pull": dict(self._pull_state) if self._pull_state else None,
            "keep_alive": self.keep_alive_view(),
            "brain_local_advisory": BRAIN_LOCAL_ADVISORY,
            "brain_is_local": brain_is_local,
            "crow_is_local": crow_is_local,
            "crow_local_verified": is_provider_local_verified(self.brain, self.murder.provider),
        }

    async def _resolve_reachable(self, endpoint: str | None) -> LocalEndpoint:
        if endpoint:
            ep = self._endpoint(endpoint)
            probed = await self._probe_endpoint(ep)
            if not probed["reachable"]:
                raise LocalLLMError(
                    f"{ep.label} ({ep.base_url}) is not reachable: {probed['error'] or 'connection failed'}",
                    status=503,
                )
            return ep
        for candidate in ("bundled", "host"):
            ep = self._endpoints.get(candidate)
            if ep is None:
                continue
            probed = await self._probe_endpoint(ep)
            if probed["reachable"]:
                return ep
        raise LocalLLMError(
            "No local Ollama engine is reachable. Start CORVUS with Docker Compose (the bundled "
            "local-llm service starts automatically) or run Ollama on your host machine.",
            status=503,
        )

    def _pull_running(self) -> bool:
        return self._pull_task is not None and not self._pull_task.done()

    async def start_pull(self, model: str, endpoint: str | None = None) -> dict[str, Any]:
        tag = validate_model_tag(model)
        if self._pull_running() and self._pull_state:
            if _model_matches(str(self._pull_state.get("model") or ""), tag):
                return dict(self._pull_state)
            raise LocalLLMError(
                f"Another model download is already in progress ({self._pull_state.get('model')}). "
                "Wait for it to finish or cancel it first.",
                status=409,
            )

        ep = await self._resolve_reachable(endpoint)
        self._pull_state = {
            "model": tag,
            "endpoint": ep.id,
            "status": "pulling",
            "phase": "starting download",
            "percent": 0,
            "completed_bytes": 0,
            "total_bytes": 0,
            "error": "",
            "started": _now_iso(),
            "finished": None,
        }
        self._pull_task = asyncio.create_task(self._run_pull(ep, tag))
        return dict(self._pull_state)

    async def _run_pull(self, ep: LocalEndpoint, tag: str) -> None:
        state = self._pull_state
        assert state is not None
        try:
            async with self._client_factory() as client:
                timeout = httpx.Timeout(connect=10.0, read=600.0, write=30.0, pool=10.0)
                async with client.stream(
                    "POST",
                    f"{ep.base_url}/api/pull",
                    json={"name": tag, "stream": True},
                    timeout=timeout,
                ) as res:
                    if res.status_code != 200:
                        body = (await res.aread()).decode("utf-8", errors="replace")[:300]
                        state.update(
                            status="error",
                            error=f"Ollama returned HTTP {res.status_code}: {body}",
                            finished=_now_iso(),
                        )
                        return
                    async for line in res.aiter_lines():
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            chunk = json.loads(line)
                        except ValueError:
                            continue
                        if not isinstance(chunk, dict):
                            continue
                        if chunk.get("error"):
                            state.update(
                                status="error",
                                error=str(chunk["error"])[:300],
                                finished=_now_iso(),
                            )
                            return
                        phase = str(chunk.get("status") or state["phase"])
                        total = int(chunk.get("total") or 0)
                        completed = int(chunk.get("completed") or 0)
                        state["phase"] = phase
                        if total > 0:
                            state["total_bytes"] = total
                            state["completed_bytes"] = min(completed, total)
                            state["percent"] = min(99, int((completed / total) * 100))
                        if phase.lower() == "success":
                            state["percent"] = 100
            state.update(status="done", phase="installed", percent=100, finished=_now_iso())
        except asyncio.CancelledError:
            state.update(status="cancelled", phase="cancelled", error="", finished=_now_iso())
            raise
        except Exception as exc:
            state.update(status="error", error=str(exc)[:300], finished=_now_iso())

    async def cancel_pull(self) -> dict[str, Any]:
        task = self._pull_task
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
            return {"cancelled": True, "pull": dict(self._pull_state) if self._pull_state else None}
        return {"cancelled": False, "pull": dict(self._pull_state) if self._pull_state else None}

    async def delete_model(self, model: str, endpoint: str | None = None) -> dict[str, Any]:
        tag = validate_model_tag(model)
        if self._pull_running() and self._pull_state and _model_matches(str(self._pull_state.get("model") or ""), tag):
            raise LocalLLMError("Cannot delete a model while it is downloading; cancel the download first.", status=409)
        ep = await self._resolve_reachable(endpoint)
        try:
            async with self._client_factory() as client:
                res = await client.request(
                    "DELETE",
                    f"{ep.base_url}/api/delete",
                    json={"name": tag},
                    timeout=30.0,
                )
        except Exception as exc:
            raise LocalLLMError(f"Could not delete {tag}: {exc}", status=502) from exc
        if res.status_code not in (200, 204):
            detail = res.text.strip()[:250] or f"HTTP {res.status_code}"
            raise LocalLLMError(f"Ollama refused to delete {tag}: {detail}", status=res.status_code)
        return {"deleted": True, "model": tag, "endpoint": ep.id}

    async def use_model(
        self,
        model: str,
        role: Literal["crow", "brain"],
        endpoint: str | None = None,
    ) -> dict[str, Any]:
        tag = validate_model_tag(model)
        if role not in ("crow", "brain"):
            raise LocalLLMError("role must be 'crow' or 'brain'")
        ep = await self._resolve_reachable(endpoint)
        probed = await self._probe_endpoint(ep)
        installed_names = [m["name"] for m in probed["installed"]]
        matched = next((name for name in installed_names if _model_matches(name, tag)), None)
        if matched is None:
            raise LocalLLMError(
                f"Model {tag!r} is not installed on {ep.label}. Install it first.",
                status=409,
            )

        # Wire the AUGUR OpenAI-compatible local provider (`custom_openai`) to this Ollama endpoint.
        # Works for both Brain and Crows with zero third-party opt-in and zero bridge.
        openai_url = ep.openai_url
        entry = _CATALOG_BY_ID.get(tag) or next((m for m in MODEL_CATALOG if _model_matches(matched, m.id)), None)

        if role == "crow":
            try:
                self.brain.update_config(
                    provider="custom_openai",
                    base_url=openai_url,
                    activate=False,
                )
                # The model was seen installed on this endpoint a moment ago, by its own tag list.
                # If its OpenAI-style list cannot be read as well, it is saved as unverified.
                await self.brain.prepare_model("custom_openai", matched)
                crow_role = self.murder.set_role("custom_openai", matched, override=True)
            except ModelError as exc:
                raise LocalLLMError(str(exc), status=409) from exc
            return {
                "ok": True,
                "role": "crow",
                "provider": "custom_openai",
                "model": matched,
                "endpoint": ep.id,
                "openai_url": openai_url,
                "crow_role": crow_role,
                "advisory": "",
            }

        try:
            self.brain.update_config(provider="custom_openai", base_url=openai_url, activate=False)
            await self.brain.prepare_model("custom_openai", matched)
            self.brain.set_model("custom_openai", matched, override=True)
            brain_state = self.brain.available()
        except ModelError as exc:
            raise LocalLLMError(str(exc), status=409) from exc
        advisory = entry.brain_note if entry else BRAIN_LOCAL_ADVISORY
        return {
            "ok": True,
            "role": "brain",
            "provider": "custom_openai",
            "model": matched,
            "endpoint": ep.id,
            "openai_url": openai_url,
            "brain": brain_state,
            "advisory": advisory,
        }

    async def stop(self) -> None:
        if self._keep_task is not None:
            self._keep_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._keep_task
            self._keep_task = None
        await self.cancel_pull()


class PullBody(BaseModel):
    model: str = Field(min_length=1, max_length=128)
    endpoint: str | None = Field(default=None, max_length=20)


class DeleteBody(BaseModel):
    model: str = Field(min_length=1, max_length=128)
    endpoint: str | None = Field(default=None, max_length=20)


class KeepAliveBody(BaseModel):
    seconds: int | None = None


class UseBody(BaseModel):
    model: str = Field(min_length=1, max_length=128)
    role: Literal["crow", "brain"]
    endpoint: str | None = Field(default=None, max_length=20)


def mount(app: FastAPI, manager: LocalModelManager) -> None:
    """Mount local-model management routes onto the assistant FastAPI service."""
    app.state.local_llm = manager

    @app.get("/local-llm/status")
    async def local_llm_status(endpoint: str = "") -> dict[str, Any]:
        return await manager.status(endpoint=endpoint or None)

    @app.post("/local-llm/pull")
    async def local_llm_pull(body: PullBody) -> dict[str, Any]:
        try:
            return await manager.start_pull(body.model, endpoint=body.endpoint)
        except LocalLLMError as exc:
            raise HTTPException(exc.status, str(exc)) from exc

    @app.post("/local-llm/pull/cancel")
    async def local_llm_cancel() -> dict[str, Any]:
        return await manager.cancel_pull()

    @app.post("/local-llm/delete")
    async def local_llm_delete(body: DeleteBody) -> dict[str, Any]:
        try:
            return await manager.delete_model(body.model, endpoint=body.endpoint)
        except LocalLLMError as exc:
            raise HTTPException(exc.status, str(exc)) from exc

    @app.post("/local-llm/keep-alive")
    async def local_llm_keep_alive(body: KeepAliveBody) -> dict[str, Any]:
        try:
            return manager.set_keep_alive(body.seconds)
        except LocalLLMError as exc:
            raise HTTPException(exc.status, str(exc)) from exc

    @app.post("/local-llm/use")
    async def local_llm_use(body: UseBody) -> dict[str, Any]:
        try:
            return await manager.use_model(body.model, body.role, endpoint=body.endpoint)
        except LocalLLMError as exc:
            raise HTTPException(exc.status, str(exc)) from exc
