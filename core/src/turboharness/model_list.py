"""Ask a provider which models it offers.

One GET per list, made the way AUGUR makes its own requests: the address is checked and pinned
by `netguard.check_and_pin_url`, redirects are off, the timeout is short and the answer is read
up to a fixed size. What comes back is third-party text: an id is kept only when it is made of
the characters a model id may have, and a label is cut to printable characters.

Where each path comes from (read on 2026-12-13):

  ollama      GET {base}/api/tags            docs.ollama.com/api/tags: {"models": [{"name", "model"}]}
  v1_models   GET {base}/v1/models           OpenAI's shape {"data": [{"id"}]}, served by LM Studio
                                             (lmstudio.ai/docs/developer/openai-compat/models), by
                                             OpenRouter (openrouter.ai/api/v1/models, key optional) and by
                                             DeepSeek (base https://api.deepseek.com, api-docs.deepseek.com:
                                             the same key on /v1/models as on /v1/chat/completions).
                                             For Z.ai's Anthropic-compatible endpoint and for a custom
                                             gateway this path is NOT documented: it is tried, and an
                                             endpoint without it has no list.
  models      GET {base}/models              the same shape on a base that already ends in a version:
                                             api.openai.com/v1, Google's
                                             generativelanguage.googleapis.com/v1beta/openai
                                             (aistudio.google.com/docs/openai) and Deploy.com's
                                             api.deploy.com/api/v1 (docs.deploy.com/quickstart, which gives
                                             that base to the OpenAI SDK; the list path itself is from a
                                             probe on 2026-12-14, not from the documentation). Google does
                                             not document whether ids carry a "models/" prefix: it is
                                             removed if there.
  anthropic   GET {base}/v1/models?limit=1000  platform.claude.com/docs/en/api/models/list:
                                             {"data": [{"id", "display_name"}], "has_more", "last_id"},
                                             the next page with after_id.

Only the Ollama call has been made against a real server by this project (local_llm.py probes
it). The others are written from the pages above and tested against stand-ins.
"""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any, Literal
from urllib.parse import quote

import httpx
from pydantic import BaseModel

from .augur.netguard import Resolver, check_and_pin_url
from .augur.types import NetGuardConfig, NetGuardError

Listing = Literal["none", "curated", "ollama", "v1_models", "models", "anthropic"]

MODEL_ID = re.compile(r"^[A-Za-z0-9._:/\-]{1,200}$")  # the ids assistant.py accepts
TIMEOUT_S = 6.0
MAX_BYTES = 4 * 1024 * 1024
MAX_MODELS = 2000
MAX_PAGES = 5
MAX_LABEL = 80
ANTHROPIC_VERSION = "2023-06-01"


class ModelEntry(BaseModel):
    id: str
    label: str | None = None


class ModelList(BaseModel):
    """What the Assistant tab is given for a provider (assistant.Brain.list_models builds it).
    `source`: "live" when the endpoint was asked, "curated" for this harness's own closed list,
    "unknown" when there is no list or it could not be read, and then `error` says why."""

    provider: str
    models: list[ModelEntry]
    source: Literal["live", "curated", "unknown"]
    checked_at: str | None = None  # when an endpoint was asked, UTC; None for a curated list
    error: str = ""


class ModelListError(Exception):
    """No list could be read. The text is safe to show: it never holds a token or a full URL."""


def list_url(kind: str, base_url: str, *, after_id: str = "") -> str:
    base = base_url.strip().rstrip("/")
    if kind == "ollama":
        return f"{base}/api/tags"
    if kind == "models":
        return f"{base}/models"
    if kind == "v1_models":
        return f"{base}/v1/models"
    if kind == "anthropic":
        return f"{base}/v1/models?limit=1000" + (f"&after_id={quote(after_id, safe='')}" if after_id else "")
    raise ModelListError("this provider has no model list")


def _label(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    return "".join(ch for ch in raw if ch.isprintable()).strip()[:MAX_LABEL]


def parse_models(body: Any) -> list[dict[str, str]]:
    """The models in a list answer, in the order given: [{"id", "label"?}]. Accepts OpenAI's and
    Anthropic's {"data": [{"id"}]}, Ollama's {"models": [{"name"}]} and a bare list."""
    if isinstance(body, dict):
        items = body.get("data") if isinstance(body.get("data"), list) else body.get("models")
    else:
        items = body
    if not isinstance(items, list):
        raise ModelListError("the answer is not a list of models")
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in items:
        if isinstance(item, str):
            item = {"id": item}
        if not isinstance(item, dict):
            continue
        raw = next((item[k] for k in ("id", "name", "model") if isinstance(item.get(k), str) and item[k]), "")
        ident = raw.strip().removeprefix("models/")
        if not MODEL_ID.match(ident) or ident in seen:
            continue
        seen.add(ident)
        entry = {"id": ident}
        label = next((text for k in ("display_name", "name") if (text := _label(item.get(k)))), "")
        if label and label != ident and label != raw:
            entry["label"] = label
        out.append(entry)
        if len(out) >= MAX_MODELS:
            break
    return out


def _headers(kind: str, token: str) -> dict[str, str]:
    headers = {"Accept": "application/json"}
    if kind == "anthropic":
        headers["anthropic-version"] = ANTHROPIC_VERSION
        if token:
            headers["x-api-key"] = token
    elif token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


async def _get(
    url: str,
    headers: dict[str, str],
    config: NetGuardConfig,
    *,
    transport: httpx.AsyncBaseTransport | None,
    resolver: Resolver | None,
    timeout: float,
) -> Any:
    try:
        # the check resolves the name, which can wait on DNS: off the event loop
        pinned = await asyncio.to_thread(check_and_pin_url, url, config, resolver=resolver)
    except NetGuardError as exc:
        raise ModelListError(f"the address is refused: {str(exc)[:200]}") from None
    extensions: dict[str, Any] = {"sni_hostname": pinned.sni_hostname} if pinned.sni_hostname else {}
    try:
        async with httpx.AsyncClient(transport=transport, follow_redirects=False, timeout=timeout) as client:
            request = client.build_request(
                "GET", pinned.pinned_url, headers={**headers, "Host": pinned.host_header}, extensions=extensions)
            reply = await client.send(request, stream=True)
            try:
                if reply.status_code in (401, 403):
                    raise ModelListError(f"the credentials were refused (HTTP {reply.status_code})")
                if 300 <= reply.status_code < 400:
                    raise ModelListError(f"the endpoint redirects (HTTP {reply.status_code}); a redirect is not followed")
                if reply.status_code != 200:
                    raise ModelListError(f"the endpoint has no model list here (HTTP {reply.status_code})")
                chunks, size = [], 0
                async for chunk in reply.aiter_bytes():
                    size += len(chunk)
                    if size > MAX_BYTES:
                        raise ModelListError("the model list is larger than this harness reads")
                    chunks.append(chunk)
            finally:
                await reply.aclose()
    except httpx.HTTPError as exc:
        raise ModelListError(f"the endpoint could not be reached ({type(exc).__name__})") from None
    try:
        return json.loads(b"".join(chunks))
    except ValueError:
        raise ModelListError("the answer is not JSON") from None


async def fetch(
    kind: str,
    base_url: str,
    token: str,
    config: NetGuardConfig,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    resolver: Resolver | None = None,
    timeout: float = TIMEOUT_S,
) -> list[dict[str, str]]:
    """The models an endpoint lists. Raises ModelListError when there is no list to read."""
    if not base_url.strip():
        raise ModelListError("no address is configured for this provider")
    headers = _headers(kind, token)
    models: list[dict[str, str]] = []
    seen: set[str] = set()
    after = ""
    for _ in range(MAX_PAGES):
        body = await _get(list_url(kind, base_url, after_id=after), headers, config,
                          transport=transport, resolver=resolver, timeout=timeout)
        for entry in parse_models(body):
            if entry["id"] not in seen and len(models) < MAX_MODELS:
                seen.add(entry["id"])
                models.append(entry)
        more = kind == "anthropic" and isinstance(body, dict) and body.get("has_more") is True
        after = str(body.get("last_id") or "") if more else ""
        if not after or not MODEL_ID.match(after):
            break
    return models
