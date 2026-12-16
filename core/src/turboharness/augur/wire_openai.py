"""OpenAI Chat Completions (`/v1/chat/completions`) SSE wire driver for AUGUR.

Covers: OpenAI, Google Gemini's official OpenAI-compatible endpoint, Ollama (`/v1`),
LM Studio (`/v1`), vLLM, Groq, DeepSeek, OpenRouter, and Z.ai GLM.

Key guarantees (from DISCUSSION_AUGUR.md):
- Every request passes through `netguard.check_and_pin_url` with `follow_redirects=False`
  so DNS rebinding or HTTP 3xx redirects cannot exfiltrate API keys or hit internal/in-scope IPs.
- Requests `stream_options: {"include_usage": True}` and remembers per `(base_url, model)` if a
  server rejects `stream_options` with 400 (retrying once, still counted as one model call).
- When a stream ends with NO usage object (whether via 400 fallback or a silent server), computes
  a conservative over-counting fallback `bytes // 3` over the ENTIRE UTF-8 request body (system
  prompt + schemas + history) plus raw response bytes and marks `usage.estimated = True`.
- Defensively accumulates `delta.tool_calls` across quirky OpenAI-compatible servers (missing
  `index`, empty `id` on continuation chunks, multiple concurrent tool calls).
- Tries a request again, a bounded number of times, when the endpoint says "not now" (429, 500,
  502, 503, 529) or the connection was not made (see `retry.py`). Every attempt is checked and
  pinned by the network guard again, nothing is tried again once text has been streamed, and
  the `stream_options` fallback above is not one of the attempts.
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
import threading
import time
from collections.abc import Awaitable, Callable
from typing import Any

import httpx

from .netguard import Resolver, check_and_pin_url
from .retry import (
    Attempts,
    RetryPolicy,
    Transient,
    describe,
    retry_after_seconds,
    status_is_transient,
    worth_another_attempt,
)
from .types import (
    AugurError,
    NetGuardConfig,
    ProviderSpec,
    ToolCallRequest,
    TurnUsage,
    WireResponse,
)

logger = logging.getLogger(__name__)

# Per-(base_url, model) cache of endpoints known to reject `stream_options`.
_NO_STREAM_OPTIONS_LOCK = threading.Lock()
_NO_STREAM_OPTIONS: set[tuple[str, str]] = set()


def reset_wire_cache() -> None:
    """Clear memoized endpoint capabilities (primarily for tests)."""
    with _NO_STREAM_OPTIONS_LOCK:
        _NO_STREAM_OPTIONS.clear()


def _completions_url(base_url: str) -> str:
    clean = (base_url or "").strip().rstrip("/")
    if not clean:
        raise AugurError("provider base_url is empty")
    if clean.endswith("/chat/completions"):
        return clean
    if clean.endswith("/v1") or clean.endswith("/openai"):
        return f"{clean}/chat/completions"
    return f"{clean}/v1/chat/completions"


def _parse_usage(raw_usage: Any) -> TurnUsage | None:
    if not isinstance(raw_usage, dict):
        return None
    prompt = raw_usage.get("prompt_tokens")
    completion = raw_usage.get("completion_tokens")
    if prompt is None and completion is None:
        return None
    prompt_i = max(0, int(prompt or 0))
    completion_i = max(0, int(completion or 0))
    details = raw_usage.get("prompt_tokens_details")
    cached = 0
    if isinstance(details, dict):
        cached = max(0, int(details.get("cached_tokens") or 0))
    # On OpenAI wire `prompt_tokens` includes cached tokens; split so `total_read` matches Anthropic.
    uncached = max(0, prompt_i - cached)
    return TurnUsage(
        input_tokens=uncached,
        output_tokens=completion_i,
        cache_read_input_tokens=cached,
        cache_creation_input_tokens=0,
        estimated=False,
    )


def _extract_cost(raw_usage: Any, provider: ProviderSpec) -> tuple[float | None, bool]:
    if provider.local:
        return 0.0, True
    if isinstance(raw_usage, dict):
        for key in ("cost", "total_cost_usd"):
            val = raw_usage.get(key)
            if isinstance(val, (int, float)):
                return max(0.0, float(val)), True
    return None, False


def _estimate_usage(request_bytes: int, response_bytes: int) -> TurnUsage:
    """Conservative over-counting fallback (`bytes // 3`) for JSON/hex/code-heavy payloads."""
    return TurnUsage(
        input_tokens=max(1, (request_bytes + 2) // 3),
        output_tokens=max(1, (response_bytes + 2) // 3) if response_bytes > 0 else 0,
        estimated=True,
    )


def _stream_error(chunk: dict[str, Any]) -> tuple[str, Any] | None:
    """The error a stream carries in place of an answer, as `(text, code)`, or None.

    OpenAI-compatible gateways report a failure that happens after the 200 status line as a
    chunk with an `error` and no `choices`."""
    err = chunk.get("error")
    if not err or chunk.get("choices"):
        return None
    if isinstance(err, dict):
        return str(err.get("message") or err.get("type") or "error")[:400], err.get("code")
    return str(err)[:400], None


def _status_of(code: Any) -> int | None:
    if isinstance(code, bool):
        return None
    if isinstance(code, int):
        return code
    if isinstance(code, str) and code.strip().isdigit():
        return int(code.strip())
    return None


class _ToolCallAccumulator:
    """Defensively assembles OpenAI streamed `delta.tool_calls` chunks."""

    def __init__(self) -> None:
        self._slots: dict[int, dict[str, str]] = {}
        self._order: list[int] = []
        self._last_index: int | None = None

    def feed(self, raw_calls: Any) -> None:
        if not isinstance(raw_calls, list):
            return
        for pos, item in enumerate(raw_calls):
            if not isinstance(item, dict):
                continue
            raw_idx = item.get("index")
            if isinstance(raw_idx, int) and raw_idx >= 0:
                idx = raw_idx
            elif item.get("id"):
                # New tool call without an explicit index -> allocate next slot
                idx = (max(self._slots) + 1) if self._slots else pos
            elif self._last_index is not None:
                # Continuation chunk missing both index and id -> append to last active slot
                idx = self._last_index
            else:
                idx = pos

            if idx not in self._slots:
                self._slots[idx] = {"id": "", "name": "", "arguments": ""}
                self._order.append(idx)
            slot = self._slots[idx]
            self._last_index = idx

            if item.get("id"):
                slot["id"] = str(item["id"])
            fn = item.get("function")
            if isinstance(fn, dict):
                if fn.get("name"):
                    # Some servers repeat full name; most stream it once. Only concatenate if empty
                    # or if not already identical.
                    chunk_name = str(fn["name"])
                    if not slot["name"]:
                        slot["name"] = chunk_name
                    elif chunk_name != slot["name"]:
                        slot["name"] += chunk_name
                if fn.get("arguments") is not None:
                    slot["arguments"] += str(fn["arguments"])

    @property
    def started(self) -> bool:
        """Whether any part of a tool call has arrived."""
        return bool(self._order)

    def build(self) -> list[ToolCallRequest]:
        out: list[ToolCallRequest] = []
        for seq, idx in enumerate(sorted(self._order), start=1):
            slot = self._slots[idx]
            if not slot["name"] and not slot["arguments"]:
                continue
            call_id = slot["id"] or f"call_{seq}"
            out.append(
                ToolCallRequest(
                    id=call_id,
                    name=slot["name"],
                    raw_arguments=slot["arguments"] or "{}",
                )
            )
        return out


class OpenAIWire:
    """Stateless streaming HTTP client for OpenAI Chat Completions compatible servers."""

    def __init__(
        self,
        *,
        netguard_config: NetGuardConfig | None = None,
        resolver: Resolver | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        retry: RetryPolicy | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        clock: Callable[[], float] = time.monotonic,
        rand: Callable[[], float] = random.random,
        wall: Callable[[], float] = time.time,
    ) -> None:
        self._netguard_config = netguard_config or NetGuardConfig()
        self._resolver = resolver
        self._transport = transport
        self._retry = retry or RetryPolicy()
        self._sleep = sleep
        self._clock = clock
        self._rand = rand
        self._wall = wall

    async def complete(
        self,
        provider: ProviderSpec,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        *,
        timeout_s: float = 120.0,
        on_text_delta: Callable[[str], None] | None = None,
        budget_s: float | None = None,
    ) -> WireResponse:
        """One model request, tried again within bounds when the endpoint says "not now".

        `budget_s` is the time the turn has for it, every attempt and wait included: no wait is
        begun that would end after it. None leaves the attempts limited by their number."""
        target_url = _completions_url(provider.base_url)
        effective_cfg = NetGuardConfig(
            denied_cidrs=self._netguard_config.denied_cidrs,
            allow_local=self._netguard_config.allow_local or provider.local,
        )

        attempts = Attempts(
            self._retry,
            budget_s=budget_s,
            clock=self._clock,
            sleep=self._sleep,
            rand=self._rand,
        )
        while True:
            attempts.begin()
            try:
                return await self._attempt(
                    provider,
                    messages,
                    tools,
                    target_url,
                    effective_cfg,
                    timeout=attempts.timeout(timeout_s),
                    on_text_delta=on_text_delta,
                )
            except Transient as fault:
                if not await attempts.wait(retry_after=fault.retry_after):
                    raise AugurError(f"{fault}{attempts.suffix()}") from fault.__cause__
                logger.warning(
                    "AUGUR provider request failed (%s); attempt %d of %d follows",
                    str(fault)[:120],
                    attempts.made + 1,
                    self._retry.attempts,
                )

    async def _attempt(
        self,
        provider: ProviderSpec,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        target_url: str,
        netguard_config: NetGuardConfig,
        *,
        timeout: httpx.Timeout,
        on_text_delta: Callable[[str], None] | None,
    ) -> WireResponse:
        """One attempt: one request, or two when the endpoint turns `stream_options` down.

        The address is checked and pinned for it, so that an attempt made after a wait does not
        lean on a check made before the wait; a refusal by the guard is final."""
        pinned = await asyncio.to_thread(check_and_pin_url, target_url, netguard_config, resolver=self._resolver)

        endpoint_key = (provider.base_url.rstrip("/"), provider.model)
        with _NO_STREAM_OPTIONS_LOCK:
            use_stream_options = endpoint_key not in _NO_STREAM_OPTIONS

        reserved = {"host", "content-type", "accept"}
        if provider.api_key:
            reserved.add("authorization")
        headers: dict[str, str] = {
            k: v for k, v in provider.extra_headers.items() if k.lower() not in reserved
        }
        headers.update({
            "Host": pinned.host_header,
            "Content-Type": "application/json",
            "Accept": "text/event-stream",
        })
        if provider.api_key:
            headers["Authorization"] = f"Bearer {provider.api_key}"

        extensions: dict[str, Any] = {}
        if pinned.sni_hostname:
            extensions["sni_hostname"] = pinned.sni_hostname

        async with httpx.AsyncClient(
            transport=self._transport,
            follow_redirects=False,
            timeout=timeout,
        ) as client:
            for resend in range(2):
                payload: dict[str, Any] = {
                    "model": provider.model,
                    "messages": messages,
                    "stream": True,
                }
                if tools:
                    payload["tools"] = tools
                    payload["tool_choice"] = "auto"
                if use_stream_options:
                    payload["stream_options"] = {"include_usage": True}
                for key, value in (provider.extra_body or {}).items():
                    if key not in payload:  # what the wire builds is not the endpoint's to replace
                        payload[key] = value

                body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                request = client.build_request(
                    "POST",
                    pinned.pinned_url,
                    headers=headers,
                    content=body_bytes,
                    extensions=extensions,
                )
                try:
                    resp = await client.send(request, stream=True)
                except httpx.TransportError as exc:
                    text = f"provider request failed: {describe(exc)}"
                    if worth_another_attempt(exc):
                        raise Transient(text) from exc
                    raise AugurError(text) from exc
                try:
                    if 300 <= resp.status_code < 400:
                        raise AugurError(
                            f"provider redirected ({resp.status_code}); redirects are disabled for API key safety"
                        )
                    if resp.status_code == 400 and use_stream_options and resend == 0:
                        err_body = (await resp.aread()).decode("utf-8", errors="replace")
                        if "stream_options" in err_body.lower() or "include_usage" in err_body.lower() or "unknown" in err_body.lower():
                            with _NO_STREAM_OPTIONS_LOCK:
                                _NO_STREAM_OPTIONS.add(endpoint_key)
                            use_stream_options = False
                            continue
                        raise AugurError(f"provider HTTP 400: {err_body[:400]}")
                    if resp.status_code >= 400:
                        err_body = (await resp.aread()).decode("utf-8", errors="replace")
                        text = f"provider HTTP {resp.status_code}: {err_body[:400]}"
                        # A 429 for an account that has run out of credit is not "not now".
                        if (
                            status_is_transient(self._retry, resp.status_code, resp.headers)
                            and "insufficient_quota" not in err_body
                        ):
                            raise Transient(
                                text, retry_after=retry_after_seconds(resp.headers, wall=self._wall)
                            )
                        raise AugurError(text)

                    return await self._consume_stream(
                        resp,
                        provider=provider,
                        request_bytes=len(body_bytes),
                        on_text_delta=on_text_delta,
                    )
                except httpx.TransportError as exc:
                    # After a status line nothing is tried again: text may already have been shown.
                    raise AugurError(f"provider response broke off: {describe(exc)}") from exc
                finally:
                    await resp.aclose()

        raise AugurError("provider request failed after stream_options retry")

    async def _consume_stream(
        self,
        resp: httpx.Response,
        *,
        provider: ProviderSpec,
        request_bytes: int,
        on_text_delta: Callable[[str], None] | None,
    ) -> WireResponse:
        content_type = (resp.headers.get("content-type") or "").lower()
        text_parts: list[str] = []
        acc = _ToolCallAccumulator()
        usage: TurnUsage | None = None
        raw_usage: Any = None
        finish_reason = ""
        response_bytes = 0

        # Non-streaming JSON fallback (some OpenAI-compat servers ignore `stream: true`)
        max_bytes = 16 * 1024 * 1024
        if "application/json" in content_type:
            chunks = bytearray()
            async for chunk in resp.aiter_bytes():
                chunks.extend(chunk)
                if len(chunks) > max_bytes:
                    raise AugurError("provider response exceeded 16 MiB cap")
            raw = bytes(chunks)
            response_bytes = len(raw)
            try:
                data = json.loads(raw.decode("utf-8", errors="replace"))
            except ValueError as exc:
                raise AugurError(f"provider returned invalid JSON: {exc}") from exc
            if not isinstance(data, dict):
                raise AugurError("provider returned unexpected JSON shape")
            if err := _stream_error(data):
                raise AugurError(f"provider error: {err[0]}")
            choice = (data.get("choices") or [{}])[0]
            msg = choice.get("message") or {}
            text = str(msg.get("content") or "")
            if text and on_text_delta:
                on_text_delta(text)
            if isinstance(msg.get("tool_calls"), list):
                acc.feed(msg["tool_calls"])
            finish_reason = str(choice.get("finish_reason") or "")
            raw_usage = data.get("usage")
            usage = _parse_usage(raw_usage)
            if usage is None:
                usage = _estimate_usage(request_bytes, response_bytes)
            cost_usd, cost_known = _extract_cost(raw_usage, provider)
            return WireResponse(
                text=text,
                tool_calls=acc.build(),
                usage=usage,
                cost_usd=cost_usd,
                cost_known=cost_known,
                finish_reason=finish_reason,
            )

        async for line in resp.aiter_lines():
            response_bytes += len(line.encode("utf-8", errors="replace")) + 1
            if response_bytes > max_bytes:
                raise AugurError("provider stream exceeded 16 MiB cap")
            stripped = line.strip()
            if not stripped or stripped.startswith(":"):
                continue
            if not stripped.startswith("data:"):
                continue
            payload_str = stripped[5:].strip()
            if payload_str == "[DONE]":
                break
            try:
                chunk = json.loads(payload_str)
            except ValueError:
                continue
            if not isinstance(chunk, dict):
                continue

            if chunk.get("usage") is not None:
                parsed_u = _parse_usage(chunk["usage"])
                if parsed_u is not None:
                    usage = parsed_u
                    raw_usage = chunk["usage"]

            failed = _stream_error(chunk)
            if failed is not None:
                # A stream that ends in an error is not an answer: without this it would read
                # as a model that had nothing to say.
                text = f"provider stream error: {failed[0]}"
                if _status_of(failed[1]) in self._retry.statuses and not text_parts and not acc.started:
                    raise Transient(text)
                raise AugurError(text)

            choices = chunk.get("choices")
            if not isinstance(choices, list) or not choices:
                continue
            choice = choices[0]
            if not isinstance(choice, dict):
                continue
            if choice.get("finish_reason"):
                finish_reason = str(choice["finish_reason"])
            delta = choice.get("delta")
            if not isinstance(delta, dict):
                continue
            piece = delta.get("content")
            if isinstance(piece, str) and piece:
                text_parts.append(piece)
                if on_text_delta:
                    on_text_delta(piece)
            if "tool_calls" in delta and delta["tool_calls"]:
                acc.feed(delta["tool_calls"])

        if usage is None:
            usage = _estimate_usage(request_bytes, response_bytes)
        cost_usd, cost_known = _extract_cost(raw_usage, provider)
        return WireResponse(
            text="".join(text_parts),
            tool_calls=acc.build(),
            usage=usage,
            cost_usd=cost_usd,
            cost_known=cost_known,
            finish_reason=finish_reason,
        )
