"""Direct Anthropic Messages (`/v1/messages`) SSE wire driver for AUGUR (Phase 2).

Security invariants:
- Passes every outbound URL through `netguard.check_and_pin_url` with `follow_redirects=False`
  (pinned IP + `Host` + TLS `sni_hostname`).
- Takes explicit `ProviderSpec.api_key` only; NEVER reads Claude Code OAuth credentials.
- Preserves Anthropic `thinking` / `redacted_thinking` blocks verbatim within a tool loop;
  only strips them on compaction or provider switches (`compact.sanitize_for_provider_switch`).
- Adds `cache_control: {"type": "ephemeral"}` breakpoints on system prompt and last tool schema.
- Falls back to conservative `bytes // 3` over full request + response bytes if usage is absent.
- Tries a request again, a bounded number of times, when the endpoint says "not now" (429, 500,
  502, 503, 529, or an `overloaded_error` at the head of a stream) or the connection was not
  made (see `retry.py`). Every attempt is checked and pinned by the network guard again, and
  nothing is tried again once text has been streamed.
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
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

ANTHROPIC_VERSION = "2023-06-01"
DEFAULT_MAX_TOKENS = 16384

# The `error` events of a stream that say "not now": the streamed spelling of 529, 500 and 429.
_TRANSIENT_STREAM_ERRORS = frozenset({"overloaded_error", "api_error", "rate_limit_error"})


def _messages_url(base_url: str) -> str:
    clean = (base_url or "").strip().rstrip("/")
    if not clean:
        raise AugurError("provider base_url is empty")
    if clean.endswith("/v1/messages") or clean.endswith("/messages"):
        return clean
    if clean.endswith("/v1"):
        return f"{clean}/messages"
    return f"{clean}/v1/messages"


def _openai_tools_to_anthropic(openai_tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for entry in openai_tools:
        fn = entry.get("function") if isinstance(entry, dict) else None
        if not isinstance(fn, dict) or not fn.get("name"):
            continue
        out.append(
            {
                "name": str(fn["name"]),
                "description": str(fn.get("description") or ""),
                "input_schema": fn.get("parameters") or {"type": "object", "properties": {}},
            }
        )
    if out:
        out[-1]["cache_control"] = {"type": "ephemeral"}
    return out


def _canonical_to_anthropic(messages: list[dict[str, Any]]) -> tuple[str, list[dict[str, Any]]]:
    """Convert canonical OpenAI-style history into `(system_prompt, anthropic_messages)`.

    Consecutive `role == "tool"` messages are grouped into one `role == "user"` message containing
    `tool_result` blocks so Anthropic's strict alternating-roles requirement always holds.
    """
    system_parts: list[str] = []
    out: list[dict[str, Any]] = []

    for msg in messages:
        role = msg.get("role")
        if role == "system":
            text = str(msg.get("content") or "").strip()
            if text:
                system_parts.append(text)
            continue

        if role == "user":
            text = str(msg.get("content") or "")
            block = {"type": "text", "text": text}
            if out and out[-1]["role"] == "user":
                out[-1]["content"].append(block)
            else:
                out.append({"role": "user", "content": [block]})
            continue

        if role == "assistant":
            blocks: list[dict[str, Any]] = []
            # Preserve thinking blocks unmodified inside a tool loop (MYTHOS Turn 1).
            for tb in msg.get("thinking_blocks") or []:
                if isinstance(tb, dict) and tb.get("type") in ("thinking", "redacted_thinking"):
                    blocks.append(dict(tb))
            text = msg.get("content")
            if isinstance(text, str) and text:
                blocks.append({"type": "text", "text": text})
            for tc in msg.get("tool_calls") or []:
                fn = tc.get("function") if isinstance(tc, dict) else None
                if not isinstance(fn, dict):
                    continue
                raw_args = str(fn.get("arguments") or "{}")
                try:
                    parsed_args = json.loads(raw_args)
                    if not isinstance(parsed_args, dict):
                        parsed_args = {}
                except ValueError:
                    parsed_args = {}
                blocks.append(
                    {
                        "type": "tool_use",
                        "id": str(tc.get("id") or "call_1"),
                        "name": str(fn.get("name") or ""),
                        "input": parsed_args,
                    }
                )
            if not blocks:
                blocks.append({"type": "text", "text": ""})
            if out and out[-1]["role"] == "assistant":
                out[-1]["content"].extend(blocks)
            else:
                out.append({"role": "assistant", "content": blocks})
            continue

        if role == "tool":
            tr_block = {
                "type": "tool_result",
                "tool_use_id": str(msg.get("tool_call_id") or "call_1"),
                "content": str(msg.get("content") or ""),
            }
            if out and out[-1]["role"] == "user":
                out[-1]["content"].append(tr_block)
            else:
                out.append({"role": "user", "content": [tr_block]})

    return "\n\n".join(system_parts), out


def _estimate_usage(request_bytes: int, response_bytes: int) -> TurnUsage:
    return TurnUsage(
        input_tokens=max(1, (request_bytes + 2) // 3),
        output_tokens=max(1, (response_bytes + 2) // 3) if response_bytes > 0 else 0,
        estimated=True,
    )


class AnthropicWire:
    """Stateless streaming HTTP client for Anthropic `/v1/messages` endpoints."""

    def __init__(
        self,
        *,
        netguard_config: NetGuardConfig | None = None,
        resolver: Resolver | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        retry: RetryPolicy | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        clock: Callable[[], float] = time.monotonic,
        rand: Callable[[], float] = random.random,
        wall: Callable[[], float] = time.time,
    ) -> None:
        self._netguard_config = netguard_config or NetGuardConfig()
        self._resolver = resolver
        self._transport = transport
        self._max_tokens = max_tokens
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
        target_url = _messages_url(provider.base_url)
        effective_cfg = NetGuardConfig(
            denied_cidrs=self._netguard_config.denied_cidrs,
            allow_local=self._netguard_config.allow_local or provider.local,
        )

        system_text, anth_messages = _canonical_to_anthropic(messages)
        anth_tools = _openai_tools_to_anthropic(tools)

        max_tokens = (
            max(1, int(provider.max_tokens))
            if provider.max_tokens is not None
            else self._max_tokens
        )
        payload: dict[str, Any] = {
            "model": provider.model,
            "max_tokens": max_tokens,
            "messages": anth_messages,
            "stream": True,
        }
        if system_text:
            payload["system"] = [
                {"type": "text", "text": system_text, "cache_control": {"type": "ephemeral"}}
            ]
        if anth_tools:
            payload["tools"] = anth_tools
        for key, value in (provider.extra_body or {}).items():
            if key not in payload:
                payload[key] = value

        body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")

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
                    target_url,
                    effective_cfg,
                    body_bytes,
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
        target_url: str,
        netguard_config: NetGuardConfig,
        body_bytes: bytes,
        *,
        timeout: httpx.Timeout,
        on_text_delta: Callable[[str], None] | None,
    ) -> WireResponse:
        """One request. The address is checked and pinned for it, so that an attempt made after
        a wait does not lean on a check made before the wait; a refusal by the guard is final."""
        pinned = await asyncio.to_thread(check_and_pin_url, target_url, netguard_config, resolver=self._resolver)

        reserved = {"host", "content-type", "accept", "anthropic-version"}
        if provider.api_key:
            reserved.add("x-api-key")
        headers: dict[str, str] = {
            k: v for k, v in provider.extra_headers.items() if k.lower() not in reserved
        }
        headers.update({
            "Host": pinned.host_header,
            "Content-Type": "application/json",
            "Accept": "text/event-stream",
            "anthropic-version": ANTHROPIC_VERSION,
        })
        if provider.api_key:
            headers["x-api-key"] = provider.api_key

        extensions: dict[str, Any] = {}
        if pinned.sni_hostname:
            extensions["sni_hostname"] = pinned.sni_hostname

        async with httpx.AsyncClient(
            transport=self._transport,
            follow_redirects=False,
            timeout=timeout,
        ) as client:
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
                if resp.status_code >= 400:
                    err_body = (await resp.aread()).decode("utf-8", errors="replace")
                    text = f"provider HTTP {resp.status_code}: {err_body[:400]}"
                    if status_is_transient(self._retry, resp.status_code, resp.headers):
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

    async def _consume_stream(
        self,
        resp: httpx.Response,
        *,
        provider: ProviderSpec,
        request_bytes: int,
        on_text_delta: Callable[[str], None] | None,
    ) -> WireResponse:
        text_parts: list[str] = []
        blocks: dict[int, dict[str, Any]] = {}
        thinking_blocks: list[dict[str, Any]] = []
        finish_reason = ""
        response_bytes = 0
        got_usage = False
        usage = TurnUsage()

        max_bytes = 16 * 1024 * 1024
        async for line in resp.aiter_lines():
            response_bytes += len(line.encode("utf-8", errors="replace")) + 1
            if response_bytes > max_bytes:
                raise AugurError("provider stream exceeded 16 MiB cap")
            stripped = line.strip()
            if not stripped or not stripped.startswith("data:"):
                continue
            raw_json = stripped[5:].strip()
            if not raw_json or raw_json == "[DONE]":
                continue
            try:
                ev = json.loads(raw_json)
            except ValueError:
                continue
            if not isinstance(ev, dict):
                continue

            etype = ev.get("type")
            if etype == "message_start":
                u = (ev.get("message") or {}).get("usage")
                if isinstance(u, dict):
                    got_usage = True
                    usage.input_tokens += max(0, int(u.get("input_tokens") or 0))
                    usage.cache_read_input_tokens += max(0, int(u.get("cache_read_input_tokens") or 0))
                    usage.cache_creation_input_tokens += max(0, int(u.get("cache_creation_input_tokens") or 0))
                    usage.output_tokens += max(0, int(u.get("output_tokens") or 0))
            elif etype == "content_block_start":
                idx = int(ev.get("index", 0))
                cb = ev.get("content_block")
                if isinstance(cb, dict):
                    btype = cb.get("type")
                    if btype == "tool_use":
                        blocks[idx] = {
                            "type": "tool_use",
                            "id": str(cb.get("id") or f"call_{idx + 1}"),
                            "name": str(cb.get("name") or ""),
                            "args_json": "",
                            "initial_input": cb.get("input") if isinstance(cb.get("input"), dict) else None,
                        }
                    elif btype == "thinking":
                        blocks[idx] = {
                            "type": "thinking",
                            "thinking": str(cb.get("thinking") or ""),
                            "signature": str(cb.get("signature") or ""),
                        }
                    elif btype == "redacted_thinking":
                        blocks[idx] = {"type": "redacted_thinking", "data": str(cb.get("data") or "")}
                    else:
                        blocks[idx] = {"type": "text"}
            elif etype == "content_block_delta":
                idx = int(ev.get("index", 0))
                delta = ev.get("delta")
                if not isinstance(delta, dict):
                    continue
                dtype = delta.get("type")
                if dtype == "text_delta":
                    piece = delta.get("text")
                    if isinstance(piece, str) and piece:
                        text_parts.append(piece)
                        if on_text_delta:
                            on_text_delta(piece)
                elif dtype == "input_json_delta":
                    part = delta.get("partial_json")
                    if isinstance(part, str) and idx in blocks and blocks[idx].get("type") == "tool_use":
                        blocks[idx]["args_json"] += part
                elif dtype == "thinking_delta":
                    part = delta.get("thinking")
                    if isinstance(part, str) and idx in blocks and blocks[idx].get("type") == "thinking":
                        blocks[idx]["thinking"] += part
                elif dtype == "signature_delta":
                    part = delta.get("signature")
                    if isinstance(part, str) and idx in blocks and blocks[idx].get("type") == "thinking":
                        blocks[idx]["signature"] += part
            elif etype == "message_delta":
                delta = ev.get("delta")
                if isinstance(delta, dict) and delta.get("stop_reason"):
                    finish_reason = str(delta["stop_reason"])
                u = ev.get("usage")
                if isinstance(u, dict):
                    got_usage = True
                    out_tok = u.get("output_tokens")
                    if isinstance(out_tok, (int, float)):
                        # Anthropic message_delta.usage.output_tokens is cumulative for the message
                        usage.output_tokens = max(usage.output_tokens, int(out_tok))
            elif etype == "error":
                # A stream that ends in an error is not an answer: without this it would read
                # as a model that had nothing to say.
                err = ev.get("error") if isinstance(ev.get("error"), dict) else {}
                kind = str(err.get("type") or "error")
                text = f"provider stream error: {kind}: {str(err.get('message') or '')[:400]}"
                if kind in _TRANSIENT_STREAM_ERRORS and not text_parts and not blocks:
                    raise Transient(text)
                raise AugurError(text)

        tool_calls: list[ToolCallRequest] = []
        for idx in sorted(blocks):
            b = blocks[idx]
            if b.get("type") == "tool_use":
                raw_args = b["args_json"]
                if not raw_args and b.get("initial_input"):
                    raw_args = json.dumps(b["initial_input"], ensure_ascii=False)
                tool_calls.append(
                    ToolCallRequest(
                        id=b["id"],
                        name=b["name"],
                        raw_arguments=raw_args or "{}",
                    )
                )
            elif b.get("type") == "thinking":
                tb = {"type": "thinking", "thinking": b["thinking"]}
                if b.get("signature"):
                    tb["signature"] = b["signature"]
                thinking_blocks.append(tb)
            elif b.get("type") == "redacted_thinking":
                thinking_blocks.append({"type": "redacted_thinking", "data": b["data"]})

        if not got_usage:
            usage = _estimate_usage(request_bytes, response_bytes)

        cost_usd = 0.0 if provider.local else None
        cost_known = True if provider.local else False
        return WireResponse(
            text="".join(text_parts),
            tool_calls=tool_calls,
            usage=usage,
            cost_usd=cost_usd,
            cost_known=cost_known,
            finish_reason=finish_reason,
            thinking_blocks=thinking_blocks,
        )
