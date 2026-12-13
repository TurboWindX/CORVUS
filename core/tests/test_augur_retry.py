"""A provider request that fails for a passing reason is tried again, within bounds
(`augur/retry.py`, and its use in `wire_anthropic.py`, `wire_openai.py` and `loop.py`).

Nothing here waits or reaches a network: the wires take their sleep, clock and randomness from
the test, and their requests go to an in-memory transport.
"""

from __future__ import annotations

import asyncio
import json
import socket
import ssl
from email.utils import formatdate
from typing import Any

import httpx
import pytest

from turboharness.augur import (
    AnthropicWire,
    AugurError,
    NetGuardConfig,
    NetGuardError,
    OpenAIWire,
    ProviderSpec,
    ToolSpec,
    TurnLimits,
    TurnUsage,
    WireResponse,
    reset_wire_cache,
    run_turn,
)
from turboharness.augur.retry import (
    MIN_TIMEOUT_S,
    NO_RETRY,
    TRANSIENT_STATUSES,
    Attempts,
    RetryPolicy,
    Transient,
    describe,
    retry_after_seconds,
    status_is_transient,
    worth_another_attempt,
)

PUBLIC = "93.184.216.34"
OTHER_PUBLIC = "93.184.216.35"
API_KEY = "sk-test-do-not-print"


class Clock:
    """Time that moves only when something sleeps."""

    def __init__(self) -> None:
        self.now = 0.0
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


class Endpoint:
    """A provider that answers from a script. A step is an exception to raise or a function that
    makes a response; the last step is repeated."""

    def __init__(self, *steps: Any) -> None:
        self.steps = list(steps)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        step = self.steps.pop(0) if len(self.steps) > 1 else self.steps[0]
        if isinstance(step, BaseException):
            raise step
        return step()

    def bodies(self) -> list[dict]:
        return [json.loads(r.content.decode("utf-8")) for r in self.requests]


def status(code: int, body: str = "not now", **headers: str):
    return lambda: httpx.Response(code, headers=headers, text=body)


class Broken(httpx.AsyncByteStream):
    """A response body that breaks off after what it was given."""

    def __init__(self, *chunks: bytes) -> None:
        self.chunks = chunks

    async def __aiter__(self):
        for chunk in self.chunks:
            yield chunk
        raise httpx.ReadError("connection reset")


def _resolver(*addresses: str):
    """A resolver that gives the next address at each lookup (the last one from then on)."""
    left = list(addresses)
    calls: list[str] = []

    def resolve(host: str, port: int) -> list[tuple]:
        calls.append(host)
        address = left.pop(0) if len(left) > 1 else left[0]
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (address, port))]

    resolve.calls = calls  # type: ignore[attr-defined]
    return resolve


class Rig:
    """One of the two wires, with what a test needs to drive it."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.host = "api.anthropic.com" if name == "anthropic" else "api.openai.com"

    def wire(self, endpoint: Endpoint, clock: Clock, **kwargs: Any):
        cls = AnthropicWire if self.name == "anthropic" else OpenAIWire
        kwargs.setdefault("resolver", _resolver(PUBLIC))
        kwargs.setdefault("rand", lambda: 0.0)
        return cls(
            netguard_config=NetGuardConfig(allow_local=False),
            transport=httpx.MockTransport(endpoint),
            sleep=clock.sleep,
            clock=clock,
            **kwargs,
        )

    @property
    def provider(self) -> ProviderSpec:
        return ProviderSpec(
            name=self.name,
            wire=self.name,
            base_url=f"https://{self.host}",
            model="some-model",
            api_key=API_KEY,
        )

    def stream(self, *events: dict) -> bytes:
        if self.name == "anthropic":
            return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()
        return ("".join(f"data: {json.dumps(e)}\n\n" for e in events) + "data: [DONE]\n\n").encode()

    def text_events(self, text: str) -> list[dict]:
        if self.name == "anthropic":
            return [
                {"type": "message_start", "message": {"usage": {"input_tokens": 3, "output_tokens": 1}}},
                {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
                {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}},
            ]
        return [{"choices": [{"delta": {"content": text}}]}]

    def answer(self, text: str = "ok"):
        body = self.stream(*self.text_events(text))
        return lambda: httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)

    def ask(self, wire, **kwargs: Any) -> WireResponse:
        return asyncio.run(wire.complete(self.provider, [{"role": "user", "content": "hi"}], [], **kwargs))


@pytest.fixture(params=["anthropic", "openai"])
def rig(request) -> Rig:
    reset_wire_cache()
    return Rig(request.param)


# ---------------------------------------------------------------------------- statuses


@pytest.mark.parametrize("code", [429, 500, 502, 503, 529])
def test_a_status_that_says_not_now_is_tried_again(rig: Rig, code: int) -> None:
    endpoint, clock = Endpoint(status(code), rig.answer("done")), Clock()
    reply = rig.ask(rig.wire(endpoint, clock))
    assert reply.text == "done"
    assert len(endpoint.requests) == 2
    assert clock.slept == [0.5]


@pytest.mark.parametrize("code", [400, 401, 403, 404, 405, 409, 413, 422, 501, 504])
def test_a_status_that_describes_the_request_is_not_tried_again(rig: Rig, code: int) -> None:
    endpoint, clock = Endpoint(status(code, "no"), rig.answer()), Clock()
    with pytest.raises(AugurError, match=f"provider HTTP {code}: no") as failure:
        rig.ask(rig.wire(endpoint, clock))
    assert len(endpoint.requests) == 1
    assert clock.slept == []
    assert "attempts" not in str(failure.value)


def test_the_wait_doubles_and_the_attempts_end(rig: Rig) -> None:
    endpoint, clock = Endpoint(status(503)), Clock()
    with pytest.raises(AugurError, match=r"provider HTTP 503: not now \(after 4 attempts\)") as failure:
        rig.ask(rig.wire(endpoint, clock))
    assert len(endpoint.requests) == 4
    assert clock.slept == [0.5, 1.0, 2.0]
    assert API_KEY not in str(failure.value)


def test_the_wait_has_a_ceiling_and_jitter_stays_in_its_upper_half(rig: Rig) -> None:
    policy = RetryPolicy(attempts=8, base_delay_s=1.0, max_delay_s=4.0)
    endpoint, clock = Endpoint(status(500)), Clock()
    with pytest.raises(AugurError, match="after 8 attempts"):
        rig.ask(rig.wire(endpoint, clock, retry=policy, rand=lambda: 1.0))
    assert clock.slept == [1.0, 2.0, 4.0, 4.0, 4.0, 4.0, 4.0]

    draws = iter([0.0, 0.25, 0.5, 0.75, 1.0, 7.0, -3.0])  # the last two are outside [0, 1]
    endpoint, clock = Endpoint(status(500)), Clock()
    with pytest.raises(AugurError):
        rig.ask(rig.wire(endpoint, clock, retry=policy, rand=lambda: next(draws)))
    ceilings = [1.0, 2.0, 4.0, 4.0, 4.0, 4.0, 4.0]
    assert clock.slept == [0.5, 1.25, 3.0, 3.5, 4.0, 4.0, 2.0]
    assert all(c / 2 <= waited <= c for c, waited in zip(ceilings, clock.slept, strict=True))


def test_a_policy_of_one_attempt_tries_nothing_again(rig: Rig) -> None:
    endpoint, clock = Endpoint(status(503), rig.answer()), Clock()
    with pytest.raises(AugurError, match="provider HTTP 503"):
        rig.ask(rig.wire(endpoint, clock, retry=NO_RETRY))
    assert len(endpoint.requests) == 1 and clock.slept == []


def test_every_attempt_sends_the_same_request(rig: Rig) -> None:
    endpoint, clock = Endpoint(status(502), status(429), rig.answer()), Clock()
    rig.ask(rig.wire(endpoint, clock))
    sent = [r.content for r in endpoint.requests]
    assert len(sent) == 3 and sent[0] == sent[1] == sent[2]
    assert {r.method for r in endpoint.requests} == {"POST"}


def test_an_endpoint_that_says_not_to_ask_again_is_not_asked_again(rig: Rig) -> None:
    endpoint, clock = Endpoint(status(503, **{"x-should-retry": "false"}), rig.answer()), Clock()
    with pytest.raises(AugurError, match="provider HTTP 503"):
        rig.ask(rig.wire(endpoint, clock))
    assert len(endpoint.requests) == 1 and clock.slept == []


# ------------------------------------------------------------------------- Retry-After


def test_the_wait_an_endpoint_asks_for_is_kept(rig: Rig) -> None:
    endpoint, clock = Endpoint(status(429, **{"retry-after": "7"}), rig.answer()), Clock()
    rig.ask(rig.wire(endpoint, clock))
    assert clock.slept == [7.0]

    # jitter is added to it, never taken from it
    endpoint, clock = Endpoint(status(429, **{"retry-after": "7"}), rig.answer()), Clock()
    rig.ask(rig.wire(endpoint, clock, rand=lambda: 1.0))
    assert clock.slept == [8.0]

    endpoint, clock = Endpoint(status(429, **{"retry-after-ms": "1500"}), rig.answer()), Clock()
    rig.ask(rig.wire(endpoint, clock))
    assert clock.slept == [1.5]

    # shorter than the wait the wire would have made anyway: the longer of the two
    endpoint, clock = Endpoint(status(503, **{"retry-after": "0"}), rig.answer()), Clock()
    rig.ask(rig.wire(endpoint, clock))
    assert clock.slept == [0.5]


def test_a_date_to_wait_until_is_read_against_the_wall_clock(rig: Rig) -> None:
    now = 1_800_000_000.0
    header = formatdate(now + 12, usegmt=True)
    endpoint, clock = Endpoint(status(503, **{"retry-after": header}), rig.answer()), Clock()
    rig.ask(rig.wire(endpoint, clock, wall=lambda: now))
    assert clock.slept == [12.0]


def test_a_wait_longer_than_the_wire_will_make_ends_the_attempts(rig: Rig) -> None:
    endpoint, clock = Endpoint(status(429, **{"retry-after": "3600"}), rig.answer()), Clock()
    with pytest.raises(AugurError, match=r"provider HTTP 429.*asked for a wait of 3600s"):
        rig.ask(rig.wire(endpoint, clock))
    assert len(endpoint.requests) == 1 and clock.slept == []


def test_reading_the_header() -> None:
    wall = lambda: 1_800_000_000.0  # noqa: E731
    cases: list[tuple[dict[str, str], float | None]] = [
        ({}, None),
        ({"retry-after": ""}, None),
        ({"retry-after": "5"}, 5.0),
        ({"retry-after": " 2.5 "}, 2.5),
        ({"retry-after": "0"}, 0.0),
        ({"retry-after": "-4"}, None),
        ({"retry-after": "nan"}, None),
        ({"retry-after": "inf"}, None),
        ({"retry-after": "soon"}, None),
        ({"retry-after": formatdate(1_800_000_030.0, usegmt=True)}, 30.0),
        ({"retry-after": formatdate(1_799_999_000.0, usegmt=True)}, 0.0),  # a date already past
        ({"retry-after-ms": "250"}, 0.25),
        ({"retry-after-ms": "250", "retry-after": "9"}, 0.25),
        ({"retry-after-ms": "x", "retry-after": "9"}, 9.0),
        ({"retry-after-ms": "-1", "retry-after": "9"}, 9.0),
    ]
    for headers, expected in cases:
        assert retry_after_seconds(httpx.Headers(headers), wall=wall) == expected, headers


# --------------------------------------------------------------------- transport errors


@pytest.mark.parametrize(
    "error",
    [
        httpx.ConnectError("refused"),
        httpx.ConnectTimeout(""),
        httpx.WriteError("broken pipe"),
        httpx.WriteTimeout(""),
        httpx.ReadError("reset"),
        httpx.RemoteProtocolError("server disconnected without sending a response"),
    ],
    ids=lambda e: type(e).__name__,
)
def test_a_connection_that_was_not_made_is_tried_again(rig: Rig, error: Exception) -> None:
    endpoint, clock = Endpoint(error, error, rig.answer("through")), Clock()
    assert rig.ask(rig.wire(endpoint, clock)).text == "through"
    assert len(endpoint.requests) == 3
    assert clock.slept == [0.5, 1.0]

    endpoint, clock = Endpoint(error), Clock()
    with pytest.raises(AugurError, match=rf"provider request failed: {type(error).__name__}.*after 4 attempts"):
        rig.ask(rig.wire(endpoint, clock))
    assert len(endpoint.requests) == 4


def _bad_certificate() -> httpx.ConnectError:
    try:
        try:
            raise ssl.SSLCertVerificationError("certificate verify failed")
        except ssl.SSLError as cause:
            raise httpx.ConnectError("tls") from cause
    except httpx.ConnectError as error:
        return error


@pytest.mark.parametrize(
    "error",
    [
        httpx.ReadTimeout(""),  # the endpoint has the request and is slow
        httpx.PoolTimeout(""),
        httpx.LocalProtocolError("illegal header"),
        httpx.UnsupportedProtocol("no"),
        _bad_certificate(),
    ],
    ids=["ReadTimeout", "PoolTimeout", "LocalProtocolError", "UnsupportedProtocol", "certificate"],
)
def test_a_failure_that_would_only_repeat_is_not_tried_again(rig: Rig, error: Exception) -> None:
    endpoint, clock = Endpoint(error, rig.answer()), Clock()
    with pytest.raises(AugurError, match=f"provider request failed: {type(error).__name__}") as failure:
        rig.ask(rig.wire(endpoint, clock))
    assert failure.value.__cause__ is error
    assert len(endpoint.requests) == 1 and clock.slept == []


# ------------------------------------------------------------------ once a stream began


def test_a_stream_that_breaks_off_is_not_asked_for_again(rig: Rig) -> None:
    """After the status line text may already be in front of the operator: a second answer
    would be shown after the first half of the first."""
    head = rig.stream(*rig.text_events("par")).replace(b"data: [DONE]\n\n", b"")
    broken = lambda: httpx.Response(  # noqa: E731
        200, headers={"content-type": "text/event-stream"}, stream=Broken(head)
    )
    seen: list[str] = []
    endpoint, clock = Endpoint(broken, rig.answer("whole")), Clock()
    with pytest.raises(AugurError, match="provider response broke off: ReadError: connection reset"):
        rig.ask(rig.wire(endpoint, clock), on_text_delta=seen.append)
    assert seen == ["par"]
    assert len(endpoint.requests) == 1 and clock.slept == []

    # the same before any text arrived: a status line was read, and that is where it ends
    empty = lambda: httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=Broken())  # noqa: E731
    endpoint, clock = Endpoint(empty, rig.answer("whole")), Clock()
    with pytest.raises(AugurError, match="provider response broke off"):
        rig.ask(rig.wire(endpoint, clock))
    assert len(endpoint.requests) == 1 and clock.slept == []


def test_text_of_a_failed_attempt_never_reaches_the_operator(rig: Rig) -> None:
    seen: list[str] = []
    endpoint, clock = Endpoint(status(503, "half an answer"), rig.answer("whole")), Clock()
    reply = rig.ask(rig.wire(endpoint, clock), on_text_delta=seen.append)
    assert reply.text == "whole" and seen == ["whole"]


def _anthropic_stream(*events: dict):
    body = Rig("anthropic").stream(*events)
    return lambda: httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)


def test_anthropic_overload_at_the_head_of_a_stream_is_tried_again() -> None:
    rig = Rig("anthropic")
    overloaded = {"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}}
    endpoint, clock = Endpoint(_anthropic_stream(overloaded), rig.answer("then fine")), Clock()
    assert rig.ask(rig.wire(endpoint, clock)).text == "then fine"
    assert len(endpoint.requests) == 2 and clock.slept == [0.5]

    # the same event after text: an error, and no second answer
    seen: list[str] = []
    late = _anthropic_stream(*rig.text_events("par"), overloaded)
    endpoint, clock = Endpoint(late, rig.answer("whole")), Clock()
    with pytest.raises(AugurError, match="provider stream error: overloaded_error: Overloaded"):
        rig.ask(rig.wire(endpoint, clock), on_text_delta=seen.append)
    assert seen == ["par"] and len(endpoint.requests) == 1 and clock.slept == []

    # and after the start of a tool call, which the turn would otherwise be given twice
    began = {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "t1", "name": "scan", "input": {}}}
    endpoint, clock = Endpoint(_anthropic_stream(began, overloaded), rig.answer("whole")), Clock()
    with pytest.raises(AugurError, match="provider stream error: overloaded_error"):
        rig.ask(rig.wire(endpoint, clock))
    assert len(endpoint.requests) == 1 and clock.slept == []

    # an error that describes the request, wherever it comes
    invalid = {"type": "error", "error": {"type": "invalid_request_error", "message": "bad tool"}}
    endpoint, clock = Endpoint(_anthropic_stream(invalid), rig.answer()), Clock()
    with pytest.raises(AugurError, match="provider stream error: invalid_request_error: bad tool"):
        rig.ask(rig.wire(endpoint, clock))
    assert len(endpoint.requests) == 1


def test_anthropic_stream_that_only_errors_is_not_an_empty_answer() -> None:
    """Before, such a stream read as a model that had nothing to say, and the turn ended well."""
    rig = Rig("anthropic")
    overloaded = {"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}}
    endpoint, clock = Endpoint(_anthropic_stream(overloaded)), Clock()
    with pytest.raises(AugurError, match=r"overloaded_error: Overloaded \(after 4 attempts\)"):
        rig.ask(rig.wire(endpoint, clock))
    assert len(endpoint.requests) == 4


def _openai_stream(*chunks: dict):
    body = Rig("openai").stream(*chunks)
    return lambda: httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)


def test_openai_error_in_place_of_an_answer() -> None:
    reset_wire_cache()
    rig = Rig("openai")
    upstream = {"error": {"message": "upstream unavailable", "code": 502}}
    endpoint, clock = Endpoint(_openai_stream(upstream), rig.answer("then fine")), Clock()
    assert rig.ask(rig.wire(endpoint, clock)).text == "then fine"
    assert len(endpoint.requests) == 2 and clock.slept == [0.5]

    for code in ("503", 529):
        endpoint, clock = Endpoint(_openai_stream({"error": {"message": "busy", "code": code}}), rig.answer()), Clock()
        rig.ask(rig.wire(endpoint, clock))
        assert len(endpoint.requests) == 2

    # after text: an error, and no second answer
    seen: list[str] = []
    late = _openai_stream(*rig.text_events("par"), upstream)
    endpoint, clock = Endpoint(late, rig.answer("whole")), Clock()
    with pytest.raises(AugurError, match="provider stream error: upstream unavailable"):
        rig.ask(rig.wire(endpoint, clock), on_text_delta=seen.append)
    assert seen == ["par"] and len(endpoint.requests) == 1

    # after part of a tool call: the same
    call = {"choices": [{"delta": {"tool_calls": [{"index": 0, "id": "c1", "function": {"name": "x", "arguments": "{"}}]}}]}
    endpoint, clock = Endpoint(_openai_stream(call, upstream), rig.answer("whole")), Clock()
    with pytest.raises(AugurError, match="provider stream error"):
        rig.ask(rig.wire(endpoint, clock))
    assert len(endpoint.requests) == 1

    # an error that is about the request, as a code or as words
    for error in ({"message": "context too long", "code": "context_length_exceeded"}, "model not found", {"message": "no", "code": 400}):
        endpoint, clock = Endpoint(_openai_stream({"error": error}), rig.answer()), Clock()
        with pytest.raises(AugurError, match="provider stream error"):
            rig.ask(rig.wire(endpoint, clock))
        assert len(endpoint.requests) == 1 and clock.slept == []

    # a chunk that names no error is a chunk like any other
    quiet = _openai_stream({"error": None, "choices": [{"delta": {"content": "fine"}}]})
    endpoint, clock = Endpoint(quiet), Clock()
    assert rig.ask(rig.wire(endpoint, clock)).text == "fine"


def test_openai_stream_options_fallback_is_not_one_of_the_attempts() -> None:
    reset_wire_cache()
    rig = Rig("openai")
    endpoint, clock = Endpoint(
        status(400, "unknown field stream_options"),  # sent again at once, without the field
        status(503),
        status(503),
        status(503),
        rig.answer("fourth attempt"),
    ), Clock()
    assert rig.ask(rig.wire(endpoint, clock)).text == "fourth attempt"
    bodies = endpoint.bodies()
    assert len(bodies) == 5
    assert "stream_options" in bodies[0]
    assert all("stream_options" not in body for body in bodies[1:])
    assert clock.slept == [0.5, 1.0, 2.0]


def test_openai_account_out_of_credit_is_not_a_passing_refusal() -> None:
    reset_wire_cache()
    rig = Rig("openai")
    body = json.dumps({"error": {"message": "You exceeded your current quota", "code": "insufficient_quota"}})
    endpoint, clock = Endpoint(status(429, body), rig.answer()), Clock()
    with pytest.raises(AugurError, match="provider HTTP 429"):
        rig.ask(rig.wire(endpoint, clock))
    assert len(endpoint.requests) == 1 and clock.slept == []


# --------------------------------------------------------------------- the turn's time


def test_no_wait_is_begun_that_would_end_after_the_turns_time(rig: Rig) -> None:
    endpoint, clock = Endpoint(status(503)), Clock()
    with pytest.raises(AugurError, match=r"provider HTTP 503.*after 3 attempts"):
        rig.ask(rig.wire(endpoint, clock), budget_s=1.6)
    # 0.5 and 1.0 fit in 1.6 seconds; the wait of 2.0 that would follow does not
    assert clock.slept == [0.5, 1.0]
    assert len(endpoint.requests) == 3
    assert clock.now <= 1.6

    endpoint, clock = Endpoint(status(429, **{"retry-after": "5"}), rig.answer()), Clock()
    with pytest.raises(AugurError, match=r"provider HTTP 429.*the turn has no time left"):
        rig.ask(rig.wire(endpoint, clock), budget_s=2.0)
    assert len(endpoint.requests) == 1 and clock.slept == []

    # no time at all: the request is still made once, as it would be without a retry
    endpoint, clock = Endpoint(status(503), rig.answer()), Clock()
    with pytest.raises(AugurError, match="provider HTTP 503"):
        rig.ask(rig.wire(endpoint, clock), budget_s=0.0)
    assert len(endpoint.requests) == 1 and clock.slept == []


def test_a_later_attempt_has_no_timeout_longer_than_the_time_left(rig: Rig) -> None:
    endpoint, clock = Endpoint(status(503), status(503), rig.answer()), Clock()
    rig.ask(rig.wire(endpoint, clock, rand=lambda: 1.0), timeout_s=300.0, budget_s=12.0)
    timeouts = [r.extensions["timeout"] for r in endpoint.requests]
    # the first attempt is the request the caller asked for
    assert timeouts[0] == {"connect": 20.0, "read": 300.0, "write": 30.0, "pool": 10.0}
    # after a second's wait eleven are left; after two more, nine
    assert timeouts[1] == {"connect": 11.0, "read": 11.0, "write": 11.0, "pool": 10.0}
    assert timeouts[2] == {"connect": 9.0, "read": 9.0, "write": 9.0, "pool": 10.0}

    # without a limit every attempt has the caller's timeouts
    endpoint, clock = Endpoint(status(503), rig.answer()), Clock()
    rig.ask(rig.wire(endpoint, clock), timeout_s=45.0)
    assert [r.extensions["timeout"]["read"] for r in endpoint.requests] == [45.0, 45.0]


def test_attempts_never_cut_a_timeout_below_the_floor() -> None:
    clock = Clock()
    attempts = Attempts(RetryPolicy(), budget_s=6.0, clock=clock, sleep=clock.sleep, rand=lambda: 0.0)
    attempts.begin()
    clock.now = 5.5
    attempts.begin()
    assert attempts.left() == 0.5
    assert attempts.timeout(300.0).read == 5.0
    assert attempts.timeout(2.0).read == 2.0  # a caller that asked for less keeps less


class _NoTools:
    async def list_tools(self) -> list[ToolSpec]:
        return []

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        raise AssertionError("no tool is offered")


def test_a_turn_gives_its_request_the_time_it_has_left(rig: Rig) -> None:
    """The turn loop hands the wire the turn's remaining time, so that a refusal with a long
    wait ends the turn's request and not its time cap."""
    endpoint, clock = Endpoint(status(429, **{"retry-after": "30"}), rig.answer("too late")), Clock()
    wire = rig.wire(endpoint, clock)

    async def go() -> list[dict]:
        return [
            event
            async for event in run_turn(
                provider=rig.provider,
                mcp=_NoTools(),
                system_prompt="",
                user_prompt="hi",
                limits=TurnLimits(seconds=20.0),
                wire=wire,
                clock=clock,
            )
        ]

    with pytest.raises(AugurError, match="provider HTTP 429.*the turn has no time left"):
        asyncio.run(go())
    assert len(endpoint.requests) == 1 and clock.slept == []

    # with time for it, the same refusal is waited out and the turn goes on
    endpoint, clock = Endpoint(status(429, **{"retry-after": "30"}), rig.answer("in time")), Clock()
    wire = rig.wire(endpoint, clock)

    async def roomy() -> list[dict]:
        return [
            event
            async for event in run_turn(
                provider=rig.provider,
                mcp=_NoTools(),
                system_prompt="",
                user_prompt="hi",
                limits=TurnLimits(seconds=600.0),
                wire=wire,
                clock=clock,
            )
        ]

    events = asyncio.run(roomy())
    assert events[-1]["subtype"] == "success" and events[-1]["result"] == "in time"
    assert clock.slept == [30.0]


class _BudgetWire:
    """A wire that records the time it was given, and takes ten seconds over each request."""

    def __init__(self, clock: Clock, *replies: WireResponse) -> None:
        self.clock, self.replies = clock, list(replies)
        self.budgets: list[float | None] = []

    async def complete(self, provider, messages, tools, *, timeout_s=120.0, on_text_delta=None, budget_s=None):
        self.budgets.append(budget_s)
        self.clock.now += 10.0
        return self.replies.pop(0)


class _OlderWire:
    """A stand-in written before `budget_s` existed."""

    def __init__(self, reply: WireResponse) -> None:
        self.reply, self.calls = reply, 0

    async def complete(self, provider, messages, tools, *, timeout_s=120.0, on_text_delta=None):
        self.calls += 1
        return self.reply


def _said(text: str, *calls: str) -> WireResponse:
    from turboharness.augur import ToolCallRequest

    return WireResponse(
        text=text,
        tool_calls=[ToolCallRequest(id=f"c{n}", name=name, raw_arguments="{}") for n, name in enumerate(calls)],
        usage=TurnUsage(input_tokens=1, output_tokens=1),
    )


def test_the_time_kept_for_the_closing_step_is_not_spent_on_waits() -> None:
    provider = ProviderSpec(name="p", wire="openai", base_url="https://api.openai.com", model="m")

    def turn(wire, **kwargs: Any) -> list[dict]:
        async def go() -> list[dict]:
            return [
                event
                async for event in run_turn(
                    provider=provider, mcp=_NoTools(), system_prompt="", user_prompt="hi", wire=wire, **kwargs
                )
            ]

        return asyncio.run(go())

    # without a closing step the request has all of the turn's time
    clock = Clock()
    wire = _BudgetWire(clock, _said("done"))
    turn(wire, limits=TurnLimits(seconds=100.0), clock=clock)
    assert wire.budgets == [100.0]

    # with one, a fifth of the turn is kept back from the working step, and the closing step
    # (reached here through the tool-call cap) has what is then left
    clock = Clock()
    wire = _BudgetWire(clock, _said("", "scan"), _said("REPORT"))
    events = turn(wire, limits=TurnLimits(calls=0, seconds=100.0), clock=clock, wrap_up="Report now: {reason}")
    assert wire.budgets == [80.0, 90.0]
    assert events[-1]["subtype"] == "capped" and events[-1]["result"] == "REPORT"

    # a wire that does not take the argument is called as it always was
    older = _OlderWire(_said("done"))
    events = turn(older, limits=TurnLimits(seconds=100.0))
    assert older.calls == 1 and events[-1]["subtype"] == "success"


# ------------------------------------------------------------------------ cancellation


def test_a_cancelled_turn_is_not_tried_again_while_it_waits(rig: Rig) -> None:
    endpoint, clock = Endpoint(status(503), rig.answer()), Clock()

    async def go() -> None:
        waiting = asyncio.Event()

        async def sleep(_seconds: float) -> None:
            waiting.set()
            await asyncio.Event().wait()

        wire = rig.wire(endpoint, clock)
        wire._sleep = sleep
        task = asyncio.ensure_future(wire.complete(rig.provider, [{"role": "user", "content": "hi"}], []))
        await waiting.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(go())
    assert len(endpoint.requests) == 1


def test_a_cancelled_turn_is_not_tried_again_while_it_asks(rig: Rig) -> None:
    clock = Clock()
    requests: list[httpx.Request] = []

    async def go() -> None:
        asked = asyncio.Event()

        async def never(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            asked.set()
            await asyncio.Event().wait()
            raise AssertionError("not reached")

        wire = rig.wire(never, clock)  # type: ignore[arg-type]
        task = asyncio.ensure_future(wire.complete(rig.provider, [{"role": "user", "content": "hi"}], []))
        await asked.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(go())
    assert len(requests) == 1 and clock.slept == []


# ---------------------------------------------------------------------- network guard


def test_every_attempt_is_pinned_to_an_address_checked_for_it(rig: Rig) -> None:
    resolver = _resolver(PUBLIC, OTHER_PUBLIC)
    endpoint, clock = Endpoint(status(503), httpx.ConnectError("refused"), rig.answer()), Clock()
    rig.ask(rig.wire(endpoint, clock, resolver=resolver))

    assert resolver.calls == [rig.host] * 3  # looked up and checked once per attempt
    assert [r.url.host for r in endpoint.requests] == [PUBLIC, OTHER_PUBLIC, OTHER_PUBLIC]
    for request in endpoint.requests:
        assert request.url.scheme == "https"
        assert request.headers["host"] == rig.host
        assert request.extensions["sni_hostname"] == rig.host


def test_a_name_that_moves_to_a_refused_address_ends_the_attempts(rig: Rig) -> None:
    """Between two attempts a name can come to point somewhere else. The second attempt is not
    sent to an address the guard refuses, and the refusal is not something to wait out."""
    for refused in ("10.213.250.2", "127.0.0.1", "169.254.169.254"):
        resolver = _resolver(PUBLIC, refused)
        endpoint, clock = Endpoint(status(503), rig.answer("leaked")), Clock()
        with pytest.raises(NetGuardError):
            rig.ask(rig.wire(endpoint, clock, resolver=resolver))
        assert len(endpoint.requests) == 1
        assert [r.url.host for r in endpoint.requests] == [PUBLIC]
        assert clock.slept == [0.5]


def test_a_redirect_met_on_a_later_attempt_is_not_followed(rig: Rig) -> None:
    redirect = lambda: httpx.Response(307, headers={"Location": "http://10.213.250.2/v1"})  # noqa: E731
    endpoint, clock = Endpoint(status(503), redirect, rig.answer("followed")), Clock()
    with pytest.raises(AugurError, match="redirected"):
        rig.ask(rig.wire(endpoint, clock))
    assert len(endpoint.requests) == 2
    assert {r.url.host for r in endpoint.requests} == {PUBLIC}


def test_the_key_goes_only_to_the_pinned_address_and_into_no_error(rig: Rig) -> None:
    endpoint, clock = Endpoint(status(500, "upstream said no")), Clock()
    with pytest.raises(AugurError) as failure:
        rig.ask(rig.wire(endpoint, clock))
    assert API_KEY not in str(failure.value)
    header = "x-api-key" if rig.name == "anthropic" else "authorization"
    assert all(API_KEY in r.headers[header] and r.url.host == PUBLIC for r in endpoint.requests)


# ------------------------------------------------------------- policy and classification


def test_the_policy_defaults_and_no_retry() -> None:
    policy = RetryPolicy()
    assert policy.attempts == 4
    assert policy.base_delay_s == 1.0
    assert policy.max_delay_s == 20.0
    assert policy.max_retry_after_s == 60.0
    assert policy.statuses is TRANSIENT_STATUSES
    assert TRANSIENT_STATUSES == frozenset({429, 500, 502, 503, 529})
    assert NO_RETRY.attempts == 1


def test_a_transient_failure_carries_what_the_endpoint_asked_for() -> None:
    plain = Transient("try later")
    assert str(plain) == "try later" and plain.retry_after is None

    asked = Transient("slow down", retry_after=3.5)
    assert str(asked) == "slow down" and asked.retry_after == 3.5


def test_status_is_transient_only_for_what_the_policy_lists() -> None:
    policy = RetryPolicy()
    for code in (429, 500, 502, 503, 529):
        assert status_is_transient(policy, code, httpx.Headers()) is True
    for code in (200, 400, 401, 403, 404, 504):
        assert status_is_transient(policy, code, {}) is False

    assert status_is_transient(policy, 503, {"x-should-retry": "false"}) is False
    assert status_is_transient(policy, 503, {"x-should-retry": " FALSE "}) is False
    assert status_is_transient(policy, 503, {"x-should-retry": "true"}) is True

    narrowed = RetryPolicy(statuses=frozenset({529}))
    assert status_is_transient(narrowed, 503, {}) is False
    assert status_is_transient(narrowed, 529, {}) is True


def test_only_transport_errors_before_a_response_are_worth_another_attempt() -> None:
    for error in (
        httpx.ConnectError("refused"),
        httpx.ConnectTimeout(""),
        httpx.WriteError("broken pipe"),
        httpx.WriteTimeout(""),
        httpx.ReadError("reset"),
        httpx.RemoteProtocolError("gone"),
    ):
        assert worth_another_attempt(error) is True, type(error).__name__

    for error in (
        httpx.ReadTimeout("slow"),
        httpx.PoolTimeout(""),
        httpx.LocalProtocolError("bad"),
        ValueError("not a transport"),
        ssl.SSLCertVerificationError("certificate verify failed"),
    ):
        assert worth_another_attempt(error) is False, type(error).__name__

    # a certificate error reached through a connection error is still the same on every attempt
    assert worth_another_attempt(_bad_certificate()) is False


def test_describe_names_the_kind_and_keeps_its_text() -> None:
    assert describe(httpx.ConnectError("refused")) == "ConnectError: refused"
    assert describe(httpx.ConnectError("")) == "ConnectError"
    assert describe(httpx.ConnectError("   ")) == "ConnectError"


# -------------------------------------------------------------------------- Attempts


def test_attempts_counts_and_reports_what_is_left() -> None:
    clock = Clock()
    attempts = Attempts(RetryPolicy(attempts=3), clock=clock, sleep=clock.sleep, rand=lambda: 0.0)
    assert attempts.made == 0 and attempts.left() is None
    attempts.begin()
    assert attempts.made == 1 and attempts.left() is None

    limited = Attempts(RetryPolicy(), budget_s=10.0, clock=clock, sleep=clock.sleep, rand=lambda: 0.0)
    assert limited.left() == 10.0
    clock.now = 4.0
    assert limited.left() == 6.0

    # a budget that is already spent (or negative) leaves no time at all
    spent = Attempts(RetryPolicy(), budget_s=-5.0, clock=clock, sleep=clock.sleep, rand=lambda: 0.0)
    assert spent.left() == 0.0


def test_the_delay_doubles_to_its_ceiling_and_jitter_stays_in_the_upper_half() -> None:
    clock = Clock()

    def delays(rand: float) -> list[float]:
        attempts = Attempts(
            RetryPolicy(base_delay_s=1.0, max_delay_s=5.0),
            clock=clock,
            sleep=clock.sleep,
            rand=lambda: rand,
        )
        out = []
        for _ in range(5):
            attempts.begin()
            out.append(attempts.delay())
        return out

    assert delays(0.0) == [0.5, 1.0, 2.0, 2.5, 2.5]
    assert delays(1.0) == [1.0, 2.0, 4.0, 5.0, 5.0]


def test_a_requested_wait_is_never_shortened_by_the_backoff() -> None:
    clock = Clock()

    def attempt_wait(rand: float, retry_after: float) -> float:
        attempts = Attempts(
            RetryPolicy(base_delay_s=1.0, max_delay_s=20.0),
            clock=clock,
            sleep=clock.sleep,
            rand=lambda: rand,
        )
        attempts.begin()
        return attempts.delay(retry_after)

    assert attempt_wait(0.0, 7.0) == 7.0  # the backoff of 0.5 is shorter
    assert attempt_wait(1.0, 7.0) == 8.0  # jitter is added to it, never taken from it


def test_wait_stops_at_the_attempt_count_the_ceiling_and_the_clock() -> None:
    clock = Clock()
    one = Attempts(RetryPolicy(attempts=1), clock=clock, sleep=clock.sleep, rand=lambda: 0.0)
    one.begin()
    assert asyncio.run(one.wait()) is False
    assert one.stopped == "no attempts left"

    asked = Attempts(RetryPolicy(max_retry_after_s=60.0), clock=clock, sleep=clock.sleep, rand=lambda: 0.0)
    asked.begin()
    assert asyncio.run(asked.wait(retry_after=61.0)) is False
    assert "asked for a wait" in asked.stopped

    short = Attempts(RetryPolicy(attempts=3), budget_s=1.0, clock=clock, sleep=clock.sleep, rand=lambda: 0.0)
    short.begin()
    assert asyncio.run(short.wait(retry_after=1.0)) is False
    assert short.stopped == "the turn has no time left for it"

    roomy = Attempts(RetryPolicy(attempts=3), budget_s=10.0, clock=clock, sleep=clock.sleep, rand=lambda: 0.0)
    roomy.begin()
    assert asyncio.run(roomy.wait()) is True
    assert clock.slept == [0.5]


def test_the_suffix_says_how_many_attempts_or_why_there_were_no_more() -> None:
    clock = Clock()
    first = Attempts(RetryPolicy(), clock=clock, sleep=clock.sleep, rand=lambda: 0.0)
    assert first.suffix() == ""
    first.begin()
    assert first.suffix() == ""
    first.begin()
    assert first.suffix() == " (after 2 attempts)"

    stopped = Attempts(RetryPolicy(attempts=1), clock=clock, sleep=clock.sleep, rand=lambda: 0.0)
    stopped.begin()
    asyncio.run(stopped.wait())
    assert stopped.suffix() == ""  # running out of attempts is not worth saying

    slow = Attempts(RetryPolicy(), clock=clock, sleep=clock.sleep, rand=lambda: 0.0)
    slow.begin()
    asyncio.run(slow.wait(retry_after=120.0))
    assert slow.suffix() == " (not tried again: the endpoint asked for a wait of 120s)"


def test_a_later_attempt_never_has_a_timeout_below_the_floor() -> None:
    clock = Clock()
    attempts = Attempts(RetryPolicy(), budget_s=6.0, clock=clock, sleep=clock.sleep, rand=lambda: 0.0)
    assert attempts.timeout(300.0).read == 300.0  # the first attempt is the caller's request
    clock.now = 5.5
    attempts.begin()
    attempts.begin()
    assert attempts.left() == 0.5
    assert attempts.timeout(300.0).read == MIN_TIMEOUT_S
