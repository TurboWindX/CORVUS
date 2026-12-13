"""Bounded retry for AUGUR's provider requests: which failures are worth another attempt, how
long to wait before it, and when to stop.

What is tried again:
- An HTTP status that says "not now": 429, 500, 502, 503, 529. No other status is, a 4xx that
  describes the request (400, 401, 403, 404, 422) least of all: the same request gets the same
  answer.
- A transport error raised before any response arrived, when it says the connection was not made
  or was dropped (see `worth_another_attempt`). A read timeout is left out on purpose: the
  endpoint has the request and is slow, and asking again doubles its work and the wait.

What is never tried again: anything after a 2xx status line, since by then text may have reached
the operator; a redirect; a refusal by the network guard; a cancelled turn (cancellation is not
caught anywhere here, and a wait is an ordinary cancellable sleep).

The wait doubles from `base_delay_s` up to `max_delay_s`, with jitter over the upper half so that
several workers refused together do not come back together. A `Retry-After` header is honoured:
the wait is never shorter than it, and a wait longer than `max_retry_after_s` or than the time
the turn has left ends the attempts instead of being cut short.

Time and randomness are passed in (`clock`, `sleep`, `rand`, `wall`) so that tests wait for
nothing.
"""

from __future__ import annotations

import asyncio
import email.utils
import math
import random
import ssl
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass

import httpx

TRANSIENT_STATUSES: frozenset[int] = frozenset({429, 500, 502, 503, 529})

# The floor under a request's timeouts when the turn has little time left: the same floor the
# turn loop puts under the read timeout it asks for.
MIN_TIMEOUT_S = 5.0

_BEFORE_A_RESPONSE = (
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.WriteError,
    httpx.WriteTimeout,
    httpx.ReadError,
    httpx.RemoteProtocolError,
)


@dataclass(frozen=True)
class RetryPolicy:
    """How hard one provider request is tried. `attempts` counts the first one."""

    attempts: int = 4
    base_delay_s: float = 1.0
    max_delay_s: float = 20.0
    max_retry_after_s: float = 60.0
    statuses: frozenset[int] = TRANSIENT_STATUSES


NO_RETRY = RetryPolicy(attempts=1)


class Transient(Exception):
    """A failure of one attempt that another attempt may not meet.

    Raised inside a wire and never out of it: the wire either waits and tries again, or raises
    an `AugurError` with this text."""

    def __init__(self, message: str, *, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


def retry_after_seconds(
    headers: Mapping[str, str],
    *,
    wall: Callable[[], float] = time.time,
) -> float | None:
    """The wait an endpoint asked for, in seconds, or None when it asked for none.

    Reads `retry-after-ms` (milliseconds) and then `retry-after`, which is a number of seconds or
    an HTTP date. A value that cannot be read, or is negative, counts as not given."""
    raw_ms = (headers.get("retry-after-ms") or "").strip()
    if raw_ms:
        try:
            value = float(raw_ms) / 1000.0
        except ValueError:
            value = math.nan
        if math.isfinite(value) and value >= 0:
            return value

    raw = (headers.get("retry-after") or "").strip()
    if not raw:
        return None
    try:
        value = float(raw)
    except ValueError:
        try:
            when = email.utils.parsedate_to_datetime(raw)
        except (TypeError, ValueError):
            return None
        if when is None:
            return None
        try:
            return max(0.0, when.timestamp() - wall())
        except (OverflowError, OSError, ValueError):
            return None
    if math.isfinite(value) and value >= 0:
        return value
    return None


def status_is_transient(policy: RetryPolicy, status: int, headers: Mapping[str, str]) -> bool:
    """Whether an HTTP status is one the policy tries again. An endpoint that says not to
    (`x-should-retry: false`, as OpenAI's and Anthropic's do) is taken at its word."""
    if status not in policy.statuses:
        return False
    return (headers.get("x-should-retry") or "").strip().lower() != "false"


def worth_another_attempt(exc: BaseException) -> bool:
    """Whether a transport error raised BEFORE any response arrived may not happen again.

    A certificate that does not verify is a connection error to httpx, and is the same on every
    attempt: it is not tried again."""
    if not isinstance(exc, _BEFORE_A_RESPONSE):
        return False
    seen: BaseException | None = exc
    for _ in range(8):
        if seen is None:
            break
        if isinstance(seen, ssl.SSLCertVerificationError):
            return False
        seen = seen.__cause__ or seen.__context__
    return True


def describe(exc: BaseException) -> str:
    """A transport error in words: its kind, and its own text when it has any."""
    text = str(exc).strip()
    return f"{type(exc).__name__}: {text}" if text else type(exc).__name__


class Attempts:
    """The attempts of one provider request: how many were made, the wait before the next, and
    the moment after which there is no next.

    `budget_s` is the time the caller has for the whole request, every attempt and wait
    included. None means the attempts are limited by their number alone."""

    def __init__(
        self,
        policy: RetryPolicy,
        *,
        budget_s: float | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        rand: Callable[[], float] = random.random,
    ) -> None:
        self.policy = policy
        self.made = 0
        self.stopped = ""
        self._clock = clock
        self._sleep = sleep
        self._rand = rand
        self._deadline = None if budget_s is None else clock() + max(0.0, budget_s)

    def begin(self) -> None:
        self.made += 1

    def left(self) -> float | None:
        """Seconds until the caller's time is up, or None when it set no limit."""
        if self._deadline is None:
            return None
        return self._deadline - self._clock()

    def timeout(self, read_s: float) -> httpx.Timeout:
        """The timeouts of the attempt just begun.

        The first attempt has the timeouts the caller asked for, as a request always had. A later
        one has none longer than the time that is left."""
        left = self.left()
        cap = math.inf if left is None or self.made <= 1 else max(MIN_TIMEOUT_S, left)
        return httpx.Timeout(
            connect=min(20.0, cap),
            read=min(read_s, cap),
            write=min(30.0, cap),
            pool=10.0,
        )

    def delay(self, retry_after: float | None = None) -> float:
        """The wait before the next attempt."""
        base = max(0.0, self.policy.base_delay_s)
        ceiling = min(max(0.0, self.policy.max_delay_s), base * (2 ** max(0, self.made - 1)))
        spread = min(1.0, max(0.0, self._rand()))
        backoff = ceiling * (0.5 + 0.5 * spread)
        if retry_after is None:
            return backoff
        return max(backoff, retry_after + base * spread)

    async def wait(self, *, retry_after: float | None = None) -> bool:
        """Wait before another attempt. False, without waiting, when there is to be none; the
        reason is then in `stopped`."""
        if self.made >= max(1, self.policy.attempts):
            self.stopped = "no attempts left"
            return False
        if retry_after is not None and retry_after > self.policy.max_retry_after_s:
            self.stopped = f"the endpoint asked for a wait of {retry_after:.0f}s"
            return False
        delay = self.delay(retry_after)
        left = self.left()
        if left is not None and delay >= left:
            self.stopped = "the turn has no time left for it"
            return False
        await self._sleep(delay)
        return True

    def suffix(self) -> str:
        """What an error says about the attempts, when there was more than one or a reason to stop
        early."""
        if self.made > 1:
            return f" (after {self.made} attempts)"
        if self.stopped and self.stopped != "no attempts left":
            return f" (not tried again: {self.stopped})"
        return ""
