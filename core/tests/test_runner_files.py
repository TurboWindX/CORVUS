"""A job's files on their way from the runner to the core (runner_client.HttpRunner): the core's
half of the contract the runner serves (GET /jobs/{job}/files/{file_id} and
POST /jobs/{job}/files/release).

Nothing here talks to a runner: the transport is a mock that answers with a stream. What is held
down:
  * a file comes as chunks, a mebibyte at a time, with the size and the digest the runner
    announces, and never whole: however fast the runner sends, no more than a few chunks are ever
    waiting for the reader;
  * a job or a file the runner will not serve is an error before a byte is read;
  * a stream that breaks off mid-file is an error out of the reader, so nothing is sealed as whole;
  * a stream left half-read is closed when the context ends;
  * the release answers with how many files the runner shredded, and a runner that will not, or
    cannot be reached, is an error;
  * a file's body is never taken for a job view (the client reads host facts off every job view).
"""

from __future__ import annotations

import asyncio

import httpx
import pytest

from turboharness import runner_client
from turboharness.runner_client import FILE_CHUNK, FILE_CHUNKS_AHEAD, RunnerError

CHUNK = b"c" * FILE_CHUNK
BODY = CHUNK * 9 + b"end"                       # nine mebibytes and three bytes
DIGEST = "ab" * 32


def _runner(monkeypatch, handler) -> runner_client.HttpRunner:
    runner = runner_client.HttpRunner("http://127.0.0.1:8790")

    def client() -> httpx.AsyncClient:
        return httpx.AsyncClient(base_url=runner.base_url, timeout=15.0, transport=httpx.MockTransport(handler),
                                 event_hooks={"response": [runner._keep_host_facts]})

    monkeypatch.setattr(runner, "_client", client)
    return runner


def _served(body=BODY, sent: list | None = None, break_after: int | None = None, status: int = 200, headers: dict | None = None):
    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/release"):
            return httpx.Response(status, json={"released": 2})
        if status != 200:
            return httpx.Response(status, text="unknown file")
        head = {"x-th-size": str(len(body)), "x-th-sha256": DIGEST, "content-length": str(len(body))}
        head.update(headers or {})

        async def stream():
            for at in range(0, len(body), FILE_CHUNK):
                if break_after is not None and at >= break_after:
                    raise httpx.ReadError("connection closed")
                piece = body[at:at + FILE_CHUNK]
                if sent is not None:
                    sent.append(len(piece))
                yield piece

        return httpx.Response(200, headers=head, content=stream())
    return handler


def _read(held) -> bytes:
    return b"".join(held.chunks)


def _first(held) -> bytes:
    return next(held.chunks)


def test_a_file_comes_in_chunks_with_the_size_and_digest_the_runner_announces(monkeypatch):
    sent: list = []
    runner = _runner(monkeypatch, _served(sent=sent))

    async def go() -> bytes:
        async with await runner.job_file("job1", "f1") as held:
            assert (held.size, held.sha256) == (len(BODY), DIGEST)
            return await asyncio.to_thread(_read, held)

    assert asyncio.run(go()) == BODY
    assert sent == [FILE_CHUNK] * 9 + [3]                 # asked once, read a mebibyte at a time
    assert runner.host_facts == []                        # a file's body is not a job view


def test_however_fast_the_runner_sends_only_a_few_chunks_wait_for_the_reader(monkeypatch):
    produced: list = []

    async def handler(request: httpx.Request) -> httpx.Response:
        async def stream():
            for number in range(40):
                produced.append(number)
                yield CHUNK

        return httpx.Response(200, headers={"x-th-size": str(40 * FILE_CHUNK), "x-th-sha256": DIGEST}, content=stream())

    runner = _runner(monkeypatch, handler)

    async def go():
        async with await runner.job_file("job1", "f1") as held:
            # the reader is on a thread, as the sealer is: on the loop's own thread it would wait
            # for a coroutine that needs this very loop
            first = await asyncio.to_thread(_first, held)
            await asyncio.sleep(0.2)                     # the runner goes on sending meanwhile
            assert len(produced) <= FILE_CHUNKS_AHEAD + 2        # the queue is what bounds it, not the reader's speed
            assert first == CHUNK and len(produced) >= 2
            # and the rest is all there once it is read to the end
            assert first + await asyncio.to_thread(_read, held) == CHUNK * 40
            assert len(produced) == 40

    asyncio.run(go())
    assert FILE_CHUNKS_AHEAD == 4


def test_what_the_runner_will_not_serve_is_an_error_before_a_byte_is_read(monkeypatch):
    asked: list = []

    async def handler(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.path)
        return httpx.Response(404, text="unknown file")

    runner = _runner(monkeypatch, handler)
    with pytest.raises(RunnerError, match="runner has no file f9 for job job1: 404"):
        asyncio.run(runner.job_file("job1", "f9"))
    assert asked == ["/jobs/job1/files/f9"]
    # a file with no size announced is not a file to seal
    runner = _runner(monkeypatch, _served(headers={"x-th-size": "big"}))
    with pytest.raises(RunnerError, match="came with no size"):
        asyncio.run(runner.job_file("job1", "f1"))
    # a runner that cannot be reached
    def unreachable(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    runner = _runner(monkeypatch, unreachable)
    with pytest.raises(RunnerError, match="runner unreachable"):
        asyncio.run(runner.job_file("job1", "f1"))


def test_a_stream_that_breaks_off_is_an_error_out_of_the_reader(monkeypatch):
    runner = _runner(monkeypatch, _served(break_after=2 * FILE_CHUNK))

    async def go():
        async with await runner.job_file("job1", "f1") as held:
            return await asyncio.to_thread(_read, held)

    with pytest.raises(RunnerError, match="the file broke off on its way from the runner"):
        asyncio.run(go())


def test_a_stream_left_half_read_is_closed_when_the_context_ends(monkeypatch):
    closed = []

    async def handler(request: httpx.Request) -> httpx.Response:
        async def stream():
            try:
                for _ in range(40):
                    yield CHUNK
                    await asyncio.sleep(0.01)
            finally:
                closed.append(True)

        return httpx.Response(200, headers={"x-th-size": str(40 * FILE_CHUNK), "x-th-sha256": DIGEST}, content=stream())

    runner = _runner(monkeypatch, handler)

    async def go():
        async with await runner.job_file("job1", "f1") as held:
            assert await asyncio.to_thread(_first, held) == CHUNK

    asyncio.run(go())
    assert closed == [True]


def test_the_release_says_how_many_files_the_runner_shredded(monkeypatch):
    asked: list = []

    async def handler(request: httpx.Request) -> httpx.Response:
        asked.append((request.method, request.url.path))
        return httpx.Response(200, json={"released": 2})

    runner = _runner(monkeypatch, handler)
    assert asyncio.run(runner.release_files("job1")) == 2 and asked == [("POST", "/jobs/job1/files/release")]
    for answer, said in ((httpx.Response(500, text="disk on fire"), "would not release"),
                         (httpx.Response(200, json={"released": "all of them"}), "was not a number"),
                         (httpx.Response(200, text="<html>"), "was not a number")):

        def handler(request: httpx.Request, answer=answer) -> httpx.Response:
            return answer

        with pytest.raises(RunnerError, match=said):
            asyncio.run(_runner(monkeypatch, handler).release_files("job1"))

    def unreachable(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    with pytest.raises(RunnerError, match="runner unreachable"):
        asyncio.run(_runner(monkeypatch, unreachable).release_files("job1"))


def test_every_runner_offers_the_two_calls():
    assert hasattr(runner_client.Runner, "job_file") and hasattr(runner_client.Runner, "release_files")
    assert FILE_CHUNK == 1024 * 1024 and FILE_CHUNKS_AHEAD == 4
