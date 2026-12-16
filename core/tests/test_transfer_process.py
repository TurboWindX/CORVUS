"""T03. Loopback producer, separate writer process, fresh reader."""

import multiprocessing
from pathlib import Path

from transfer_fixture import check, serve


def test_transfer_integrity_across_restart(tmp_path, settings, monkeypatch):
    src = Path(__file__).resolve().parents[1] / "src"
    monkeypatch.setenv("PYTHONPATH", str(src))
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    source = tmp_path / "source"
    source.mkdir()
    ctx = multiprocessing.get_context("spawn")
    reader, writer = ctx.Pipe(duplex=False)
    producer = ctx.Process(target=serve, args=(source, writer))
    producer.start()
    writer.close()
    try:
        assert reader.poll(20), "fixture producer failed to start"
        check(tmp_path, settings.engagement_dir, reader.recv())
    finally:
        reader.close()
        producer.terminate()
        producer.join(10)
        assert not producer.is_alive()
