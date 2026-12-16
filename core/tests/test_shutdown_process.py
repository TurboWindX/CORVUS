"""T04. Real process exit, loopback cancellation, two synthetic engagements."""

from pathlib import Path
from threading import Thread

from shutdown_fixture import check, waiting_runner


def test_shutdown_survives_interruption_and_failed_retry(tmp_path, monkeypatch):
    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).resolve().parents[1] / "src"))
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    with waiting_runner(0) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            check(tmp_path, server.server_port)
        finally:
            server.shutdown()
            thread.join(timeout=5)
            assert not thread.is_alive()
