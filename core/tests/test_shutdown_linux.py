"""Exercise the real dual-server entry points with inert ASGI apps and no privileges."""

import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest


def serve(role: str, directory: Path) -> None:
    from contextlib import asynccontextmanager
    from unittest.mock import patch

    from fastapi import FastAPI
    import uvicorn
    from turboharness import __main__ as entry

    print(role, "uvicorn", uvicorn.__version__, flush=True)
    socket = str(directory / "control.sock")
    os.environ.update(TH_GATE_CTL_SOCK=socket, TH_ASSISTANT_GATE_CTL_SOCK=socket, TH_GATE_PORT="0")
    sys.argv = ["turboharness", role]
    started = []
    original = uvicorn.Server.startup

    async def startup(server, *args, **kwargs):
        await original(server, *args, **kwargs)
        if server.started:
            started.append(server)
        if len(started) == 2:
            os.kill(os.getpid(), signal.SIGTERM)

    def app(name):
        @asynccontextmanager
        async def lifespan(_):
            yield
            (directory / name).touch()

        return FastAPI(lifespan=lifespan)

    if role == "gate":
        from turboharness import egress as module
        fakes = dict(Gate=lambda *_: object(), create_gate_app=lambda *a, **kw: app("status"),
                     create_gate_ctl_app=lambda *_: app("control"))
    else:
        from turboharness import assistant_gate as module
        fakes = dict(AssistantGate=lambda **kw: object(), ASSISTANT_GATE_PORT=0,
                     create_assistant_gate_app=lambda *_: app("status"),
                     create_assistant_gate_ctl_app=lambda *_: app("control"))
    with patch.multiple(module, **fakes), patch.object(uvicorn.Server, "startup", startup):
        entry.main()


@unittest.skipUnless(sys.platform == "linux", "Linux SIGTERM and Unix sockets")
class TestShutdown(unittest.TestCase):
    def test_both_lifespans_close_on_one_sigterm(self):
        for role in ("gate", "assistant-gate"):
            with self.subTest(role=role), tempfile.TemporaryDirectory() as tmp:
                child = subprocess.run([sys.executable, __file__, role, tmp], timeout=12)
                self.assertIn(child.returncode, (0, -signal.SIGTERM))
                for app in ("status", "control"):
                    self.assertTrue((Path(tmp) / app).exists(), f"{role} failed to close {app}")


if __name__ == "__main__":
    if len(sys.argv) == 3:
        serve(sys.argv[1], Path(sys.argv[2]))
    else:
        unittest.main()
