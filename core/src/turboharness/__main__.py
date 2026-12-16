"""Entry point: python -m turboharness core | runner | gate | gate-check | assistant | assistant-gate | assistant-gate-check"""

from __future__ import annotations

import argparse

import uvicorn

from .settings import Settings


def _set_ctl_sock_mode(sock_path, core_gid: int = 10001) -> None:
    """Restrict a gate control socket to root + core's group (0o660) whenever the socket
    already inherited a non-root group (from a setgid 2750 root:10001 mount) or can be
    chgrp'd to core's group. Fall back to 0o666 only on legacy root:root volumes where the
    gate container lacks CAP_CHOWN so core (uid 10001) is not locked out."""
    import os

    try:
        gid = sock_path.stat().st_gid
    except OSError:
        return
    if gid == 0 and hasattr(os, "chown"):
        try:
            os.chown(sock_path, -1, core_gid)
            gid = sock_path.stat().st_gid
        except OSError:
            pass
    os.chmod(sock_path, 0o660 if gid != 0 else 0o666)


def main() -> None:
    parser = argparse.ArgumentParser(prog="turboharness")
    parser.add_argument(
        "role",
        choices=["core", "runner", "gate", "gate-check", "assistant", "assistant-gate", "assistant-gate-check",
                 "pivot-ssh"],
    )
    role = parser.parse_args().role
    settings = Settings.from_env()

    if role == "core":
        from .api.app import create_app

        app = create_app(settings)
        auth = app.state.harness.auth
        print(f"[turboharness] GUI: http://127.0.0.1:{settings.port}/", flush=True)
        if auth.setup_required:
            print(f"[turboharness] first run, one-time setup token: {auth.setup_token}", flush=True)
        uvicorn.run(app, host=settings.bind, port=settings.port, log_level="info")
    elif role == "gate":
        import asyncio
        import os
        from pathlib import Path
        from .egress import Gate, create_gate_app, create_gate_ctl_app

        gate = Gate(settings)
        read_app = create_gate_app(settings, gate=gate)
        if not settings.gate_ctl_sock:
            # loopback only: the runner shares this network namespace, nobody else does
            uvicorn.run(read_app, host="127.0.0.1", port=settings.gate_port, log_level="warning")
        else:
            ctl_app = create_gate_ctl_app(gate)
            sock_path = Path(settings.gate_ctl_sock)
            sock_path.parent.mkdir(parents=True, exist_ok=True)
            if sock_path.exists():
                sock_path.unlink()

            async def _serve_both() -> None:
                read_srv = uvicorn.Server(
                    uvicorn.Config(read_app, host="127.0.0.1", port=settings.gate_port, log_level="warning")
                )
                ctl_srv = uvicorn.Server(
                    uvicorn.Config(ctl_app, uds=str(sock_path), log_level="warning")
                )

                async def _chmod_sock() -> None:
                    for _ in range(50):
                        if sock_path.exists():
                            _set_ctl_sock_mode(sock_path)
                            return
                        await asyncio.sleep(0.1)

                await asyncio.gather(read_srv.serve(), ctl_srv.serve(), _chmod_sock())

            asyncio.run(_serve_both())
    elif role == "pivot-ssh":
        from .pivot_ssh import main as pivot_ssh_main

        pivot_ssh_main(settings.pivot_ctl_sock or "/run/corvus-pivot/ctl.sock")
    elif role == "assistant":
        from .assistant import create_assistant_app

        # reached by the core only, on the network the two share
        uvicorn.run(create_assistant_app(), host=settings.assistant_bind, port=settings.assistant_port, log_level="warning")
    elif role == "assistant-gate":
        import asyncio
        import os
        from pathlib import Path
        from .assistant_gate import (ASSISTANT_GATE_PORT, HOST_LLM_STATE, AssistantGate, create_assistant_gate_app,
                                     create_assistant_gate_ctl_app)

        ctl = os.environ.get("TH_ASSISTANT_GATE_CTL_SOCK", "").strip()
        if not ctl:
            # loopback only: the assistant shares this network namespace, nobody else does
            uvicorn.run(create_assistant_gate_app(), host="127.0.0.1", port=ASSISTANT_GATE_PORT, log_level="warning")
        else:
            # The control socket is on a volume `core` mounts and `assistant` does not: the operator's
            # choice of host ports comes over it, and is kept in a file beside it.
            ctl_path = Path(ctl)
            ctl_path.parent.mkdir(parents=True, exist_ok=True)
            if ctl_path.exists():
                ctl_path.unlink()
            assistant_gate = AssistantGate(state_path=ctl_path.parent / HOST_LLM_STATE)
            status_app = create_assistant_gate_app(assistant_gate)
            control_app = create_assistant_gate_ctl_app(assistant_gate)

            async def _serve_gate() -> None:
                status_srv = uvicorn.Server(
                    uvicorn.Config(status_app, host="127.0.0.1", port=ASSISTANT_GATE_PORT, log_level="warning")
                )
                control_srv = uvicorn.Server(uvicorn.Config(control_app, uds=str(ctl_path), log_level="warning"))

                async def _open_sock() -> None:
                    for _ in range(50):
                        if ctl_path.exists():
                            _set_ctl_sock_mode(ctl_path)
                            return
                        await asyncio.sleep(0.1)

                await asyncio.gather(status_srv.serve(), control_srv.serve(), _open_sock())

            asyncio.run(_serve_gate())
    elif role == "assistant-gate-check":
        import json
        import sys
        import urllib.request
        from .assistant_gate import ASSISTANT_GATE_PORT

        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{ASSISTANT_GATE_PORT}/status", timeout=3) as reply:
                state = json.load(reply)
        except (OSError, ValueError) as exc:
            sys.exit(f"assistant-gate not answering: {exc}")
        sys.exit(0 if state.get("locked") else f"assistant-gate not locked: {state.get('problem')}")
    elif role == "gate-check":
        import json
        import sys
        import urllib.request

        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{settings.gate_port}/status", timeout=3) as reply:
                state = json.load(reply)
        except (OSError, ValueError) as exc:
            sys.exit(f"gate not answering: {exc}")
        sys.exit(0 if state.get("locked") else f"not locked: {state.get('problem')}")
    else:
        from .runner import create_runner_app

        uvicorn.run(
            create_runner_app(settings),
            host=settings.runner_bind,
            port=settings.runner_port,
            log_level="info",
        )


if __name__ == "__main__":
    main()
