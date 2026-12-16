"""Run T04 with a disposable core and a separate container supervising one sleeper."""

from disposable_containers import mount, run_fixture, tmpfs


if __name__ == "__main__":
    run_fixture("T04", "core/tests/shutdown_fixture.py",
                runner_options=["--env=PYTHONPATH=/app/src", *mount("core/src", "/app/src")],
                core_options=tmpfs("/tmp", "64m"))
