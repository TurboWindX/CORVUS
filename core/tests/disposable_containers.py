"""Run test processes on local Linux images, isolated from host networking and engagement data."""

from contextlib import contextmanager
import hashlib
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[2]
PYTHON = "/app/.venv/bin/python"


def mount(source, target):
    return ["--mount", f"type=bind,source={ROOT / source},target={target},readonly"]


def tmpfs(target, size):
    return ["--tmpfs", f"{target}:rw,noexec,nosuid,nodev,mode=1777,size={size}"]


def docker(*args, timeout=30):
    return subprocess.check_output(["docker", *args], text=True, timeout=timeout).strip()


@contextmanager
def container(fixture, image, network, action, *options):
    cid = docker(
        "create", "--pull=never", "--network", network, "--read-only", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--user=10001:10001", "--memory=512m",
        "--env=PYTHONDONTWRITEBYTECODE=1", "--env=NO_PROXY=127.0.0.1,localhost",
        *mount(fixture, "/fixture.py"),
        *options, "--entrypoint", PYTHON, image, "/fixture.py", action,
    )
    try:
        print(image, docker("inspect", "--format={{.Image}}", cid), flush=True)
        docker("start", cid)
        yield cid
    finally:
        # Only ever remove the container identified by this invocation of docker create.
        docker("rm", "--force", "--volumes", cid)


def run_fixture(case, fixture, *, runner_options=(), core_options=()):
    print(case, "fixture SHA-256", hashlib.sha256((ROOT / fixture).read_bytes()).hexdigest(), flush=True)
    with container(fixture, "turboharness-runner:latest", "none", "serve",
                   *tmpfs("/tmp", "64m"), *runner_options) as producer:
        with container(
            fixture, "turboharness-core:latest", f"container:{producer}", "check",
            "--env=PYTHONPATH=/app/src", *mount("core/src", "/app/src"), *core_options,
        ) as core:
            try:
                status = docker("wait", core, timeout=150)
                if status != "0":
                    raise RuntimeError(f"{case} checks failed with exit code {status}")
            except BaseException:
                for cid in (producer, core):
                    subprocess.run(["docker", "logs", cid], timeout=10)
                raise
    print(case, "passed. Both disposable containers removed.")
