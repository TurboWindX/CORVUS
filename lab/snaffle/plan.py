"""The snaffle plan's own path, end to end, on the lab's share server: the runner's job (its gate
and its route table faked, since there is no gate container here), the real classifier as the image
carries it, the real result files, and the splitting of the result the plan stores.

    python /repo/lab/snaffle/plan.py <samba ip> [password]

Twice, on the one server:
  * the plan as it is. The host's own share list, when the server answers it (eight lines, all of
    golden.tsv); when the server refuses to list (a coin flip per start of its RPC worker under
    Docker Desktop, samba.sh says) the classifier asks for the well-known names instead, SYSVOL and
    ADMIN$ answer, and the job ends `done` with the three lines that lie under them. Whichever the
    server did, it must come out exactly right, and this says which one it saw.
  * the plan with every share the server has named on it: the eight lines, either way.
"""

from __future__ import annotations

import shutil
import sys
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

from turboharness import runner as runner_module
from turboharness.runner import create_runner_app
from turboharness.settings import Settings
from turboharness.tools import snaffle

SHARES = "scripts,Users,SYSVOL,public,ADMIN$,print$,SCCMContentLib$"


def engagement(work: Path, prefix: str) -> Settings:
    """An engagement whose scope is the lab's network: the demo's scope file, re-addressed.
    `prefix` is the network's first three octets ("172.30.0")."""
    folder = work / "engagement"
    folder.mkdir()
    scope = (Path("/repo/engagements/demo/scope.yaml").read_text(encoding="utf-8")
             .replace("10.213.77.", prefix + ".").replace("demo-lab", "snaffle-lab")
             # the demo excludes its runner's own address (.2): here that is the share server
             .replace("    - " + prefix + ".2/32" + chr(10), ""))
    (folder / "scope.yaml").write_text(scope, encoding="utf-8", newline="\n")
    return Settings(engagement_dir=folder, data_dir=work / "data", control_net="172.30.250.0/29")


async def gate(interface: str, network: str) -> dict:
    return {"locked": True, "selected": network, "interface": interface, "problem": "", "generation": 1}


async def routes(network: str, interface: str) -> list:
    return [{"dst": network, "dev": interface}]


def run(settings: Settings, network: str, interface: str, host: str, password: str,
        shares: list[str] | None = None) -> dict:
    app = create_runner_app(settings, gate=lambda: gate(interface, network), routes=lambda: routes(network, interface))
    body = snaffle.SnaffleRequest(hosts=[host], username="jdoe", password=password, shares=shares).model_dump(mode="json")
    with TestClient(app) as client:
        created = client.post("/snaffle", json=body)
        assert created.status_code == 200, created.text
        for _ in range(600):
            state = client.get(f"/jobs/{created.json()['id']}").json()
            if state["status"] != "running":
                return state
    raise AssertionError("the job did not end")


def said(state: dict, title: str) -> list:
    print(title + ":", state["status"], "|", (state.get("stderr") or "")[:160])
    found = state.get("snaffle") or {}
    if found:
        print("   stats:", found.get("stats"))
        print("   counts:", found.get("counts"), "| total:", found.get("total"), "| kept:", len(found.get("hits") or []),
              "| records for the depot:", len(found.get("records") or []))
        for hit in found.get("hits") or []:
            print("   ", hit["triage"], hit["rule"], hit["share"], hit["path"])
    print("   workspaces left on the runner's disk:",
          len([p for d in ("/tmp", "/dev/shm") for p in Path(d).iterdir() if p.name.startswith("th-")]))
    return sorted((h["triage"], h["rule"], h["path"]) for h in found.get("hits") or [])


def main() -> int:
    host = sys.argv[1]
    password = sys.argv[2] if len(sys.argv) > 2 else "P@ss-w0rd-7"
    interface = "eth0"
    prefix = host.rsplit(".", 1)[0]                     # 172.30.0: the lab network is its /24
    network = prefix + ".0/24"
    work = Path(tempfile.mkdtemp(prefix="snaffle-lab-"))
    try:
        settings = engagement(work, prefix)
        # the plan as it is: the host's own share list, or the well-known names if it refuses
        first = run(settings, network, interface, host, password)
        found = said(first, "== the plan as it is")
        # the plan keeps what is at or above its lowest triage (yellow), so the Green line every
        # share gets is counted and not kept: 25 of the golden file's 31 lines when the host lists
        # its shares, and three of its five under SYSVOL and ADMIN$ when it refuses to
        reached = {("Red", "KeepPassOrKeyInCode", "unattend.xml"), ("Black", "KeepDollarShares", ""),
                   ("Black", "KeepPassMgrsByExtension", "admin.kdbx")}
        listed = len(found) == 25 and first["status"] == "done"
        refused = set(found) == reached and first["status"] == "done"
        print("   so the host %s" % ("LISTED its shares" if listed else
                                     "REFUSED to list its shares, and the well-known names were asked for" if refused else
                                     "did neither: neither the 25 lines nor the three"))
        # the plan with every share the server has named on it: the golden file's 25, either way
        second = run(settings, network, interface, host, password, shares=SHARES.split(","))
        same = said(second, "== the plan with the shares named on it")
        return 0 if (listed or refused) and second["status"] == "done" and len(same) == 25 and "Password=Sql-Pass-9" in str(
            (second.get("snaffle") or {}).get("records")) else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
