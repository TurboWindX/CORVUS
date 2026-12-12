"""The snaffle plan's own path, end to end, on the lab's share servers: the runner's job (its gate
and its route table faked, since there is no gate container here), the real classifier as the image
carries it, the real result files, and the splitting of the result the plan stores.

    python /repo/lab/snaffle/plan.py <samba ip> [password] [nfs ip] [big-file ip]

Over SMB, twice on the one server:
  * the plan as it is. The host's own share list, when the server answers it (25 hits: the golden
    file's 31 lines less the six Green share lines the plan does not keep at yellow); when the
    server refuses to list (a coin flip per start of its RPC worker under Docker Desktop, samba.sh
    says) the classifier asks for the well-known names instead, SYSVOL and ADMIN$ answer, and the
    job ends `done` with three hits. Whichever the server did, it must come out exactly right, and
    this says which one it saw.
  * the plan with every share the server has named on it: the 25, either way.

Over NFS (a third argument: the lab's NFS server, lab/snaffle/ganesha.sh), once more, with no
login at all: the plan is `protocol: nfs`, what AUTH_SYS asserts is on its command line, and the
job ends `done` with the same 25 hits from the same tree, with the paths written the NFS way.

And over SMB once more, with the plan asking to keep the files a rule hit and naming an account
(the lab's svc_web) to look for in what is read: 26 hits (the 25, and reset.ps1 once more for the
account), and 18 files in the job's hold, the disk image among them (a kept file has no size
limit). The job's result says them as metadata only; each is asked for from the runner's own
endpoint and hashed as it streams, with the size and the digest the job wrote down; then the hold
is released, and nothing is served after.

And once more as a dry run with a listing (dry_run, file_list, timeout_s 20): no file is opened,
so the plan has the 7 hits a name gives and none that needs a file's bytes, the result says it was
a dry run, and it carries the listing -- 44 rows over six shares: 27 files, 11 folders.

And twice more with an operator's own rule file on the plan (rule_files): laid over Snaffler's set
(21 hits: the 25 less the five under the folder the operator's rule discards, and the readme's), and
replacing it (the readme's hit alone). Each result says whose rules ran.

With a fourth argument, the address of the lab's big-file server (samba.sh big, then ganesha.sh
big, in a container of its own): the pull plan's job through the runner's own app, twice. A file
of 3 GiB and a small one are pulled into the job's hold with the engagement's budget at 20 GiB,
served by the endpoint and hashed as they stream (the big one against the digest of 3 GiB of
zeros, which is what the server holds), and the hold is released; then the same with the budget
at 1 GiB: the big file is no_room with the numbers and is never read.
"""

from __future__ import annotations

import hashlib
import shutil
import time
import sys
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

from turboharness import runner as runner_module, shareclass as shareclass_module
from turboharness.runner import create_runner_app
from turboharness.settings import Settings
from turboharness.tools import snaffle

SHARES = "scripts,Users,SYSVOL,public,ADMIN$,print$,SCCMContentLib$"
NFS_SHARES = ",".join("/srv/byname/" + name for name in SHARES.split(","))   # the lab server's export paths
BS = chr(92)                   # a backslash, in a file's path as the plan names it
# An operator's own rule file, as check.sh's run 8 writes it: report a readme by its name, and do
# not enter a folder called certs
OPERATOR_RULES = """[[ClassifierRules]]
EnumerationScope = "FileEnumeration"
RuleName = "KeepReadmeByFileName"
MatchAction = "Snaffle"
Description = "an operator's rule, for the lab: a readme is worth a look"
MatchLocation = "FileName"
WordListType = "Exact"
WordList = ["readme.txt"]
Triage = "Yellow"

[[ClassifierRules]]
EnumerationScope = "DirectoryEnumeration"
RuleName = "DiscardCertsFolder"
MatchAction = "Discard"
Description = "an operator's rule, for the lab: do not enter a folder called certs"
MatchLocation = "FilePath"
WordListType = "Contains"
WordList = ["certs"]
"""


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


def run(settings: Settings, network: str, interface: str, body: dict, path: str = "/snaffle", after=None) -> dict:
    """One job through the runner's own app. `after(client, state)` runs while the app still lives,
    once the job has ended: that is when a job's files can be asked for by the endpoint (the hold
    goes with the app, as it goes with the runner)."""
    app = create_runner_app(settings, gate=lambda: gate(interface, network), routes=lambda: routes(network, interface))
    with TestClient(app) as client:
        created = client.post(path, json=body)
        assert created.status_code == 200, created.text
        for _ in range(60000):
            state = client.get(f"/jobs/{created.json()['id']}").json()
            if state["status"] != "running":
                if after is not None:
                    after(client, state)
                return state
    raise AssertionError("the job did not end")


def streamed(client, job_id: str, file_id: str) -> tuple:
    """(size, digest) of one file as the runner's endpoint serves it: read as it streams, so a
    file of any size costs a chunk of memory here."""
    digest, size = hashlib.sha256(), 0
    with client.stream("GET", f"/jobs/{job_id}/files/{file_id}") as response:
        assert response.status_code == 200, (file_id, response.status_code)
        for chunk in response.iter_bytes(chunk_size=1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
    return size, digest.hexdigest()


def zeros_digest(size: int) -> str:
    """The digest of `size` bytes of zeros: what the big-file server's 3 GiB file holds."""
    digest, block = hashlib.sha256(), bytes(1024 * 1024)
    for _ in range(size // len(block)):
        digest.update(block)
    digest.update(bytes(size % len(block)))
    return digest.hexdigest()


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


def comparable(found: list) -> list:
    """(triage, rule, path) of every hit, the pointer's name left off the path where there is one."""
    return sorted((triage, rule, path.split("#_as_#")[0]) for triage, rule, path in found)


def main() -> int:
    host = sys.argv[1]
    password = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] else "P@ss-w0rd-7"
    nfs_host = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] else ""
    big_host = sys.argv[4] if len(sys.argv) > 4 and sys.argv[4] else ""
    interface = "eth0"
    prefix = host.rsplit(".", 1)[0]                     # 172.30.0: the lab network is its /24
    network = prefix + ".0/24"
    work = Path(tempfile.mkdtemp(prefix="snaffle-lab-"))
    served: dict = {}            # what the runner's endpoint served for the keep run (filled in by its `after`)

    def served_and_released(client, state: dict) -> None:
        """Inside the keep run's app: every file the job holds is asked for by its id and hashed as
        it streams; then the hold is released, and nothing is served after."""
        result = state.get("snaffle") or {}
        served["asked"], served["whole"] = 0, 0
        for kept in result.get("files") or []:
            size, digest = streamed(client, state["id"], kept["id"])
            served["asked"] += 1
            served["whole"] += int((size, digest) == (kept["size"], kept["sha256"]))
            if kept["path"].endswith("big.vmdk"):
                served["disk image"] = (size, digest == kept["sha256"])
        served["released"] = client.post(f"/jobs/{state['id']}/files/release").json().get("released")
        served["after the release"] = client.get(f"/jobs/{state['id']}/files/f1").status_code
        hold = runner_module.FILE_HOLD_DIR / state["id"]
        for _ in range(600):          # the shredding is done behind the answer: a moment, for 11 MiB
            if not hold.exists():
                break
            time.sleep(0.05)
        served["gone"] = not hold.exists()

    try:
        settings = engagement(work, prefix)
        smb = {"hosts": [host], "username": "jdoe", "password": password}
        # the plan as it is: the host's own share list, or the well-known names if it refuses
        first = run(settings, network, interface, smb)
        found = said(first, "== the plan as it is, over SMB")
        # the plan keeps what is at or above its lowest triage (yellow), so the Green line every
        # share gets is counted and not kept: 25 of the golden file's 31 lines when the host lists
        # its shares, and three of its five under SYSVOL and ADMIN$ when it refuses to
        reached = {("Red", "KeepPassOrKeyInCode", "unattend.xml"), ("Black", "KeepDollarShares", ""),
                   ("Black", "KeepPassMgrsByExtension", "admin.kdbx")}
        listed = len(found) == 25 and first["status"] == "done"
        refused = set(found) == reached and first["status"] == "done"
        print("   so the host %s" % ("LISTED its shares" if listed else
                                     "REFUSED to list its shares, and the well-known names were asked for" if refused else
                                     "did neither: neither the 25 hits nor the three"))
        # the plan with every share the server has named on it: the golden file's 25, either way
        second = run(settings, network, interface, {**smb, "shares": SHARES.split(",")})
        # the content library's lines carry, after #_as_#, the pointer's name with the host and the
        # share in it, and each protocol writes those its own way: the stored file's path is compared
        same = comparable(said(second, "== the plan with the shares named on it"))
        good = (listed or refused) and second["status"] == "done" and len(same) == 25 and "Password=Sql-Pass-9" in str(
            (second.get("snaffle") or {}).get("records"))
        if nfs_host:
            # over NFS, with no login: every export the server gives, then with them named
            third = run(settings, network, interface, {"hosts": [nfs_host], "protocol": "nfs", "nfs_uid": 1000})
            over = comparable(said(third, "== the plan over NFS, with no login (AUTH_SYS asserting uid 1000)"))
            print("   the command the plan ran:", third["argv"][:140])
            good = good and third["status"] == "done" and over == same \
                and "nfs://%s/?privport=1&uid=1000&gid=0" % nfs_host in third["argv"]
            if over != same:
                print("   over NFS but not over SMB:", sorted(set(over) - set(same))[:4])
                print("   over SMB but not over NFS:", sorted(set(same) - set(over))[:4])
            if "nfs://%s/?privport=1&uid=1000&gid=0" % nfs_host not in third["argv"]:
                print("   the command is not the one expected:", third["argv"][:200])
            fourth = run(settings, network, interface, {"hosts": [nfs_host], "protocol": "nfs", "shares": NFS_SHARES.split(",")})
            named = comparable(said(fourth, "== the plan over NFS, with the exports named on it"))
            good = good and fourth["status"] == "done" and named == same
            if named != same:
                print("   with the exports named, but not over SMB:", sorted(set(named) - set(same))[:4])
                print("   over SMB with the shares named, but not over NFS:", sorted(set(same) - set(named))[:4])
        # keeping the files a rule hit, and naming an account: what the plan can ask for. 25 hits
        # and one more for the account (the lab's reset.ps1 names CORP\svc_web). 18 files sit in the
        # job's hold, the disk image among them (no size limit), each asked for by the endpoint and
        # hashed as it streams, and none of their bytes is in the job's result
        fifth = run(settings, network, interface, {**smb, "shares": SHARES.split(","), "keep_files": True,
                                                     "keep_max_files": 20, "user_names": ["svc_web", "adm"]},
                     after=served_and_released)
        kept = said(fifth, "== the plan with the hit files kept and an account named (svc_web; adm is too short)")
        found = fifth.get("snaffle") or {}
        files = found.get("files") or []
        hits = found.get("hits") or []
        with_file = [hit for hit in hits if hit.get("file_kept") is True]
        without = [hit for hit in hits if hit.get("file_kept") is False]
        command = fifth["argv"]
        print("   the command the plan ran (its paths are the job's workspace):",
              command[command.index(" -m ") - 9:command.index(" -b ", command.index(" -m ")) + 9]
              if " -m " in command else command[:200])
        print("   what the endpoint served for the keep run, and what became of the hold:", served)
        checks = {
            "the job ended done": fifth["status"] == "done",
            "26 hits": len(kept) == 26,
            "one more for the account (KeepDomainUserNames, reset.ps1)": ("Red", "KeepDomainUserNames", "reset.ps1") in kept
                and kept.count(("Red", "KeepDomainUserNames", "reset.ps1")) == 1,
            "18 files in the job's result, as metadata only (not a byte, and no -l on the command)": len(files) == 18
                and "b64" not in str(found) and " -l " not in command
                and " --keep-count 20 --users " in command and " --user-min-len 6 " in command,
            "every hit that has a file says so, and names the file's id": len(without) == 0 and len(with_file) == 24
                and {hit["file_id"] for hit in with_file} == {f["id"] for f in files}
                and len({hit["unc"] for hit in with_file}) == 18,
            "the disk image is kept, whole": any(f["size"] == 10485761 and f["path"].endswith("big.vmdk") for f in files),
            "18 rows, all kept": (found.get("file_counts") or {}).get("kept") == 18 and found.get("file_rows") == 18,
            "the endpoint served each file whole, with the digest the job wrote down; the release emptied the hold":
                served.get("asked") == 18 and served.get("whole") == 18 and served.get("disk image", (0, ""))[0] == 10485761
                and served.get("released") == 18 and served.get("after the release") == 404 and served.get("gone") is True,
        }
        for name, holds in checks.items():
            if not holds:
                print("   NOT SO:", name)
        good = good and all(checks.values())
        # a dry run with a listing: no file is opened, so the hits are the ones a name, an extension
        # or a path gives (the 13 lines of lab/snaffle/check.sh's run 7, less the six Green share lines)
        sixth = run(settings, network, interface, {**smb, "shares": SHARES.split(","), "dry_run": True,
                                                    "file_list": True, "timeout_s": 20})
        named = said(sixth, "== the plan as a dry run with a listing (no file is opened)")
        found = sixth.get("snaffle") or {}
        listed = found.get("listed") or {}
        rows = listed.get("listing") or []
        over = listed.get("shares") or {}
        command = sixth["argv"]
        print("   the command the plan ran (its paths are the job's workspace):",
              command[command.index(" --timeout "):command.index(" -b ", command.index(" --timeout ")) + 9]
              if " --timeout " in command else command[:200])
        web = [row for row in rows if row.get("path") == "web.config"]
        checks = {
            "the job ended done": sixth["status"] == "done",
            "7 hits, each by a name, an extension or a path": len(named) == 7 and {rule for _, rule, _ in named} == {
                "KeepDollarShares", "KeepSCCMShares", "KeepPassMgrsByExtension", "KeepVMDisksByExtension"},
            "the command says --timeout 20, --dry-run and --filelist, and keeps nothing": " --timeout 20 " in command
                and " --dry-run --filelist -b " in command and " -m " not in command,
            "the result says dry_run, and its last line is the dry run's": found.get("dry_run") is True
                and str(found.get("stats") or "").startswith("Dry run: no file was opened. Files listed: 27."),
            "44 rows over six shares: 27 files, 11 folders, and no file kept": listed.get("rows") == 44 and len(over) == 6
                and sum(share["files"] for share in over.values()) == 27 and sum(share["folders"] for share in over.values()) == 11
                and "files" not in found and listed.get("cut") is False,
            "the rows are as the classifier wrote them": len(rows) == 44 and rows[0]["kind"] == "share"
                and rows[0]["share"] == "scripts" and web and web[0]["kind"] == "file" and web[0]["size"] == "63"
                and str(web[0].get("last_write") or "").startswith("20"),
        }
        for name, holds in checks.items():
            if not holds:
                print("   NOT SO:", name)
        good = good and all(checks.values())
        # the operator's own rule files, laid over Snaffler's set and then replacing it (the two rules
        # of check.sh's run 8): laid over, the 25 hits less the five under the folder the operator
        # discards, and the readme's; replacing, the readme's hit alone (print$ is walked then too:
        # nothing discards it any more, and its Green share line is counted and not kept)
        files = [{"name": "operator.toml", "text": OPERATOR_RULES}]
        seventh = run(settings, network, interface, {**smb, "shares": SHARES.split(","), "rule_files": files})
        laid = said(seventh, "== the plan with the operator's rules laid over Snaffler's set")
        eighth = run(settings, network, interface, {**smb, "shares": SHARES.split(","), "rule_files": files,
                                                     "rule_mode": "replace"})
        alone = said(eighth, "== the plan with the operator's rules replacing Snaffler's set")
        whose = ["KeepReadmeByFileName", "DiscardCertsFolder"]
        checks = {
            "both jobs ended done": seventh["status"] == eighth["status"] == "done",
            "laid over: 21 hits, the readme's among them and no certificate line": len(laid) == 21 and (
                "Yellow", "KeepReadmeByFileName", "readme.txt") in laid and not [hit for hit in laid if hit[1] == "RelayCertByExtension"],
            "replacing: the readme's hit alone": alone == [("Yellow", "KeepReadmeByFileName", "readme.txt")],
            "the commands name a rules directory in the job's workspace": "--add-rules <workspace>/rules" in seventh["argv"]
                and "--add-rules" not in eighth["argv"] and " --rules <workspace>/rules " in eighth["argv"],
            "each result says whose rules ran": (seventh.get("snaffle") or {}).get("rules") == {
                "mode": "add", "files": 1, "names": whose} and (eighth.get("snaffle") or {}).get("rules") == {
                "mode": "replace", "files": 1, "names": whose},
        }
        for name, holds in checks.items():
            if not holds:
                print("   NOT SO:", name)
                if "whose rules" in name:
                    print("   the results say:", (seventh.get("snaffle") or {}).get("rules"), (eighth.get("snaffle") or {}).get("rules"))
        good = good and all(checks.values())
        if big_host:
            # the pull plan through the runner's own job (the engine's half of it is the core's, and
            # is shown on the stack): a file of 3 GiB and a small one off the big-file server, into
            # the job's hold; served by the endpoint and hashed as they stream; the hold released.
            # And the same file refused by the engagement's budget before a byte is read.
            taken: dict = {}

            def pulled(client, state: dict) -> None:
                result = state.get("pullfile") or {}
                taken["served"] = {row["id"]: streamed(client, state["id"], row["id"]) for row in result.get("files") or []
                                   if row["status"] == "pulled"}
                taken["released"] = client.post(f"/jobs/{state['id']}/files/release").json().get("released")
                taken["after the release"] = client.get(f"/jobs/{state['id']}/files/f1").status_code

            small = len("taken before the big one: a small file" + chr(10))      # the lab's notes.txt
            big_login = {"hosts": [big_host], "username": "jdoe", "password": password}
            wanted = ["backup" + BS + "db-backup-3gb.bak", "backup" + BS + "notes.txt", "backup" + BS + "not-there.bak"]
            ninth = run(settings, network, interface, {"login": big_login, "files": wanted,
                                                        "file_budget_bytes": 20 * 1024 ** 3},
                         "/pullfile", after=pulled)
            result = ninth.get("pullfile") or {}
            rows = result.get("files") or []
            print("== the pull plan's job: a file of 3 GiB and a small one off %s:" % big_host, ninth["status"],
                  "|", (ninth.get("stderr") or "")[:160])
            for row in rows:
                print("   ", row["id"], row["status"], row["host"], row["share"], row["path"], row["size"], row["sha256"][:16], row["why"][:90])
            print("   the command the plan ran:", ninth["argv"][:ninth["argv"].index(" --") + 9][-150:])
            zeros = zeros_digest(3 * 1024 ** 3)
            big = [row for row in rows if row["path"] == "db-backup-3gb.bak"]
            checks = {
                "the job ended done, with the big file and the small one pulled and the third missing": ninth["status"] == "done"
                and [row["status"] for row in rows] == ["pulled", "pulled", "missing"] and result.get("pulled") == 2,
                "the big file: 3221225472 bytes, and the digest of the server's zeros": bool(big) and big[0]["size"] == 3221225472
                and big[0]["sha256"] == zeros,
                "the endpoint served both whole, with the digests the job wrote down": taken.get("served") == {
                    row["id"]: (row["size"], row["sha256"]) for row in rows if row["status"] == "pulled"},
                "the release emptied the hold, and nothing is served after": taken.get("released") == 2
                and taken.get("after the release") == 404,
                "the job's command carries the engagement's budget the plan sent, 20 GiB": "--budget 21474836480 " in ninth["argv"],
                "no byte of a file is in the job's result": "b64" not in str(result),
            }
            for name, holds in checks.items():
                if not holds:
                    print("   NOT SO:", name)
            good = good and all(checks.values())
            # the same pull with the engagement's budget at 1 GiB: the small file comes first, then
            # the big file is refused with the numbers and never read (seconds, not the pull's minutes)
            refused_wanted = ["backup" + BS + "notes.txt", "backup" + BS + "db-backup-3gb.bak", "backup" + BS + "not-there.bak"]
            refused = run(settings, network, interface, {"login": big_login, "files": refused_wanted,
                                                         "file_budget_bytes": 1024 ** 3}, "/pullfile",
                          after=pulled)
            result = refused.get("pullfile") or {}
            rows = result.get("files") or []
            print("== the same with the engagement's budget at 1 GiB:", refused["status"], "|",
                  [(row["id"], row["status"], row["why"][:110]) for row in rows])
            big = [row for row in rows if row["path"] == "db-backup-3gb.bak"]
            checks = {
                "the big file is no_room with the numbers, and was never read": refused["status"] == "done" and bool(big)
                and big[0]["status"] == "no_room" and big[0]["size"] is None
                and big[0]["why"] == ("the engagement's file quota leaves 1.0GiB for this run, the files before it took %s, "
                                      "and the file is 3.0GiB" % shareclass_module.human(small)),
                "nothing of it is in the hold: only the small file was served, and the release said one": len(rows) == 3
                and taken.get("served") == {"f1": (rows[0]["size"], rows[0]["sha256"])} and taken.get("released") == 1,
            }
            for name, holds in checks.items():
                if not holds:
                    print("   NOT SO:", name)
            good = good and all(checks.values())
        good = good and all(checks.values())
        return 0 if good else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
