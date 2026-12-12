"""The snaffle plan's own path, end to end, on the lab's share servers: the runner's job (its gate
and its route table faked, since there is no gate container here), the real classifier as the image
carries it, the real result files, and the splitting of the result the plan stores.

    python /repo/lab/snaffle/plan.py <samba ip> [password] [nfs ip]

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
account), 17 files in the job's result for the depot, each as small as its row says and with the
digest the classifier wrote down, and the disk image saying it is over the size limit.

And once more as a dry run with a listing (dry_run, file_list, timeout_s 20): no file is opened,
so the plan has the 7 hits a name gives and none that needs a file's bytes, the result says it was
a dry run, and it carries the listing -- 44 rows over six shares: 27 files, 11 folders.

And twice more with an operator's own rule file on the plan (rule_files): laid over Snaffler's set
(21 hits: the 25 less the five under the folder the operator's rule discards, and the readme's), and
replacing it (the readme's hit alone). Each result says whose rules ran.
"""

from __future__ import annotations

import base64
import hashlib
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
NFS_SHARES = ",".join("/srv/byname/" + name for name in SHARES.split(","))   # the lab server's export paths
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


def run(settings: Settings, network: str, interface: str, body: dict) -> dict:
    app = create_runner_app(settings, gate=lambda: gate(interface, network), routes=lambda: routes(network, interface))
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


def comparable(found: list) -> list:
    """(triage, rule, path) of every hit, the pointer's name left off the path where there is one."""
    return sorted((triage, rule, path.split("#_as_#")[0]) for triage, rule, path in found)


def main() -> int:
    host = sys.argv[1]
    password = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] else "P@ss-w0rd-7"
    nfs_host = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] else ""
    interface = "eth0"
    prefix = host.rsplit(".", 1)[0]                     # 172.30.0: the lab network is its /24
    network = prefix + ".0/24"
    work = Path(tempfile.mkdtemp(prefix="snaffle-lab-"))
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
        # and one more for the account (the lab's reset.ps1 names CORVUS\svc_web); 17 files come
        # back for the depot and the disk image says it is over the limit
        fifth = run(settings, network, interface, {**smb, "shares": SHARES.split(","), "keep_files": True,
                                                     "keep_max_files": 20, "user_names": ["svc_web", "adm"]})
        kept = said(fifth, "== the plan with the hit files kept and an account named (svc_web; adm is too short)")
        found = fifth.get("snaffle") or {}
        files = found.get("files") or []
        hits = found.get("hits") or []
        # several rules can hit one file, so 23 of the 26 hits have a file behind them (17 files)
        content = {f["unc"]: base64.b64decode(f["b64"]) for f in files}
        with_file = sorted({hit["unc"] for hit in hits if hit.get("file_kept") is True})
        without = [hit for hit in hits if hit.get("file_kept") is False]
        command = fifth["argv"]
        print("   the command the plan ran (its paths are the job's workspace):",
              command[command.index(" -m ") - 9:command.index(" -b ", command.index(" -m ")) + 9]
              if " -m " in command else command[:200])
        checks = {
            "the job ended done": fifth["status"] == "done",
            "26 hits": len(kept) == 26,
            "one more for the account (KeepDomainUserNames, reset.ps1)": ("Red", "KeepDomainUserNames", "reset.ps1") in kept
                and kept.count(("Red", "KeepDomainUserNames", "reset.ps1")) == 1,
            "17 files in the job's result": len(files) == 17,
            "each as large as it says, at most 48 KiB, with the digest it gives": all(
                len(data) <= 48 * 1024 and hashlib.sha256(data).hexdigest() == f["sha256"]
                and str(len(data)) == f["size"] for f, data in zip(files, (content[f["unc"]] for f in files))),
            "the disk image's row says it is over the limit": (found.get("file_counts") or {}).get("too_big") == 1
                and found.get("file_rows") == 18,
            "the hits with a file kept are exactly the files, and the disk image is the one hit without": with_file == sorted(content)
                and len(without) == 1 and without[0]["path"] == "big.vmdk" and "over the size limit" in without[0]["file_why"],
            "the command keeps to 49152 bytes, 20 files, and reads the account from a file": "-m " in command
                and " -l 49152 --keep-count 20 --users " in command and " --user-min-len 6 " in command,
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
        return 0 if good else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
