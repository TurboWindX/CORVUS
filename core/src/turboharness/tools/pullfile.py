"""Pull named files off a share: the adapter of turboharness/pullfile.py, the script the job runs.

WHAT IT IS FOR. A plan names files by path -- a database backup, a dump, a configuration tree --
on the shares of one or more hosts, with the login the snaffle plan takes (an NTLM or a Kerberos
login over SMB, AUTH_SYS over NFS). The job pulls each one, a chunk at a time, into the job's hold
directory on the runner's disk, and says in its result what it pulled: metadata only (id, name,
size, digest, where it came from). No byte of a file is ever in a job's result: the core takes each
file from the runner's own endpoint (GET /jobs/{job}/files/{file_id}) and seals it into the depot.

THE CONTRACT, in the adapter's part of it:
  * files: one list, every row, {id, status, host, share, path, name, unc, listed, size, sha256,
    mime, why}. A row is `pulled` (size and sha256 set: the runner can serve it) or one of the
    script's refusals (missing, folder, unreadable, no_room, failed) with `why` in words and the
    numbers in it;
  * no maximum per file anywhere here. What bounds a pull is the disk the hold is on: the script
    states a file's size before it takes a byte, and refuses at once when the disk cannot take it
    (a reserve is kept free). The engagement's quota is the core's to enforce, before a file is
    fetched;
  * an authenticated read (auth_traverse), like snaffle: nothing is written to the host.

WHAT IS REFUSED, before anything is asked of a host: a file not named as the share, a backslash
and the file's path under it (over SMB a
share's name and the file's path under it; over NFS an export's path and the file's under it); a
control character; a path with an empty part, a `.` or a `..` in it (the plan names a path as it
is); a share with a comma or, over SMB, a slash; more than 50 files; and everything the login
refuses (the login is the snaffle plan's own model, tools/snaffle.py).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from . import snaffle
from ..policy.scope import ActionClass

TOOL = "pullfile.py"    # turboharness/pullfile.py, the name the depot records
VENV_PY = snaffle.VENV_PY
VENV_BIN = snaffle.VENV_BIN

ACTION_CLASS = ActionClass.auth_traverse   # an authenticated read: nothing is changed on the host
MAX_FILES = 50
MAX_TARGET = 500          # a share's name (253 at most) and a file's path under it
PULLED = "pulled"
ROW_STATUSES = ("pulled", "missing", "folder", "unreadable", "no_room", "failed")
ROW_KEYS = ("id", "status", "host", "share", "path", "name", "unc", "listed", "size", "sha256", "mime", "why")
FILE_ID = re.compile(r"^f[1-9][0-9]{0,3}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
BS = chr(92)              # a backslash, spelled once


def _check_files(value: list[str]) -> list[str]:
    """Each file as the share's name or the export's path, a backslash, the file's path under it:
    once each, nothing a command line cannot carry as one argument."""
    if not value:
        raise ValueError("files: name at least one file, as the share, a backslash, and the file's path under it")
    out: list[str] = []
    for target in value:
        target = target.strip()
        share, separator, path = target.partition(BS)
        if len(target) > MAX_TARGET or snaffle._CONTROL.search(target):
            raise ValueError("files: a file has no control character and at most 500 characters (it is %s)" % target[:80])
        if not separator or not share or not path:
            raise ValueError("files: each file is the share's name, a backslash, the file's path under it (it is %s)"
                             % target[:80])
        if "," in share or share.startswith("-"):
            raise ValueError("files: a share's name has no comma and does not start with a dash (it is %s)" % target[:80])
        if path.endswith(BS) or any(part in ("", ".", "..") for part in path.split(BS)):
            raise ValueError("files: a file's path names a file, with no empty part and no . or .. in it (it is %s)"
                             % target[:80])
        if target.lower() in {named.lower() for named in out}:
            raise ValueError("files: each file once")
        out.append(target)
    return out


def _check_protocol(protocol: str, files: list) -> None:
    """Over NFS a file is under an export's path and over SMB under a share's name."""
    for target in files:
        share = target.partition(BS)[0]
        if protocol == "nfs" and not share.startswith("/"):
            raise ValueError("files over NFS are under an export's path (/srv/Users" + BS + "dir" + BS + "file)")
        if protocol != "nfs" and "/" in share:
            raise ValueError("files over SMB are under a share's name (Users" + BS + "dir" + BS + "file)")


class PullSpec(BaseModel):
    """The persistable part: the login, as the snaffle plan's own spec holds it, and the files.
    The plan stores this and the engine reveals the login at run time (to_request)."""

    model_config = ConfigDict(extra="forbid")

    login: snaffle.SnaffleSpec
    files: list[str] = Field(min_length=1, max_length=MAX_FILES)      # the share, a backslash, the path: on every host
    timeout_s: int = Field(default=snaffle.TIMEOUT_S, ge=snaffle.TIMEOUT_MIN, le=snaffle.TIMEOUT_MAX)

    _files = field_validator("files")(_check_files)

    @model_validator(mode="after")
    def _coherent(self) -> PullSpec:
        _check_protocol(self.login.protocol, self.files)
        return self

    # The engine's preview (the masked command, and the check that the plan can run before it is
    # approved) reads the depot item the plan names off the spec's top level, `credential_id` or
    # `ticket_id`, to stand a value of the same kind in. They live on the login here.
    @property
    def credential_id(self):
        return self.login.credential_id

    @property
    def ticket_id(self):
        return self.login.ticket_id

    @property
    def hosts(self) -> list[str]:
        return self.login.hosts

    @property
    def protocol(self) -> str:
        return self.login.protocol

    def action_class(self) -> ActionClass:
        return self.login.action_class()

    def to_request(self, **secret) -> PullRequest:
        return PullRequest(login=self.login.to_request(**secret), files=self.files, timeout_s=self.timeout_s)


class PullRequest(BaseModel):
    """A runnable pull: the login (the snaffle plan's own request, with the secret revealed) and
    the files. Nothing a share holds rides this model."""

    model_config = ConfigDict(extra="forbid")

    login: snaffle.SnaffleRequest
    files: list[str] = Field(min_length=1, max_length=MAX_FILES)
    timeout_s: int = Field(default=snaffle.TIMEOUT_S, ge=snaffle.TIMEOUT_MIN, le=snaffle.TIMEOUT_MAX)
    # what the engagement's file quota leaves when the run starts (file_budget(), set by the engine
    # just before the run): the job refuses a file that would take it past this, and never reads it.
    # Left out: only the runner's disk bounds the run.
    file_budget_bytes: int | None = Field(default=None, ge=0)

    _files = field_validator("files")(_check_files)

    @model_validator(mode="after")
    def _coherent(self) -> PullRequest:
        _check_protocol(self.login.protocol, self.files)
        return self

    def action_class(self) -> ActionClass:
        return self.login.action_class()

    def targets(self) -> list[str]:
        """The hosts, for the gate."""
        return list(self.login.hosts)


def build_argv(req: PullRequest, *, out_dir: str, hold_dir: str, mask: bool = False) -> list[str]:
    """The pull script's command line. The manifest goes under `out_dir`, inside the job's
    workspace; each file goes under `hold_dir`, the job's hold, which the job's own cleanup does
    not touch. The login rides the URL, masked on the job; the files follow a `--`, so that none
    can be read as an option."""
    argv = [
        VENV_PY, f"{VENV_BIN}/{TOOL}",
        "--out", out_dir, "--hold", hold_dir,
        "--timeout", str(req.timeout_s),
        *(["--budget", str(req.file_budget_bytes)] if req.file_budget_bytes is not None else []),
        *(["--dc", req.login.domain_controller, "--hostnames", req.login.named()] if req.login.kerberos() else []),
        req.login.url(mask),
        "--",
        *req.files,
    ]
    exempt = {req.login.url(mask=True), req.login.url(mask=False), out_dir, hold_dir, *req.files}
    for arg in argv:
        if arg in exempt:
            continue
        if not snaffle._SAFE_ARG.match(arg):
            raise ValueError(f"refusing unsafe argument: {arg!r}")
    return argv


def file_budget(depot) -> int:
    """What the engagement's file quota leaves at this moment: the quota less what is stored,
    never below zero. For `PullRequest.file_budget_bytes`, set just before the run, so the job
    refuses a file the depot was always going to refuse, and never spends its disk and time on it."""
    usage = depot.file_usage()
    return max(int(usage.get("quota_bytes") or 0) - int(usage.get("stored_bytes") or 0), 0)


def render_command(req: PullRequest) -> str:
    """The command the plan shows."""
    return " ".join(build_argv(req, out_dir="<workspace>/out", hold_dir="<hold>", mask=True))


def _row(row: dict) -> dict:
    """One row of the manifest as the result carries it: text made safe, numbers as numbers."""
    size = row.get("size")
    listed = row.get("listed")
    digest = str(row.get("sha256") or "")
    return {
        "id": snaffle._clean(row["id"], 8), "status": row["status"],
        "host": snaffle._clean(str(row.get("host") or ""), 80),
        "share": snaffle._clean(str(row.get("share") or ""), 253),
        "path": snaffle._clean(str(row.get("path") or ""), MAX_TARGET),
        "name": snaffle._clean(str(row.get("name") or ""), 255),
        "unc": snaffle._clean(str(row.get("unc") or ""), MAX_TARGET + 80),
        "listed": listed if isinstance(listed, int) else None,
        "size": size if isinstance(size, int) else None,
        "sha256": digest if HEX64.match(digest) else "",
        "mime": snaffle._clean(str(row.get("mime") or ""), 100),
        "why": snaffle._clean(str(row.get("why") or ""), 300),
    }


def read_manifest(out_dir: Path) -> dict | None:
    """What the pull script wrote (pull_<time>.json): {files, served, pulled, refused, bytes,
    error}, or None when it wrote none. A row that is not shaped as the script writes one is left
    out. `served` is the ids the runner may hand to the core: rows that say the file was pulled,
    with a size and a digest."""
    if not out_dir.is_dir():
        return None
    written = sorted(out_dir.glob("pull_*.json"))
    if not written:
        return None
    try:
        found = json.loads(written[-1].read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    if not isinstance(found, dict):
        return None
    rows = [_row(row) for row in (found.get("files") or [])
            if isinstance(row, dict) and FILE_ID.match(str(row.get("id") or "")) and str(row.get("status") or "") in ROW_STATUSES]
    served = [row for row in rows if row["status"] == PULLED and row["size"] is not None and row["sha256"]]
    return {
        "files": rows, "served": [row["id"] for row in served],
        "pulled": len(served), "refused": len(rows) - len(served), "bytes": sum(row["size"] for row in served),
        "error": snaffle._clean(str(found.get("error") or ""), 300),
    }
