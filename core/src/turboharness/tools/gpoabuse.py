"""Typed wrapper around pyGPOAbuse (Hackndo): an immediate scheduled task written into a GPO, and
its removal. A third-party tool the runner image carries at one commit (0.4.1, c18e1de,
/opt/pygpoabuse/pygpoabuse/: cli.py, gpo.py, logger.py), read on 2026-12-10 -- not from a recipe
and not from memory.

With a login that may edit a GPO it writes an immediate scheduled task into that GPO's folder on
SYSVOL (over SMB to the domain controller) and bumps the GPO's version; when the policy is applied
the task runs on every computer (or user) the GPO reaches. The command:
    pygpoabuse 'DOMAIN\\user:password' -gpo-id <guid> [-command C] [-taskname N] [-description D]
               [-powershell] [-dc-ip DC] [-ldaps]            (or -hashes lm:nt for the login)
    pygpoabuse ... --cleanup                                (deletes ScheduledTasks.xml)
What is read here, off its logger (stdout, ANSI-coloured bullets `[+]` success, `[!]` warning,
`[x]` error):
  add       `[+] Version updated` then `[+] ScheduledTask <name> created!` | `[x] The GPO already
            includes a ScheduledTasks.xml.` (then `[x] Use -f to append...`) | `[x] This user
            doesn't seem to have the necessary rights` | `[x] Error while updating versions` |
            `[x] An error occurred. Use -vv for more details` | `[x] SMB connection error`
  cleanup   `[*] Deleted <path>` then `[+] cleanup successful` | `[x] XML delete failed: ...`,
            `[x] Error while cleaning up`
Two facts about the tool decide the shape of this wrapper:
  * left without -command it adds `john` with a public password as local administrator. So
    `command` is REQUIRED here: no plan is ever created without one.
  * --cleanup deletes the GPO's whole ScheduledTasks.xml. That is the exact inverse of a write into
    a GPO that had none, and destroys legitimate tasks in a GPO that had some. The tool writes into
    such a GPO only with -f, and -f is not offered here: a write is refused by the tool, and
    reported, never forced. The cleanup removes the task, not what the command did on the targets.

HYGIENE: no secret is recovered. The login (a password or an NT hash; a ticket is not offered, the
tool's Kerberos mode wants a cache by file name) is revealed from the depot at run time, starred in
every masked or logged command, and passed only in the argv the runner execs (no shell). None of
this has been compared with a real domain controller's output.
"""

from __future__ import annotations

import re
from enum import Enum

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

from ..policy.scope import ActionClass
from .dnsrecords import _BLANK_LM, _CONTROL, _LOOT_ID, _SAFE_ARG, _STARS, _address, _domain, _nt, _password, _username

# a GPO's GUID; its display name; one shell command (no backticks, no newlines); a task's name
_GUID = re.compile(r"^\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?$")
_GPO_NAME = re.compile(r"^[^\\/*?\"<>|\x00-\x1f]{1,255}$")
_COMMAND = re.compile(r"^[A-Za-z0-9 _./\\:%@(){}\"'=,;|&<>*?+\[\]-]{1,1000}$")
_TASK_NAME = re.compile(r"^[^\\/*?\"<>|\x00-\x1f]{1,236}$")
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_BULLET = re.compile(r"^\s*\[(?P<mark>[*!x+])\]\s*(?P<msg>.+?)\s*$")
_TASK_CREATED = re.compile(r"^ScheduledTask (.+?) created!$")


class GpoOperation(str, Enum):
    add = "add"          # write an immediate scheduled task into the GPO (a write that stays)
    cleanup = "cleanup"  # delete that GPO's ScheduledTasks.xml


class GpoScope(str, Enum):
    computer = "computer"   # runs on every computer the GPO reaches, as SYSTEM
    user = "user"           # runs for every user the GPO reaches, as the user


class GpoAbuseRequest(BaseModel):
    """A runnable pygpoabuse call: the operation, the GPO, the login (password or NT hash), and for
    `add` the one command the task runs. The command is required: the tool's own default adds a
    local administrator with a password everyone can read."""

    model_config = ConfigDict(extra="forbid")

    operation: GpoOperation
    dc_ip: str                   # -dc-ip: the domain controller (SYSVOL is written there)
    domain: str
    username: str                # a login that may edit the GPO
    gpo_id: str | None = None    # -gpo-id: the GPO's GUID
    gpo_name: str | None = None  # -gpo-name: resolved to its GUID by the tool
    scope: GpoScope = GpoScope.computer
    command: str | None = None   # -command: what the task runs, once, on each target it reaches
    taskname: str | None = None
    description: str = ""
    powershell: bool = False
    ldaps: bool = False
    # exactly one secret (the login)
    password: str | None = None
    nt_hash: str | None = None
    lm_hash: str | None = None

    _dc = field_validator("dc_ip")(_address)
    _domain = field_validator("domain")(_domain)
    _username = field_validator("username")(_username)
    _password = field_validator("password")(_password)
    _nt = field_validator("nt_hash", "lm_hash")(_nt)

    @field_validator("gpo_id")
    @classmethod
    def _gpo_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not _GUID.match(value):
            raise ValueError("gpo_id: the GPO's GUID, with or without its braces")
        return value.strip("{}")

    @field_validator("gpo_name")
    @classmethod
    def _gpo_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value or not _GPO_NAME.match(value):
            raise ValueError("gpo_name: the GPO's display name")
        return value

    @field_validator("command")
    @classmethod
    def _command(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value or not _COMMAND.match(value):
            raise ValueError("command: one shell command (no backticks, no newlines, at most 1000 characters)")
        return value

    @field_validator("taskname")
    @classmethod
    def _taskname(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value or not _TASK_NAME.match(value):
            raise ValueError("taskname: a name without slashes or control characters")
        return value

    @field_validator("description")
    @classmethod
    def _description(cls, value: str) -> str:
        if _CONTROL.search(value) or len(value) > 500:
            raise ValueError("description: one line, at most 500 characters")
        return value

    @model_validator(mode="after")
    def _coherent(self) -> GpoAbuseRequest:
        if (self.password is None) == (self.nt_hash is None):
            raise ValueError("give exactly one of: password, nt_hash")
        if self.lm_hash is not None and self.nt_hash is None:
            raise ValueError("lm_hash only pairs with nt_hash")
        if not self.gpo_id and not self.gpo_name:
            raise ValueError("name the GPO: gpo_id (its GUID) or gpo_name")
        if self.gpo_id and self.gpo_name:
            raise ValueError("gpo_id or gpo_name, not both")
        if self.operation is GpoOperation.add and not self.command:
            raise ValueError(
                "add needs command: the tool's own default adds a local administrator with a public "
                "password, so nothing runs without one")
        if self.operation is GpoOperation.cleanup and (self.command or self.taskname or self.description
                                                       or self.powershell):
            raise ValueError("cleanup takes the GPO and the login only")
        return self

    def action_class(self) -> ActionClass:
        return ActionClass.intrusive   # a write on the directory's policies; code on every host they reach

    def identity(self, *, mask: bool = False) -> str:
        """pygpoabuse's positional `target`: domain/username[:password]. mask stars the password.
        The tool takes the domain by its first label (it builds its LDAP URL from it)."""
        domain = self.domain.split(".")[0]
        if self.password is not None:
            return f"{domain}/{self.username}:{_STARS if mask else self.password}"
        return f"{domain}/{self.username}"

    def _hashes(self) -> str:
        return f"{self.lm_hash or _BLANK_LM}:{self.nt_hash}"


class GpoAbuseSpec(BaseModel):
    """The persistable part: everything but the secret."""

    model_config = ConfigDict(extra="forbid")

    operation: GpoOperation
    dc_ip: str
    domain: str
    username: str
    gpo_id: str | None = None
    gpo_name: str | None = None
    scope: GpoScope = GpoScope.computer
    command: str | None = None
    taskname: str | None = None
    description: str = ""
    powershell: bool = False
    ldaps: bool = False
    credential_id: str   # a depot item: a password or an NT hash

    _dc = field_validator("dc_ip")(_address)
    _domain = field_validator("domain")(_domain)
    _username = field_validator("username")(_username)
    _gpo_id = field_validator("gpo_id")(GpoAbuseRequest._gpo_id.__func__)
    _gpo_name = field_validator("gpo_name")(GpoAbuseRequest._gpo_name.__func__)
    _command = field_validator("command")(GpoAbuseRequest._command.__func__)
    _taskname = field_validator("taskname")(GpoAbuseRequest._taskname.__func__)
    _description = field_validator("description")(GpoAbuseRequest._description.__func__)

    @field_validator("credential_id")
    @classmethod
    def _credential(cls, value: str) -> str:
        value = value.strip()
        if not _LOOT_ID.match(value):
            raise ValueError("credential_id must be a depot loot id")
        return value

    def action_class(self) -> ActionClass:
        return ActionClass.intrusive

    def to_request(self, **secret) -> GpoAbuseRequest:
        return GpoAbuseRequest(operation=self.operation, dc_ip=self.dc_ip, domain=self.domain,
                               username=self.username, gpo_id=self.gpo_id, gpo_name=self.gpo_name,
                               scope=self.scope, command=self.command, taskname=self.taskname,
                               description=self.description, powershell=self.powershell,
                               ldaps=self.ldaps, **secret)


def build_gpo_argv(req: GpoAbuseRequest, *, mask: bool = False) -> list[str]:
    """The exact pygpoabuse argument vector. mask=True stars the password. Never -f: the tool's
    cleanup deletes the whole ScheduledTasks.xml, which is only the inverse of a write into a GPO
    that had none."""
    argv = ["pygpoabuse", req.identity(mask=mask), "-dc-ip", req.dc_ip]
    if req.nt_hash is not None:
        argv += ["-hashes", _STARS if mask else req._hashes()]
    if req.gpo_name:
        argv += ["-gpo-name", req.gpo_name]
    else:
        argv += ["-gpo-id", req.gpo_id]  # type: ignore[list-item]
    if req.ldaps:
        argv += ["-ldaps"]
    if req.scope is GpoScope.user:
        argv += ["-user"]
    if req.operation is GpoOperation.cleanup:
        argv += ["--cleanup"]
    else:
        argv += ["-command", req.command]  # type: ignore[list-item]
        if req.taskname:
            argv += ["-taskname", req.taskname]
        if req.description:
            argv += ["-description", req.description]
        if req.powershell:
            argv += ["-powershell"]
    exempt = {req.password, _STARS, req.identity(), req.identity(mask=True), req.command, req.taskname,
              req.description, req.gpo_name, req.gpo_id}
    if req.nt_hash:
        exempt.add(req._hashes())
    exempt.discard(None)  # type: ignore[arg-type]
    for arg in argv:
        if arg in exempt:
            continue
        if not _SAFE_ARG.match(arg):
            raise ValueError(f"refusing unsafe argument: {arg!r}")
    return argv


def render_gpo_command(req: GpoAbuseRequest) -> str:
    """The masked command line for the operator to run by hand."""
    return " ".join(build_gpo_argv(req, mask=True))


def cleanup_command(req: GpoAbuseRequest) -> str:
    """The masked command that removes what `add` wrote: the same GPO and login, with --cleanup."""
    back = req.model_copy(update={"operation": GpoOperation.cleanup, "command": None, "taskname": None,
                                  "description": "", "powershell": False})
    return render_gpo_command(back)


def _lines(stdout: str) -> list[tuple[str, str]]:
    out = []
    for raw in _ANSI.sub("", stdout).splitlines():
        m = _BULLET.match(raw.rstrip())
        if m:
            out.append((m.group("mark"), m.group("msg")))
    return out


def _error(parsed: list[tuple[str, str]]) -> str:
    """The tool's own word on a failure: its first `[x]` line (the cause; the ones after it are
    its hints), else its last `[!]` one."""
    for mark, msg in parsed:
        if mark == "x":
            return msg[:400]
    for mark, msg in reversed(parsed):
        if mark == "!":
            return msg[:400]
    return ""


def parse_gpo_add(stdout: str) -> dict:
    """What `add` did: the name of the task it wrote, on the tool's own success line."""
    out: dict = {"operation": "add", "created": False, "task": "", "error": None}
    parsed = _lines(stdout)
    for mark, msg in parsed:
        if mark == "+" and (m := _TASK_CREATED.match(msg)):
            out.update(created=True, task=_CONTROL.sub("", m.group(1))[:236])
    if not out["created"]:
        out["error"] = _error(parsed) or "pygpoabuse printed no success line"
        if any("already includes a ScheduledTasks.xml" in msg for _, msg in parsed):
            out["error"] += " (it will not append to a GPO that already has tasks, and this harness does not force it)"
    return out


def parse_gpo_cleanup(stdout: str) -> dict:
    """What `cleanup` did."""
    out: dict = {"operation": "cleanup", "removed": False, "error": None}
    parsed = _lines(stdout)
    for mark, msg in parsed:
        if mark == "+" and msg == "cleanup successful":
            out["removed"] = True
    if not out["removed"]:
        out["error"] = _error(parsed) or "pygpoabuse printed no success line"
    return out


def parse_gpo(req: GpoAbuseRequest, stdout: str) -> dict:
    if req.operation is GpoOperation.cleanup:
        return parse_gpo_cleanup(stdout)
    return parse_gpo_add(stdout)


def gpo_change_record(req: GpoAbuseRequest, task: str) -> dict:
    """The fields for the ledger: the file written on SYSVOL, the task in it, and the masked command
    that removes it. What the command did on the targets is not undone by that: the plan says so."""
    root = "Machine" if req.scope is GpoScope.computer else "User"
    return {"kind": "gpo_scheduled_task",
            "object": (f"{req.domain}\\Policies\\{{{req.gpo_id or req.gpo_name}}}\\{root}"
                       f"\\Preferences\\ScheduledTasks\\ScheduledTasks.xml"),
            "value": task, "revert_hint": cleanup_command(req), "reverted": False}
