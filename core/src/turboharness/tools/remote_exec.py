"""Credentialed remote command execution: the lateral-movement primitive.

With a recovered login (password, NT hash, AES key, or a ticket on disk) this runs ONE
operator-supplied command on a remote host and captures its output. It is the execution half of
The Hacker Recipes' lateral-movement tree — the step after a credential lands: psexec/smbexec/
wmiexec/atexec/dcomexec (impacket) over SMB/DCOM/task-scheduler, and NetExec's `-x`/`-X` over
smb/wmi/winrm. It needs a working login on the target (post-foothold), which is why it is
`intrusive` and gated.

SECURITY — THE WHOLE POINT OF THIS MODULE IS TO RUN AN ARBITRARY REMOTE COMMAND, so the danger is
not the remote shell (that is the feature) but command injection into OUR OWN exec. The command the
operator supplies is attacker-/operator-controlled free-form text. It is passed to the underlying
tool as a SINGLE argv element (for impacket positional methods, behind a `--` option terminator;
for nxc, as the lone value of `-x`/`-X`) or, for smbexec which has no command positional, over the
process's STDIN as one line. It is NEVER concatenated into a shell string on our side — the runner
execs the argument vector with shell=False. The structural-argument guard (`_SAFE_ARG`) therefore
covers only the structural pieces (host, domain, username, flags, method tokens); the command, the
login-bearing target string, and the raw secret are exempt because they are validated by their own
rules and reach exec as lone, un-split elements. A structural field cannot smuggle a flag: host and
domain are validated as IP/FQDN, username by `_USERNAME`, and all three are forbidden a leading `-`.

HYGIENE. The secret (password/NT hash/AES key) is revealed from the depot only at run time, masked
in every rendered/logged command, and passed verbatim only to exec. The COMMAND OUTPUT is data, not
a secret — it is returned to the runner intact (it may incidentally contain secrets, so the runner
treats the result as sensitive and does not force it into the evidence log).

Like the other tool modules this is DATA: the request model is the allowlist, every flag a field.
"""

from __future__ import annotations

import ipaddress
import re
from enum import Enum

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

from ..policy.scope import ActionClass
from . import tickets

# Running code on another host with stolen creds is post-foothold lateral movement.
ACTION_CLASS = ActionClass.intrusive

# The impacket example suite ships in its own venv in the runner image (verified: the scripts are
# `#!/opt/impacket/bin/python3` shebang executables in /opt/impacket/bin). Exec the interpreter
# explicitly so nothing depends on PATH or the shebang.
IMPACKET_PY = "/opt/impacket/bin/python"
IMPACKET_BIN = "/opt/impacket/bin"

_SAFE_ARG = re.compile(r"^[A-Za-z0-9_.,:/@=-]+$")  # structural args only, never the command/secret
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_FQDN = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$"
)
_USERNAME = re.compile(r"^[^-@\s\\/:*?\"<>|\x00-\x1f][^@\s\\/:*?\"<>|\x00-\x1f]{0,255}(@[A-Za-z0-9_.-]{1,253})?$")
_LOOT_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_BLANK_LM = "aad3b435b51404eeaad3b435b51404ee"
_STARS = "********"
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
# nxc logs every per-host line as: PROTO/module  host  port  hostname  <message>
# (confirmed against nxc/logger.py: f"{module:<24} {host:<15} {port:<6} {hostname:<16} {msg}").
# Command output is emitted via logger.highlight -> msg carries NO [*]/[+]/[-] marker.
_NXC_LINE = re.compile(
    r"^(?P<proto>\S+)\s+(?P<host>\S+)\s+(?P<port>\d+)\s+(?P<hostname>\S+)\s+(?P<msg>.*)$"
)


class Method(str, Enum):
    # impacket examples (values match the script filename in /opt/impacket/bin)
    psexec = "psexec"      # RemComSvc over SMB; command positional
    smbexec = "smbexec"    # service + output share; SEMI-INTERACTIVE, command over stdin
    wmiexec = "wmiexec"    # WMI Win32_Process; command positional
    atexec = "atexec"      # scheduled task; command positional
    dcomexec = "dcomexec"  # DCOM (ShellWindows/MMC20); command positional
    # NetExec (`nxc <proto> host -x/-X`)
    nxc_smb = "nxc_smb"
    nxc_wmi = "nxc_wmi"
    nxc_winrm = "nxc_winrm"


class Shell(str, Enum):
    cmd = "cmd"
    powershell = "powershell"


# command-delivery classes (verified against each tool's --help)
_POSITIONAL = {Method.psexec, Method.wmiexec, Method.atexec, Method.dcomexec}  # target [command ...]
_STDIN = {Method.smbexec}                                                      # no command positional
_NXC = {Method.nxc_smb, Method.nxc_wmi, Method.nxc_winrm}
_IMPACKET = _POSITIONAL | _STDIN
# impacket -shell-type {cmd,powershell} exists on these only (psexec/atexec have no -shell-type)
_IMPACKET_SHELLTYPE = {Method.smbexec, Method.wmiexec, Method.dcomexec}
_NXC_PROTO = {Method.nxc_smb: "smb", Method.nxc_wmi: "wmi", Method.nxc_winrm: "winrm"}
# nxc smb --exec-method choices (wmi/winrm use their own, not exposed here)
_NXC_EXEC_METHODS = {"atexec", "smbexec", "wmiexec", "mmcexec"}


class RemoteExecRequest(BaseModel):
    """A runnable remote command: the method, the host, the login (one secret), and the command."""

    model_config = ConfigDict(extra="forbid")

    method: Method
    host: str
    username: str
    domain: str | None = None
    local_auth: bool = False  # authenticate against the host's local SAM, not a domain
    command: str
    shell: Shell = Shell.cmd
    nxc_exec_method: str | None = None  # only for nxc_smb (--exec-method)

    # exactly one login
    password: str | None = None
    nt_hash: str | None = None
    lm_hash: str | None = None
    aes_key: str | None = None
    use_ccache: bool = False  # log in with a Kerberos ticket: ccache_b64 holds it (tools/tickets.py)
    ccache_b64: str | None = None  # the credential cache, base64; revealed at run time from the depot
    # A Kerberos login (a ticket, or an AES key) talks to the KDC and names the host as the ticket
    # does. The runner resolves no name, so both have to be given.
    dc_ip: str | None = None
    hostname: str | None = None

    @field_validator("host")
    @classmethod
    def _host(cls, value: str) -> str:
        value = value.strip()
        if value.startswith("-"):
            raise ValueError("host must not start with '-'")
        try:
            ipaddress.ip_address(value)
        except ValueError:
            if not _FQDN.match(value.rstrip(".")):
                raise ValueError("host: an IP address or a hostname")
        return value

    @field_validator("username")
    @classmethod
    def _username(cls, value: str) -> str:
        value = value.strip()
        if value.startswith("-") or not _USERNAME.match(value):
            raise ValueError("username: sAMAccountName or user@domain, no leading '-', spaces, or controls")
        return value

    @field_validator("domain")
    @classmethod
    def _domain(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip().rstrip(".").lower()
        if value.startswith("-") or not _FQDN.match(value):
            raise ValueError("domain must be a hostname/FQDN with no leading '-' (e.g. corp.example)")
        return value

    @field_validator("command")
    @classmethod
    def _command(cls, value: str) -> str:
        # free-form payload: anything the operator wants the REMOTE shell to run. We forbid only
        # control characters (incl. newline/carriage-return) so the value stays exactly one logical
        # command line -- it reaches exec as a single argv element / one stdin line, never a shell.
        if not value or _CONTROL.search(value):
            raise ValueError("command must be a non-empty single line with no control characters")
        if len(value) > 8192:
            raise ValueError("command too long")
        return value

    @field_validator("password")
    @classmethod
    def _password(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value or _CONTROL.search(value):
            raise ValueError("password must not be empty or contain control characters")
        return value

    @field_validator("nt_hash", "lm_hash")
    @classmethod
    def _nt(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip().lower()
        if len(value) != 32 or not _HEX.match(value):
            raise ValueError("hash must be 32 hex characters (one half of an LM:NT pair)")
        return value

    @field_validator("aes_key")
    @classmethod
    def _aes(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip().lower()
        if len(value) not in (32, 64) or not _HEX.match(value):
            raise ValueError("aes_key must be 32 (AES-128) or 64 (AES-256) hex characters")
        return value

    @field_validator("nxc_exec_method")
    @classmethod
    def _exec_method(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip().lower()
        if value not in _NXC_EXEC_METHODS:
            raise ValueError(f"nxc_exec_method must be one of {sorted(_NXC_EXEC_METHODS)}")
        return value

    @field_validator("ccache_b64")
    @classmethod
    def _ccache(cls, value: str | None) -> str | None:
        if value is not None:
            tickets.ccache_bytes(value)
        return value

    @field_validator("dc_ip")
    @classmethod
    def _dc_ip(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError:
            raise ValueError("dc_ip: the domain controller's IP address (the runner resolves no name)") from None

    @field_validator("hostname")
    @classmethod
    def _hostname(cls, value: str | None) -> str | None:
        return None if value is None else tickets.check_fqdn(value)

    def kerberos(self) -> bool:
        """A login that goes through the KDC: a ticket, or an AES key."""
        return self.use_ccache or self.aes_key is not None

    @model_validator(mode="after")
    def _consistency(self) -> RemoteExecRequest:
        if sum([self.password is not None, self.nt_hash is not None,
                self.aes_key is not None, self.use_ccache]) != 1:
            raise ValueError("give exactly one login: password, nt_hash, aes_key, or use_ccache (a ticket)")
        if self.use_ccache != (self.ccache_b64 is not None):
            raise ValueError("use_ccache and ccache_b64 go together: the ticket is the login")
        if self.lm_hash is not None and self.nt_hash is None:
            raise ValueError("lm_hash only pairs with nt_hash")
        if self.local_auth and self.domain is not None:
            raise ValueError("local_auth and domain are mutually exclusive")
        if self.kerberos():
            if self.dc_ip is None:
                raise ValueError("a Kerberos login needs dc_ip: the domain controller's address (the runner resolves no name)")
            if self.hostname is None:
                raise ValueError("a Kerberos login needs hostname: the host's DNS name, which the ticket names")
            if self.method in _NXC:
                raise ValueError("a Kerberos login with nxc needs the target as its DNS name: not offered here (use psexec, smbexec or wmiexec)")
            if self.method not in _BY_ADDRESS:
                raise ValueError(f"{self.method.value} has no -target-ip: it cannot be reached by address with a Kerberos login (use {', '.join(sorted(m.value for m in _BY_ADDRESS))})")
        if self.shell is Shell.powershell and self.method in {Method.psexec, Method.atexec}:
            raise ValueError(f"{self.method.value} has no powershell shell-type (use cmd, or another method)")
        if self.nxc_exec_method is not None and self.method is not Method.nxc_smb:
            raise ValueError("nxc_exec_method applies only to nxc_smb")
        return self

    def action_class(self) -> ActionClass:
        return ACTION_CLASS

    def _hashes(self) -> str:
        return f"{self.lm_hash or _BLANK_LM}:{self.nt_hash}"

    def _impacket_target(self, *, mask: bool) -> str:
        """impacket target string `[domain/]user[:password]@host`. The password (impacket has no
        -p flag; it only reads it from the target or prompts) rides inside this one element, so the
        whole string is exempt from _SAFE_ARG and masked here. A Kerberos login names the host as
        the ticket does, by its DNS name; -target-ip then carries the address."""
        dompart = f"{self.domain}/" if (self.domain and not self.local_auth) else ""
        if self.kerberos():
            return f"{dompart}{self.username}@{self.hostname}"
        pwpart = ""
        if self.password is not None:
            pwpart = ":" + (_STARS if mask else self.password)
        return f"{dompart}{self.username}{pwpart}@{self.host}"


_BY_ADDRESS = {Method.psexec, Method.smbexec, Method.wmiexec}  # the examples that document -target-ip


class RemoteExecSpec(BaseModel):
    """The persistable part: everything but the secret. The plan stores this and names one depot
    item: a login (credential_id: a password, NT hash or AES key) or a Kerberos ticket (ticket_id).
    The engine reveals it at run time and calls to_request(). host is the policy target (scope and
    egress check it)."""

    model_config = ConfigDict(extra="forbid")

    method: Method
    host: str
    username: str
    domain: str | None = None
    local_auth: bool = False
    command: str
    shell: Shell = Shell.cmd
    nxc_exec_method: str | None = None
    credential_id: str | None = None
    ticket_id: str | None = None  # a depot item of kind ticket: the Kerberos credential cache
    dc_ip: str | None = None
    hostname: str | None = None

    _host = field_validator("host")(RemoteExecRequest._host.__func__)
    _username = field_validator("username")(RemoteExecRequest._username.__func__)
    _domain = field_validator("domain")(RemoteExecRequest._domain.__func__)
    _command = field_validator("command")(RemoteExecRequest._command.__func__)
    _exec_method = field_validator("nxc_exec_method")(RemoteExecRequest._exec_method.__func__)
    _dc_ip = field_validator("dc_ip")(RemoteExecRequest._dc_ip.__func__)
    _hostname = field_validator("hostname")(RemoteExecRequest._hostname.__func__)

    @field_validator("credential_id", "ticket_id")
    @classmethod
    def _loot_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not _LOOT_ID.match(value):
            raise ValueError("credential_id and ticket_id are depot loot ids")
        return value

    @model_validator(mode="after")
    def _one_source(self) -> RemoteExecSpec:
        if (self.credential_id is not None) == (self.ticket_id is not None):
            raise ValueError("name exactly one login: credential_id (a password, NT hash or AES key) or ticket_id (a Kerberos ticket)")
        if self.ticket_id is not None and (self.dc_ip is None or self.hostname is None):
            raise ValueError("a Kerberos ticket needs dc_ip (the domain controller's address) and hostname (the host's DNS name)")
        if self.ticket_id is not None and (self.method in _NXC or self.method not in _BY_ADDRESS):
            raise ValueError(f"a Kerberos ticket logs in with {', '.join(sorted(m.value for m in _BY_ADDRESS))}")
        return self

    def action_class(self) -> ActionClass:
        return ACTION_CLASS

    def to_request(self, **secret) -> RemoteExecRequest:
        if self.ticket_id is not None:
            secret = {"use_ccache": True, **secret}  # the engine revealed ccache_b64
        return RemoteExecRequest(
            method=self.method, host=self.host, username=self.username, domain=self.domain,
            local_auth=self.local_auth, command=self.command, shell=self.shell,
            nxc_exec_method=self.nxc_exec_method, dc_ip=self.dc_ip, hostname=self.hostname, **secret,
        )


def _auth_argv_impacket(req: RemoteExecRequest, *, mask: bool) -> list[str]:
    """The login's flags. A Kerberos login (an AES key or a ticket) adds what it needs in a runner
    that resolves no name: the KDC by address (-dc-ip) and the host by address (-target-ip) while
    the ticket names it (tools/tickets.py)."""
    if req.nt_hash is not None:
        return ["-hashes", _STARS if mask else req._hashes()]
    if req.aes_key is not None:
        return ["-aesKey", _STARS if mask else req.aes_key, "-k", "-no-pass", *_kerberos_addressing(req)]
    if req.use_ccache:
        return ["-k", "-no-pass", *_kerberos_addressing(req)]
    return []  # password rides inside the target string


def _kerberos_addressing(req: RemoteExecRequest) -> list[str]:
    return ["-target-ip", req.host, "-dc-ip", req.dc_ip or ""]


def _auth_argv_nxc(req: RemoteExecRequest, *, mask: bool) -> list[str]:
    if req.password is not None:
        return ["-p", _STARS if mask else req.password]
    if req.nt_hash is not None:
        return ["-H", _STARS if mask else req._hashes()]
    if req.aes_key is not None:
        return ["--aesKey", _STARS if mask else req.aes_key, "-k"]
    return ["--use-kcache"]  # use_ccache


def build_argv(req: RemoteExecRequest, *, mask: bool = False) -> list[str]:
    """The exact argument vector the runner execs (shell=False). mask=True stars the secret.

    For smbexec the command is delivered over STDIN (see stdin_payload), so it is NOT in argv.
    For the other impacket methods the command is a single positional element behind `--` (an
    option terminator, so a command starting with '-' cannot be read as a flag). For nxc it is the
    lone value of -x (cmd) / -X (powershell)."""
    if req.method in _NXC:
        argv = ["nxc", _NXC_PROTO[req.method], req.host, "-u", req.username]
        if req.local_auth:
            argv.append("--local-auth")
        elif req.domain is not None:
            argv += ["-d", req.domain]
        argv += _auth_argv_nxc(req, mask=mask)
        argv += (["-X"] if req.shell is Shell.powershell else ["-x"]) + [req.command]
        if req.nxc_exec_method is not None:
            argv += ["--exec-method", req.nxc_exec_method]
    else:
        target = req._impacket_target(mask=mask)
        argv = [IMPACKET_PY, f"{IMPACKET_BIN}/{req.method.value}.py", target]
        argv += _auth_argv_impacket(req, mask=mask)
        if req.shell is Shell.powershell and req.method in _IMPACKET_SHELLTYPE:
            argv += ["-shell-type", "powershell"]
        if req.method in _POSITIONAL:
            argv += ["--", req.command]
        # smbexec: no command argv; delivered via stdin_payload()

    # Structural-arg guard. Exempt the three un-split, separately-validated carriers: the login-
    # bearing impacket target, the raw username (nxc value of -u; may legitimately hold '$'), and
    # the command. Everything else must be plain structural text.
    exempt = {req.command, req.username, req._impacket_target(mask=True),
              req._impacket_target(mask=False), _STARS}
    if req.nt_hash is not None:
        exempt.add(req._hashes())
    if req.aes_key is not None:
        exempt.add(req.aes_key)
    if req.password is not None:
        exempt.add(req.password)
    for arg in argv:
        if arg in exempt:
            continue
        if not _SAFE_ARG.match(arg):
            raise ValueError(f"refusing unsafe argument: {arg!r}")
    return argv


def stdin_payload(req: RemoteExecRequest) -> str | None:
    """What to feed the process over stdin, or None. smbexec has no command positional (it is a
    semi-interactive shell), so the one command is sent as a single stdin line and the shell exits
    on EOF. The command stays one un-split value here too — never spliced into a shell string."""
    if req.method in _STDIN:
        return req.command + "\n"
    return None


def render_command(req: RemoteExecRequest) -> str:
    """Command line for the operator to run by hand, secret masked. For smbexec the command is not
    on the argv, so it is appended as an explicit stdin note."""
    line = " ".join(build_argv(req, mask=True))
    payload = stdin_payload(req)
    if payload is not None:
        line += f"   # <<< stdin: {req.command}"
    return line


# impacket's examples log through impacket.log -- on STDOUT, not stderr -- and mark every line:
# [*] info and debug, [-] error and critical, [!] warning (impacket/log.py). Observed from the
# installed atexec.py against a closed port: "[!] This will work ONLY on Windows >= Vista", then
# "[-] [Errno Connection error (127.0.0.1:445)] [Errno 111] Connection refused" -- all on stdout,
# exit code 0. A command's own output is what the scripts print() raw (atexec.py, psexec.py,
# smbexec.py, wmiexec.py, dcomexec.py).
_IMPACKET_STATUS = re.compile(r"^\s*\[(?P<mark>\*|!|-|\+)\]\s?")


def _errors_masked(errors: list[str], req: RemoteExecRequest) -> list[str]:
    """The tool's failure lines with the login starred out. nxc prints the login it was given back on
    a failed authentication -- "[-] CORP\\bob:bad STATUS_LOGON_FAILURE" -- so an error line can hold
    the secret, and it must not ride into a job's stderr as it is."""
    text = "\n".join(errors)
    for secret in (req.password, req.nt_hash, req.aes_key):
        if secret:
            text = text.replace(secret, _STARS)
    return text.split("\n") if errors else []  # "".split() would be ['']: one empty "error"


def parse_exec(text: str, req: RemoteExecRequest) -> dict:
    """Pull the remote command's stdout out of the tool's output, plus a coarse success signal.

    impacket: its log lines are told by their marker and kept out of the command's output; the [-]
    ones are the tool's errors and go to `errors`. Read as output (as they used to be), a login that
    was refused or a host that could not be reached came back as a command that ran -- and
    succeeded. nxc prefixes every line with `PROTO host port hostname`; the command's output is
    emitted through logger.highlight with no [*]/[+]/[-] marker, so the prefix is stripped and the
    unmarked lines kept. `pwned` is nxc's admin signal (the 'Pwn3d!' tag on the [+] auth line).
    succeeded is coarse: the command printed something and the tool reported no error."""
    text = _ANSI.sub("", text)
    pwned: bool | None = None
    auth_failed = False
    errors: list[str] = []

    if req.method in _NXC:
        pwned = False
        out_lines: list[str] = []
        in_output = False
        for raw in text.splitlines():
            m = _NXC_LINE.match(raw)
            if not m:
                # a continuation line of a multi-line highlight (no prefix) -> part of the output
                if in_output and raw.strip():
                    out_lines.append(raw)
                continue
            msg = m.group("msg")
            stripped = msg.lstrip()
            if stripped.startswith("[+]"):
                in_output = False
                if "Pwn3d!" in msg:
                    pwned = True
            elif stripped.startswith("[*]"):
                in_output = False
            elif stripped.startswith("[-]"):
                in_output = False
                auth_failed = True
                errors.append(stripped[3:].strip())
            else:  # highlight == command output
                in_output = True
                out_lines.append(msg)
        stdout = "\n".join(out_lines).strip("\n")
    else:
        lines = text.splitlines()
        if lines and lines[0].strip().startswith("Impacket v"):
            lines = lines[1:]
        output: list[str] = []
        for line in lines:
            status = _IMPACKET_STATUS.match(line)
            if status is None:
                output.append(line)
            elif status.group("mark") == "-":
                errors.append(_IMPACKET_STATUS.sub("", line).strip())
        stdout = "\n".join(output).strip("\n")
        auth_failed = bool(errors)

    succeeded = bool(stdout) and not auth_failed
    return {
        "method": req.method.value,
        "host": req.host,
        "shell": req.shell.value,
        "stdout": stdout,
        "pwned": pwned,
        "succeeded": succeeded,
        "errors": _errors_masked(errors, req)[:20],
    }
