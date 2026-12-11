"""Typed wrapper around NetExec's spider_plus: a Snaffler-style SMB share crawl.

spider_plus lists files recursively across every readable share on a host and writes a JSON
metadata index (share -> path -> size/timestamps). Run READ-ONLY (no file is downloaded), it
surfaces WHERE interesting files live without touching their contents (MITRE ATT&CK T1135 network
share discovery, in service of T1552 credentials in files). This module adds the Snaffler part:
it classifies each listed path by name/extension into a severity, so the operator sees the
keystores, private keys, unattend.xml and config files worth pulling by hand.

Read-only on the directory and nothing downloaded, so this is auth_traverse, not intrusive. The
output is METADATA only -- file paths, sizes, a severity label -- never file contents, so there
is no secret here: the findings are safe to record on the plan, like certipy's. The login used to
read the shares is a depot credential, revealed at run time and masked in every logged command.

IMPORTANT (download switch): spider_plus turns downloads on if ANY module option key contains the
substring "DOWNLOAD" (the value is ignored). So to stay read-only this wrapper passes NO such
option -- only OUTPUT_FOLDER. build_argv refuses to emit any key containing "DOWNLOAD" as a guard.
"""

from __future__ import annotations

import ipaddress
import re
from enum import Enum

from pydantic import BaseModel, ConfigDict, field_validator, model_validator
from .logins import sam

from ..policy.scope import ActionClass

# Reading share listings is an authenticated read; nothing is downloaded or changed.
ACTION_CLASS = ActionClass.auth_traverse

MAX_FINDINGS = 5000
_SAFE_ARG = re.compile(r"^[A-Za-z0-9_.,:/@=-]+$")  # structural args only, never the secret
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_FQDN = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$"
)
_USERNAME = re.compile(r"^[^@\s\\/:*?\"<>|\x00-\x1f]{1,256}(@[A-Za-z0-9_.-]{1,253})?$")
_LOOT_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_BLANK_LM = "aad3b435b51404eeaad3b435b51404ee"


class Severity(str, Enum):
    high = "high"
    medium = "medium"


# Snaffler-style classification. Ordered: the first rule that matches a path (lowercased, by its
# basename for name rules and its extension for ext rules) wins. HIGH = a file that commonly IS or
# holds a credential/key; MEDIUM = a file that commonly CONTAINS one. Deliberately conservative so
# the list stays signal, not noise; it is data, extend it by editing these tuples.
_HIGH_EXTS = {
    "kdbx", "kdb", "psafe3", "key", "pem", "pfx", "p12", "ppk", "rdp", "ovpn", "kirbi",
    "ccache", "jks", "keystore", "bek",
}
_HIGH_NAMES = (
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "ntds.dit", "unattend.xml", "autounattend.xml",
    "sysprep.xml", "sysprep.inf", "vnc.ini", "web.config", ".git-credentials", "credentials.xml",
    "shadow", "sam", "security", "system", ".npmrc", "passwd", "autologin",
)
_HIGH_KEYWORDS = ("password", "passwd", "pwd", "secret", "credential", "apikey", "api_key", "connectionstring")
_MED_EXTS = {
    "config", "conf", "cnf", "ini", "ps1", "psd1", "psm1", "bat", "cmd", "vbs", "vbe", "sh",
    "sql", "bak", "old", "backup", "env", "yml", "yaml", "xml", "json", "cfg", "properties", "kee",
}
_MED_KEYWORDS = ("docker-compose", "settings", "backup", "install", "deploy")


def classify(path: str) -> tuple[Severity, str] | None:
    """Classify one share-relative path by name/extension. Returns (severity, label) or None for
    a file that is not interesting. Basename and extension are matched case-insensitively."""
    base = re.split(r"[\\/]", path.strip().lower())[-1]
    ext = base.rsplit(".", 1)[-1] if "." in base else ""
    for name in _HIGH_NAMES:
        if base == name or base.endswith("/" + name):
            return Severity.high, f"name:{name}"
    if ext in _HIGH_EXTS:
        return Severity.high, f"ext:{ext}"
    for kw in _HIGH_KEYWORDS:
        if kw in base:
            return Severity.high, f"keyword:{kw}"
    if ext in _MED_EXTS:
        return Severity.medium, f"ext:{ext}"
    for kw in _MED_KEYWORDS:
        if kw in base:
            return Severity.medium, f"keyword:{kw}"
    return None


class SpiderRequest(BaseModel):
    """A runnable share crawl: the host to read, the authenticating login, and one secret."""

    model_config = ConfigDict(extra="forbid")

    domain: str
    username: str
    target: str  # the host whose shares are crawled; the plan's policy target (an IP)
    # exactly one secret
    password: str | None = None
    nt_hash: str | None = None
    lm_hash: str | None = None
    aes_key: str | None = None

    @field_validator("domain")
    @classmethod
    def _domain(cls, value: str) -> str:
        value = value.strip().rstrip(".").lower()
        if not _FQDN.match(value) or "." not in value:
            raise ValueError("domain must be a fully qualified AD domain, e.g. corp.example")
        return value

    @field_validator("username")
    @classmethod
    def _username(cls, value: str) -> str:
        value = value.strip()
        if not _USERNAME.match(value):
            raise ValueError("username: sAMAccountName or user@domain, no spaces or control characters")
        return value

    @field_validator("target")
    @classmethod
    def _target(cls, value: str) -> str:
        value = value.strip()
        try:
            ipaddress.ip_address(value)
        except ValueError:
            raise ValueError("target must be an IP address so egress can be checked")
        return value

    @field_validator("password")
    @classmethod
    def _password(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if _CONTROL.search(value) or not value:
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

    @model_validator(mode="after")
    def _one_secret(self) -> SpiderRequest:
        if sum([self.password is not None, self.nt_hash is not None, self.aes_key is not None]) != 1:
            raise ValueError("give exactly one of: password, nt_hash, aes_key")
        if self.lm_hash is not None and self.nt_hash is None:
            raise ValueError("lm_hash only pairs with nt_hash")
        return self

    def action_class(self) -> ActionClass:
        return ACTION_CLASS

    def _hashes(self) -> str:
        return f"{self.lm_hash or _BLANK_LM}:{self.nt_hash}"


class SpiderSpec(BaseModel):
    """The persistable part: everything but the secret. The plan stores this and names a depot
    item (credential_id); the engine reveals the secret at run time and calls to_request()."""

    model_config = ConfigDict(extra="forbid")

    domain: str
    username: str
    target: str
    credential_id: str

    _domain = field_validator("domain")(SpiderRequest._domain.__func__)
    _username = field_validator("username")(SpiderRequest._username.__func__)
    _target = field_validator("target")(SpiderRequest._target.__func__)

    @field_validator("credential_id")
    @classmethod
    def _credential(cls, value: str) -> str:
        value = value.strip()
        if not _LOOT_ID.match(value):
            raise ValueError("credential_id must be a depot loot id")
        return value

    def action_class(self) -> ActionClass:
        return ACTION_CLASS

    def to_request(self, **secret) -> SpiderRequest:
        return SpiderRequest(
            domain=self.domain, username=self.username, target=self.target, **secret,
        )


def build_argv(req: SpiderRequest, *, output_folder: str, mask: bool = False) -> list[str]:
    """The exact argument vector for a read-only spider_plus run. mask=True stars the secret.

    output_folder: where spider_plus writes <host>.json (the runner reads it back). Read-only is
    enforced by passing ONLY OUTPUT_FOLDER: spider_plus downloads if any option key contains
    'DOWNLOAD', so this refuses to emit such a key."""
    stars = "********"
    argv = ["nxc", "smb", req.target, "-u", sam(req.username), "-d", req.domain]
    if req.password is not None:
        argv += ["-p", stars if mask else req.password]
    elif req.nt_hash is not None:
        argv += ["-H", stars if mask else req._hashes()]
    else:  # aes_key
        argv += ["--aesKey", stars if mask else req.aes_key]
    option = f"OUTPUT_FOLDER={output_folder}"
    if "DOWNLOAD" in option.upper():
        raise ValueError("refusing a spider option that would enable downloads")
    argv += ["-M", "spider_plus", "-o", option]

    secret_values = {req.password, req.aes_key, req._hashes() if req.nt_hash else None, stars, option}
    for arg in argv:
        if arg in secret_values:  # secret and the runner-written OUTPUT_FOLDER option are exempt
            continue
        if not _SAFE_ARG.match(arg):
            raise ValueError(f"refusing unsafe argument: {arg!r}")
    return argv


def render_command(req: SpiderRequest) -> str:
    """Command line for the operator, with the secret masked and a placeholder output folder."""
    return " ".join(build_argv(req, output_folder="<out>", mask=True))


def _clean(text: str) -> str:
    """A share/path string safe to record: control characters stripped, length bounded."""
    return _CONTROL.sub("", str(text))[:400]


def parse_spider(index: dict, *, host: str = "") -> list[dict]:
    """Turn a spider_plus JSON index ({share: {relpath: {size,...}}}) into interesting-file
    findings. Only classified (high/medium) files are returned; each carries the share, cleaned
    path, size string, severity and label. Paths are sanitised because they reach the plan and
    the evidence log; nothing here is a file's contents."""
    out: list[dict] = []
    if not isinstance(index, dict):
        return out
    for share, files in index.items():
        if not isinstance(files, dict):
            continue
        for path, meta in files.items():
            verdict = classify(str(path))
            if verdict is None:
                continue
            severity, label = verdict
            size = ""
            if isinstance(meta, dict):
                size = _clean(meta.get("size", ""))
            out.append({
                "host": _clean(host), "share": _clean(share), "path": _clean(path),
                "size": size, "severity": severity.value, "label": label,
            })
            if len(out) >= MAX_FINDINGS:
                return _sorted(out)
    return _sorted(out)


def _sorted(findings: list[dict]) -> list[dict]:
    order = {Severity.high.value: 0, Severity.medium.value: 1}
    return sorted(findings, key=lambda f: (order.get(f["severity"], 9), f["share"], f["path"]))
