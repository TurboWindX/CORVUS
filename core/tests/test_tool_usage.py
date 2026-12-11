"""No hallucinated tool usage, as a test.

`tool_usage.json` is what the binaries in the runner image accept, by asking them (scripts/
tool_usage.py, run in the image). This file checks the argument vectors the harness builds against
it. A flag that is misremembered, renamed or deprecated, an nxc module that a protocol does not
have, a module option spelled differently: each fails here, instead of in a job on an engagement
after the operator approved it.

The harness's side is read from the tools' source: the strings that sit in list and tuple literals
(the argv) and the first literal piece of each f-string (`KEY=` module options). Docstrings, regexes
and messages are not arguments and are not read.
"""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

import pytest

HERE = Path(__file__).parent
TOOLS = HERE.parent / "src" / "turboharness" / "tools"
DOCKERFILE = HERE.parent / "Dockerfile"
MANIFEST_FILE = HERE / "tool_usage.json"


def _manifest() -> dict:
    assert MANIFEST_FILE.is_file(), (
        "tests/tool_usage.json is missing: regenerate it inside the runner image -- "
        "see the docstring of scripts/tool_usage.py")
    return json.loads(MANIFEST_FILE.read_text(encoding="utf-8"))


# What each tool module starts, as the manifest names it. nxc is per protocol, certipy per
# subcommand, impacket examples by file name.
USES = {
    "dacl": ["nxc ldap", "dacledit.py", "owneredit.py", "changepasswd.py"],
    "delegation": ["findDelegation.py", "rbcd.py", "getST.py"],
    "addcomputer": ["addcomputer.py"],
    "certlogin": ["certipy auth"],
    "mssql": ["nxc mssql"],
    "adaccount": ["certipy account"],
    "kerbuser": ["nmap"],
    "dnsrecords": ["adidnsdump.py"],
    "gpoabuse": ["pygpoabuse"],
    "esc5": ["certipy ca", "certipy forge", "certipy req"],
    "gettgt": ["getTGT.py"],
    "nxc_reads": ["nxc ldap", "nxc smb"],
    "remote_exec": ["nxc smb", "nxc wmi", "nxc winrm", "psexec.py", "wmiexec.py", "atexec.py",
                    "smbexec.py", "dcomexec.py"],
    "shadowcred": ["nxc ldap", "certipy auth"],
    "certipy": ["certipy find", "certipy req", "certipy auth", "certipy account", "certipy ca",
                "certipy template"],
    "ldap_enum": ["nxc ldap"],
    "kerberoast": ["nxc ldap"],
    "netexec": ["nxc ldap", "nxc smb"],
    "spray": ["nxc smb", "nxc ldap", "nxc winrm", "nxc mssql"],
    "gpp": ["nxc smb"], "spider": ["nxc smb"], "dcsync": ["nxc smb"],
    "lsass": ["nxc smb"], "dpapi": ["nxc smb"], "nopac": ["nxc smb"], "zerologon": ["nxc smb"],
    "relay": ["nxc smb", "ntlmrelayx.py"],
    "ticketer": ["ticketer.py"], "trust_abuse": ["raiseChild.py"],
    "secretsdump": ["nxc smb", "secretsdump.py"],  # both routes the recipe lists
    "cracker": ["hashcat"],
    "resolver": ["nmap"],
    "fileread": ["smbclient.py"],
    "sharphound": ["bloodhound-ce-python"],
    # nmap's option summary; the network scan
    "nmap": ["nmap"],
    "logins": [],
}
LSASS_METHODS = ["lsassy", "nanodump", "procdump", "handlekatz"]
LDAP_ENUM_MODULES = ["laps", "get-desc-users", "maq", "groupmembership"]
# The nxc modules each tool runs with -M, as "<protocol>/<module>" in the manifest.
MODULES = {
    "lsass": [f"smb/{m}" for m in LSASS_METHODS],
    "gpp": ["smb/gpp_password", "smb/gpp_autologin"],
    "spider": ["smb/spider_plus"],
    "relay": ["smb/coerce_plus"],
    "nopac": ["smb/nopac"],
    "zerologon": ["smb/zerologon"],
    "ldap_enum": [f"ldap/{m}" for m in LDAP_ENUM_MODULES],
    "dacl": ["ldap/modify-group"],
    "nxc_reads": ["ldap/pre2k", "smb/webdav", "smb/timeroast", "smb/spooler", "smb/reg-winlogon",
                       "smb/test_connection"],
    "mssql": ["mssql/mssql_priv", "mssql/enable_cmdshell", "mssql/link_enable_cmdshell", "mssql/link_xpcmd",
              "mssql/mssql_coerce"],
    "shadowcred": ["ldap/shadow-creds"],
    "dpapi": ["smb/dpapi_hash"],
}


# Options a binary accepts but does not list in the help the manifest reads. Every exception is
# named here with the evidence for it; that is what keeps the check honest. Do not add to this to
# make a failure go away: an option that is not here and not in the help is a wrong option.
DOCUMENTED_ELSEWHERE = {
    "nmap": {
        "--stats-every": "Nmap Network Scanning, 'Timing and Performance'. nmap --help prints only a "
                         "short summary, which omits it. Verified on the installed nmap 7.95: "
                         "accepted, where a made-up option is refused ('nmap: unrecognized option').",
        "-p-": "the range form of -p: all 65535 ports. Omitted by the same summary; verified the same way.",
    },
}


def _argument_strings(module: str) -> list[str]:
    tree = ast.parse((TOOLS / f"{module}.py").read_text(encoding="utf-8"))
    out: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            continue
        for element in node.elts:
            if isinstance(element, ast.Constant) and isinstance(element.value, str):
                out.append(element.value)
            elif isinstance(element, ast.JoinedStr) and element.values:
                first = element.values[0]
                if isinstance(first, ast.Constant) and isinstance(first.value, str):
                    out.append(first.value)
    return out


def _flags(module: str) -> set[str]:
    return {s for s in _argument_strings(module)
            if s.startswith("-") and s not in ("-", "--") and not s.startswith("---")}


def _option_keys(module: str) -> set[str]:
    """The KEY= parts of the nxc module options a tool passes."""
    return {m.group(1) for m in (re.match(r"^([A-Z][A-Z0-9_]+)=", s) for s in _argument_strings(module)) if m}


def _allowed(manifest: dict, module: str) -> set[str]:
    allowed: set[str] = set()
    for command in USES[module]:
        entry = manifest["commands"][command]
        assert entry["ok"], f"the manifest could not read the help of {command}"
        allowed |= set(entry["flags"])
    return allowed


@pytest.mark.parametrize("module", sorted(USES))
def test_every_flag_the_harness_passes_is_one_the_tool_documents(module):
    """The heart of it: each tool's own help, read from the installed binary, lists every option
    the harness puts on its command line."""
    manifest = _manifest()
    used = _flags(module)
    allowed = _allowed(manifest, module) | set(DOCUMENTED_ELSEWHERE.get(module, {}))
    assert not used - allowed, (
        f"{module} passes {sorted(used - allowed)}, which the help of {USES[module]} does not list. "
        f"(Every tool's usage has to be read from the binary: scripts/tool_usage.py, and the "
        f"docstrings of the tool modules for what was read where.)")


@pytest.mark.parametrize("module", sorted(MODULES))
def test_every_nxc_module_and_option_the_harness_uses_exists(module):
    manifest = _manifest()
    for name in MODULES[module]:
        record = manifest["module_options"][name]
        assert record["present"], f"{module} runs nxc module {name}, which this nxc does not have"
        assert record["ok"], f"the manifest could not read the options of {name}"
    keys = _option_keys(module)
    # A tool may run several modules and pass an option to only some of them (lsass pins
    # handlekatz's directories and not lsassy's), so each option has to be one SOME module takes.
    taken: set[str] = set()
    for name in MODULES[module]:
        taken |= set(manifest["module_options"][name]["keys"])
    assert not keys - taken, (
        f"{module} passes module option(s) {sorted(keys - taken)} that none of its nxc modules take "
        f"({', '.join(MODULES[module])})")


def test_the_manifest_was_taken_from_the_versions_the_image_pins():
    """A version bumped in the Dockerfile without regenerating the manifest is an unverified tool."""
    manifest = _manifest()
    pins = dict(re.findall(r"==([A-Za-z0-9._-]+)==([\w.]+)", DOCKERFILE.read_text(encoding="utf-8")))
    for package, version in pins.items():
        assert manifest["versions"].get(package) == version, (
            f"{package} is pinned at {version} in core/Dockerfile, but the manifest was taken from "
            f"{manifest['versions'].get(package)}: regenerate tests/tool_usage.json in the new image")


# Tool modules that are written but not wired yet: a second agent builds them in new files and
# hands the wiring over (who may edit which file is in TASKS_FOR_NEON.md). Each one is checked the
# moment it lands in USES; until then this says it is known, and the handoff has to name it.
PENDING_WIRING = {}   # nxc_reads is wired now: remove a module from here when you wire it
HANDOFF = TOOLS.parent.parent.parent.parent / "NEON_NOTES" / "HANDOFF.md"


def test_every_tool_module_is_accounted_for():
    """A new tool module that nobody added to USES would not be checked at all."""
    unchecked = sorted(p.stem for p in TOOLS.glob("*.py")
                       if p.stem not in USES and p.stem not in ("__init__", "relay", "tickets", "ticketlogin"))  # tickets, ticketlogin: no command of their own
    unchecked = [name for name in unchecked if name not in PENDING_WIRING]
    assert not unchecked, f"tool modules with no usage check: {unchecked}"
    stale = [name for name in PENDING_WIRING if name in USES or not (TOOLS / f"{name}.py").is_file()]
    assert not stale, f"entries to remove from PENDING_WIRING: {stale}"


def test_a_pending_module_is_named_in_the_handoff_that_will_wire_it():
    """The allowance is only honest while the handoff that says how to wire the module exists and
    names it."""
    for name, where in PENDING_WIRING.items():
        note = HANDOFF.read_text(encoding="utf-8", errors="replace")
        assert name in note, f"{name} is unwired and {where} does not mention it"
