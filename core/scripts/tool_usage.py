"""Generate the tool usage manifest: what the binaries in the runner image actually accept.

Run inside the runner image; it prints JSON and nothing else:

    docker run --rm --entrypoint python turboharness-runner \
        -v <repo>:/repo:ro /repo/core/scripts/tool_usage.py > core/tests/tool_usage.json

For every command the harness can start it records, by asking the binary itself:
  * the options its help text lists (nxc per protocol, certipy per subcommand, each impacket
    example, ntlmrelayx, the SharpHound collector);
  * for nxc, the modules each protocol has, and the options each module the harness uses takes.

tests/test_tool_usage.py checks the harness's argument vectors against this file, so a flag that is
misremembered, deprecated or renamed fails a test instead of a job on an engagement. Regenerate it
whenever the image is rebuilt (the versions it was taken from are recorded in it). Nothing here
runs a tool against anything: `--help`, `-L` and `--options` only.
"""

from __future__ import annotations

import importlib.metadata
import json
import re
import subprocess
import sys
from pathlib import Path

TIMEOUT = 60
NXC_PROTOCOLS = ["smb", "ldap", "wmi", "winrm", "mssql"]
# The nxc modules the harness invokes, by protocol (tools/*.py: `"-M", "<name>"`).
NXC_MODULES = {
    "smb": ["lsassy", "nanodump", "procdump", "handlekatz", "gpp_password", "gpp_autologin",
            "spider_plus", "coerce_plus", "nopac", "zerologon", "dpapi_hash", "webdav", "timeroast", "spooler", "reg-winlogon", "test_connection"],
    "ldap": ["laps", "get-desc-users", "maq", "groupmembership", "modify-group", "shadow-creds", "pre2k"],
    "mssql": ["enum_logins", "enum_links", "mssql_priv", "enable_cmdshell", "link_enable_cmdshell",
              "link_xpcmd", "mssql_coerce"],
}
# dpapi_hash is an SMB module (the harness runs `nxc smb -M dpapi_hash`). The first version of this
# table guessed LDAP, and the manifest said so: that is the point of taking it from the binary.
CERTIPY_SUBCOMMANDS = ["find", "req", "auth", "account", "ca", "template", "forge"]
# What the harness starts. The exit status reflects these only: of the seventy impacket examples,
# a few nobody uses do not answer --help (kintercept.py, ping.py, sniff.py, ...), and they are
# recorded as unreadable without failing the run.
REQUIRED = ["nmap", "hashcat", "bloodhound-ce-python", "ntlmrelayx.py", "krbrelayx.py", "mitm6", "ticketer.py", "raiseChild.py",
            "findDelegation.py", "rbcd.py", "getST.py", "getTGT.py", "dacledit.py", "owneredit.py",
            "changepasswd.py", "psexec.py", "wmiexec.py", "atexec.py", "smbexec.py", "dcomexec.py",
            "Responder.py", "shareclass.py", "pullfile.py"]
# argparse renders an option as "-x" or "--long", in the usage line and in the option list.
OPTION = re.compile(r"(?<![\w-])(--?[A-Za-z][\w-]*)(?![\w-])")
# `nxc <proto> -L` prints each module as "[*] name   description" under category headings
# ("ENUMERATION", ...), which are on lines of their own and do not match.
MODULE_LINE = re.compile(r"^\[\*\]\s+([\w.-]+)\s{2,}")
# The commit Snaffler's vendored rule set was copied at (core/src/turboharness/rules/snaffler/NOTICE.md
# names it), read by the manifest so that a bump of the rules without a new manifest is seen.
NOTICE_COMMIT = re.compile(r"commit\s+`([0-9a-f]{40})`")
RULES_NOTICE = "/app/src/turboharness/rules/snaffler/NOTICE.md"
NOTICE_COMMIT_SCRIPT = ("import pathlib, re, sys; "
                         "print(re.search(sys.argv[1], pathlib.Path(sys.argv[2]).read_text()).group(1))")


def run(argv: list[str]) -> tuple[int, str]:
    try:
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              errors="replace", timeout=TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, f"{type(exc).__name__}: {exc}"
    return done.returncode, done.stdout + done.stderr


def options_of(text: str) -> list[str]:
    return sorted(set(OPTION.findall(text)))


def versions() -> dict[str, str]:
    found = {}
    for python, names in (("/opt/nxc/bin/python", ["netexec"]), ("/opt/impacket/bin/python", ["impacket"]),
                          ("/opt/certipy/bin/python", ["certipy-ad"]), ("/opt/bloodhound/bin/python", ["bloodhound-ce"]),
                          (sys.executable, ["impacket"])):
        code, out = run([python, "-c",
                         "import importlib.metadata as m, json; "
                         "print(json.dumps({n: m.version(n) for n in " + json.dumps(names) + "}))"])
        if code == 0:
            try:
                found.update(json.loads(out.strip().splitlines()[-1]))
            except ValueError:
                pass
    found["nxc"] = next(iter(run(["nxc", "--version"])[1].split()), "") or "unknown"
    found["hashcat"] = run(["hashcat", "--version"])[1].strip() or "unknown"
    return found


def nxc() -> tuple[dict, dict]:
    commands, module_options = {}, {}
    for proto in NXC_PROTOCOLS:
        code, text = run(["nxc", proto, "--help"])
        commands[f"nxc {proto}"] = {"flags": options_of(text) if code == 0 else [], "ok": code == 0}
        code, listing = run(["nxc", proto, "-L"])
        modules = sorted({m.group(1) for m in map(MODULE_LINE.match, listing.splitlines()) if m})
        commands[f"nxc {proto}"]["modules"] = modules
        for module in NXC_MODULES.get(proto, []):
            code, shown = run(["nxc", proto, "-M", module, "--options"])
            keys = sorted(set(re.findall(r"^(?P<key>[A-Z][A-Z0-9_]+)\s{2,}", shown, flags=re.M)))
            module_options[f"{proto}/{module}"] = {"keys": keys, "present": module in modules,
                                                   "ok": code == 0}
    return commands, module_options


def main() -> int:
    commands, module_options = nxc()
    for sub in CERTIPY_SUBCOMMANDS:
        code, text = run(["certipy", sub, "--help"])
        commands[f"certipy {sub}"] = {"flags": options_of(text) if code == 0 else [], "ok": code == 0}
    # third-party tools the harness runs, each at one commit (core/Dockerfile says which)
    for name, path in (("adidnsdump.py", "/usr/local/bin/adidnsdump.py"), ("pygpoabuse", "/usr/local/bin/pygpoabuse")):
        code, text = run([path, "--help"])
        commands[name] = {"flags": options_of(text) if code == 0 else [], "ok": code == 0}
    for script in sorted(Path("/opt/impacket/bin").glob("*.py")):
        if script.name == "ntlmrelayx.py":
            continue
        code, text = run(["/opt/impacket/bin/python", str(script), "--help"])
        commands[script.name] = {"flags": options_of(text) if code == 0 else [], "ok": code == 0}
    for name, argv in (("ntlmrelayx.py", ["/opt/impacket/bin/python", "/opt/impacket/bin/ntlmrelayx.py", "--help"]),
                       ("bloodhound-ce-python", ["/opt/bloodhound/bin/bloodhound-ce-python", "--help"]),
                       ("nmap", ["nmap", "--help"]), ("hashcat", ["hashcat", "--help"]),
                       # Responder: optparse answers --help and exits before it reads its configuration
                       # or touches its directory, so asking it here writes nothing under /opt/responder
                       ("Responder.py", ["/opt/responder-venv/bin/python", "/opt/responder/Responder.py", "--help"]),
                       # CORVUS's own share classifier, what the snaffle plan runs: argparse, impacket's
                       # python, the package's source where the runner stage keeps it
                       ("shareclass.py", ["/opt/impacket/bin/python", "/app/src/turboharness/shareclass.py", "--help"]),
                       # and CORVUS's own pull of named files off a share, what the pullfile plan runs
                       ("pullfile.py", ["/opt/impacket/bin/python", "/app/src/turboharness/pullfile.py", "--help"]),
                       # krbrelayx in export mode, what the relay:krbrelayx listener runs
                       ("krbrelayx.py", ["/opt/impacket/bin/python", "/opt/krbrelayx/krbrelayx.py", "--help"]),
                       # krbrelayx's SPN and AD-DNS writers, the delegation addspn/dnstool operations
                       ("addspn.py", ["/opt/impacket/bin/python", "/opt/krbrelayx/addspn.py", "--help"]),
                       ("dnstool.py", ["/opt/impacket/bin/python", "/opt/krbrelayx/dnstool.py", "--help"]),
                       # mitm6 in its own venv, what the relay:mitm6 poisoner runs
                       ("mitm6", ["mitm6", "--help"])):
        # hashcat ends its --help with the status -1, like everything it does; the help is on the
        # standard output either way.
        code, text = run(argv)
        read = code == 0 or (name == "hashcat" and "--hash-type" in text)
        commands[name] = {"flags": options_of(text) if read else [], "ok": read}
    found = versions()
    # Responder's own version string (settings.__version__, "Responder x.y.z.w"), read as text
    code, out = run(["/opt/responder-venv/bin/python", "-c",
                     "import re, pathlib; print(re.search(r\"__version__ = 'Responder ([^']+)'\", "
                     "pathlib.Path('/opt/responder/settings.py').read_text()).group(1))"])
    found["responder"] = out.strip().splitlines()[-1] if code == 0 else "unreadable"
    # the commit of Snaffler's rule set the share classifier reads, from the NOTICE beside the rules
    code, out = run(["python", "-c", NOTICE_COMMIT_SCRIPT, NOTICE_COMMIT.pattern, RULES_NOTICE])
    found["snaffler-rules"] = out.strip().splitlines()[-1][:7] if code == 0 else "unreadable"
    manifest = {"versions": found, "commands": commands, "module_options": module_options}
    print(json.dumps(manifest, indent=1, sort_keys=True))
    unreadable = [c for c in REQUIRED if not commands.get(c, {}).get("ok")]
    unreadable += [f"{proto}: {m}" for proto in NXC_PROTOCOLS if not commands[f"nxc {proto}"]["ok"]]
    if found["snaffler-rules"] == "unreadable":
        unreadable.append("snaffler-rules: the NOTICE beside the vendored rule set could not be read")
    if unreadable:
        print("could not read: " + ", ".join(unreadable), file=sys.stderr)
    return 1 if unreadable else 0


if __name__ == "__main__":
    sys.exit(main())
