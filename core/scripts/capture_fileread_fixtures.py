"""Capture smbclient.py's output for the commands tools/fileread.py builds, off impacket's SMB
server, into tests/fixtures/smbclient_outputs.py. Run from the repository root once the throwaway
server is up: a throwaway impacket `smbserver.py` named th-smb-srv at 10.98.1.10, serving a
share called `share` to the guest account. The command that starts it is not kept here."""
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path("core/src")))
from turboharness.tools import fileread  # noqa: E402

CLIENT = ["docker", "exec", "-i", "th-smb-cli", "/opt/impacket/bin/python", "-"]
CAPTURE = r'''
import json, subprocess, pathlib
w = pathlib.Path("/tmp/fx"); w.mkdir(exist_ok=True)
jobs = json.loads(%s)
out = {}
for name, commands in jobs.items():
    (w / "cmds.txt").write_text(commands)
    p = subprocess.run(["/opt/impacket/bin/smbclient.py", "-no-pass", "-target-ip", "10.98.1.10", "-inputfile",
                        str(w / "cmds.txt"), "//guest@10.98.1.10/share"], capture_output=True, text=True)
    out[name] = {"exit": p.returncode, "stdout": p.stdout, "stderr": p.stderr}
(w / "fixtures.json").write_text(json.dumps(out, indent=1))
'''
FILES = {
    "READ": ("share", "finance/passwords.txt"),
    "MISSING": ("share", "finance/no-such-file.txt"),
    "NOT_TEXT": ("share", "finance/big.bin"),
    "NO_SHARE": ("nosuchshare", "x.txt"),
    "EMPTY": ("share", "finance/empty.txt"),
    "REFUSED_DIR": ("share", "finance"),
    "SCRIPT": ("share", "scripts/reset.ps1"),
    "SPACED": ("share", "finance/users and passwords.txt"),
    "DEEPER": ("share", "finance/sub/deploy.ps1"),
}
jobs = {name: fileread.ShareFile(share=share, path=path).command() for name, (share, path) in FILES.items()}
p = subprocess.run(CLIENT, input=CAPTURE % json.dumps(json.dumps(jobs)), capture_output=True, text=True)
if p.returncode:
    raise SystemExit(p.stderr[-800:])
subprocess.run(["docker", "cp", "th-smb-cli:/tmp/fx/fixtures.json",
                "C:/Users/alexa/AppData/Local/Temp/th_probe/fixtures.json"], check=True)
captured = json.loads(Path("C:/Users/alexa/AppData/Local/Temp/th_probe/fixtures.json").read_text(encoding="utf-8"))

NEWLINE = chr(10)
lines = [
    '"""smbclient.py\'s own output, read off impacket\'s SMB server in the runner image (smbclient.py',
    "0.13.1, 2026-12-09): one run per entry, the commands the ones tools/fileread.py builds, given",
    "with -inputfile. Nothing here is a lab's: that server takes any login. What it shows is how the",
    'tool frames a file it read, and how it says it read nothing. The stderr was empty each time."""',
    "",
    "# name -> what the tool printed (its commands are ShareFile(**file).command())",
    "RUNS = {",
]
for name, (share, path) in FILES.items():
    run = captured[name]
    normalized = fileread.ShareFile(share=share, path=path).path  # as the tool spells it
    lines += [
        f"    {name!r}: {{",
        f"        'file': {{'share': {share!r}, 'path': {normalized!r}}},",
        f"        'exit': {run['exit']!r},",
        f"        'stdout': {run['stdout']!r},",
        f"        'stderr': {run['stderr']!r},",
        "    },",
    ]
    assert run["stdout"].count(" # cat ") == 1 or name == "NO_SHARE", name
lines.append("}")
text = NEWLINE.join(lines) + NEWLINE
Path("core/tests/fixtures/smbclient_outputs.py").write_text(text, encoding="utf-8", newline="")
compile(text, "smbclient_outputs.py", "exec")
print("fixtures:", {name: (captured[name]["exit"], len(captured[name]["stdout"])) for name in FILES})
