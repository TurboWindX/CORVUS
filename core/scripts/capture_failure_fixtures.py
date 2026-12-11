"""Capture real tool output when pointed at closed ports on 127.0.0.1 inside `turboharness-runner`.

Nothing leaves the container: every target is `127.0.0.1` (loopback, where nothing listens), and
every credential is an obviously fake test string. Every command line is built by calling the
harness's own `tools/*` request models and `build_argv` functions (never hand-typed).

Run from the repository root:
    core/.venv/Scripts/python.exe core/scripts/capture_failure_fixtures.py

Writes one small JSON fixture per command into `core/tests/fixtures/failures/<name>.json`, read by
`core/tests/test_failure_fixtures.py`.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "core" / "src"))

from turboharness.tools import (  # noqa: E402
    addcomputer,
    certipy,
    dacl,
    delegation,
    fileread,
    gettgt,
    ldap_enum,
    lsass,
    mssql,
    nopac,
    nxc_reads,
    remote_exec,
    secretsdump,
    sharphound,
    zerologon,
)

FAKE_USER = "testuser"
FAKE_PASS = "FakePass-000!"
FAKE_DOMAIN = "corp.example"
LOOPBACK = "127.0.0.1"
OUT_DIR = ROOT / "core" / "tests" / "fixtures" / "failures"


def _cases() -> list[dict]:
    """Build each test command from the harness's own request models and argv builders."""
    cases: list[dict] = []

    def add(name: str, family: str, argv: list[str], masked: str, *, input_file_text: str | None = None):
        cases.append({
            "name": name,
            "family": family,
            "argv": argv,
            "masked_command": masked,
            "input_file_text": input_file_text,
        })

    # --- NetExec SMB (exits 0 with setup lines only on a closed port) ---
    r_lsass = lsass.LsassRequest(host=LOOPBACK, username=FAKE_USER, domain=FAKE_DOMAIN, password=FAKE_PASS)
    add("lsass_closed", "nxc", lsass.build_argv(r_lsass, workdir="/tmp/ws"), lsass.render_command(r_lsass))

    r_sd_nxc = secretsdump.SecretsDumpRequest(
        host=LOOPBACK, username=FAKE_USER, domain=FAKE_DOMAIN, password=FAKE_PASS, backend="nxc",
    )
    add("secretsdump_nxc_closed", "nxc", secretsdump.build_argv(r_sd_nxc), secretsdump.render_command(r_sd_nxc))

    r_nopac = nopac.NopacRequest(dc_ip=LOOPBACK, domain=FAKE_DOMAIN, username=FAKE_USER, password=FAKE_PASS)
    add("nopac_closed", "nxc", nopac.build_argv(r_nopac), nopac.render_command(r_nopac))

    r_zero = zerologon.ZerologonRequest(host=LOOPBACK)
    add("zerologon_closed", "nxc", zerologon.build_argv(r_zero), zerologon.render_command(r_zero))

    r_webdav = nxc_reads.NxcReadRequest(
        host=LOOPBACK, module="webdav", domain=FAKE_DOMAIN, username=FAKE_USER, password=FAKE_PASS,
    )
    add("nxc_reads_webdav_closed", "nxc", nxc_reads.build_argv(r_webdav), nxc_reads.render_command(r_webdav))

    # --- NetExec LDAP ---
    r_maq = ldap_enum.LdapEnumRequest(
        dc_ip=LOOPBACK, domain=FAKE_DOMAIN, username=FAKE_USER, password=FAKE_PASS, module="maq", timeout=5,
    )
    add("ldap_enum_maq_closed", "nxc", ldap_enum.build_argv(r_maq), ldap_enum.render_command(r_maq))

    r_pre2k = nxc_reads.NxcReadRequest(
        host=LOOPBACK, module="pre2k", domain=FAKE_DOMAIN, username=FAKE_USER, password=FAKE_PASS,
    )
    add("nxc_reads_pre2k_closed", "nxc", nxc_reads.build_argv(r_pre2k), nxc_reads.render_command(r_pre2k))

    # --- NetExec MSSQL ---
    r_mssql = mssql.MssqlRequest(
        operation="logins", host=LOOPBACK, domain=FAKE_DOMAIN, username=FAKE_USER, password=FAKE_PASS,
    )
    add("mssql_logins_closed", "nxc", mssql.build_argv(r_mssql), mssql.render_command(r_mssql))

    # --- Impacket ---
    r_sd_imp = secretsdump.SecretsDumpRequest(
        host=LOOPBACK, username=FAKE_USER, domain=FAKE_DOMAIN, password=FAKE_PASS, backend="impacket",
    )
    add("secretsdump_impacket_closed", "impacket", secretsdump.build_argv(r_sd_imp), secretsdump.render_command(r_sd_imp))

    r_ac = addcomputer.AddComputerRequest(
        operation="add", dc_ip=LOOPBACK, domain=FAKE_DOMAIN, username=FAKE_USER, password=FAKE_PASS,
        computer_name="TESTPC01$",
    )
    add(
        "addcomputer_closed", "impacket",
        [addcomputer.BINARY, *addcomputer.build_argv(r_ac)],
        addcomputer.render_command(r_ac),
    )

    r_del = delegation.DelegationRequest(
        operation="enum", dc_ip=LOOPBACK, domain=FAKE_DOMAIN, username=FAKE_USER, password=FAKE_PASS,
    )
    add(
        "delegation_enum_closed", "impacket",
        [delegation.BINARY[r_del.operation], *delegation.build_argv(r_del)],
        delegation.render_command(r_del),
    )

    r_dacl = dacl.DaclRequest(
        operation="grant_rights", dc_ip=LOOPBACK, domain=FAKE_DOMAIN, username=FAKE_USER, password=FAKE_PASS,
        target="victim01", principal=FAKE_USER, right="FullControl",
    )
    add("dacl_grant_closed", "impacket", dacl.build_setup_argv(r_dacl), dacl.render_command(r_dacl))

    r_exec = remote_exec.RemoteExecRequest(
        method="wmiexec", host=LOOPBACK, domain=FAKE_DOMAIN, username=FAKE_USER, password=FAKE_PASS,
        command="whoami",
    )
    add("remote_exec_wmiexec_closed", "impacket", remote_exec.build_argv(r_exec), remote_exec.render_command(r_exec))

    r_tgt = gettgt.GetTgtRequest(
        dc_ip=LOOPBACK, domain=FAKE_DOMAIN, username=FAKE_USER, password=FAKE_PASS,
    )
    add(
        "gettgt_closed", "impacket",
        [gettgt.BINARY, *gettgt.build_argv(r_tgt)],
        gettgt.render_command(r_tgt),
    )

    r_fr = fileread.FileReadRequest(
        host=LOOPBACK, domain=FAKE_DOMAIN, username=FAKE_USER, password=FAKE_PASS,
        files=[fileread.ShareFile(share="SYSVOL", path="test.txt")],
    )
    add(
        "fileread_smbclient_closed", "impacket",
        fileread.build_argv(r_fr, r_fr.files[0], commands_path="cmds.txt"),
        fileread.render_command(r_fr),
        input_file_text=r_fr.files[0].command(),
    )

    # --- Certipy ---
    r_cp = certipy.CertipyFindRequest(
        dc_ip=LOOPBACK, domain=FAKE_DOMAIN, username=FAKE_USER, password=FAKE_PASS, timeout=5,
    )
    add("certipy_find_closed", "certipy", certipy.build_argv(r_cp), certipy.render_command(r_cp))

    # --- BloodHound CE collector ---
    r_sh = sharphound.SharphoundRequest(
        domain=FAKE_DOMAIN, username=FAKE_USER, password=FAKE_PASS,
        nameserver=LOOPBACK, domain_controller="dc01.corp.example",
    )
    add("sharphound_closed", "sharphound", sharphound.build_argv(r_sh), sharphound.render_command(r_sh))

    return cases


CONTAINER_DRIVER = r'''
import concurrent.futures, json, os, pathlib, shutil, subprocess, sys, tempfile

cases = json.loads(sys.stdin.read())


def run_one(case):
    ws = pathlib.Path(tempfile.mkdtemp(prefix="th-failfx-"))
    try:
        # Mirror core/src/turboharness/runner.py:tool_env(workdir)
        home = ws / "home"
        tmp = ws / "tmp"
        nxc_dir = ws / "nxc"
        for sub in (home, tmp, nxc_dir):
            sub.mkdir(mode=0o700, parents=True, exist_ok=True)
        env = {
            "PATH": os.environ.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
            "HOME": str(home),
            "TMPDIR": str(tmp),
            "NXC_PATH": str(nxc_dir),
            "LANG": "C.UTF-8",
            "TERM": "dumb",
            "NO_COLOR": "1",
            "PYTHONUNBUFFERED": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        argv = [str(ws) if a == "/tmp/ws" else a for a in case["argv"]]
        if case.get("input_file_text") is not None:
            (ws / "cmds.txt").write_text(case["input_file_text"], encoding="utf-8")
        try:
            proc = subprocess.run(
                argv, cwd=str(ws), env=env, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, errors="replace", timeout=120,
            )
            exit_code, stdout, stderr, timed_out = proc.returncode, proc.stdout, proc.stderr, False
        except subprocess.TimeoutExpired as exc:
            exit_code = -1
            stdout = (exc.stdout or b"").decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = (exc.stderr or b"").decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            timed_out = True
        return {
            "name": case["name"],
            "family": case["family"],
            "masked_command": case["masked_command"],
            "exit_code": exit_code,
            "timed_out": timed_out,
            "stdout": stdout,
            "stderr": stderr,
        }
    finally:
        shutil.rmtree(ws, ignore_errors=True)


with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    results = list(pool.map(run_one, cases))
print(json.dumps(results))
'''


def main() -> int:
    cases = _cases()
    cmd = [
        "docker", "run", "--rm", "-i",
        "--entrypoint", "/opt/impacket/bin/python",
        "turboharness-runner", "-c", CONTAINER_DRIVER,
    ]
    proc = subprocess.run(
        cmd,
        input=json.dumps(cases),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=420,
    )
    if proc.returncode != 0:
        print(proc.stderr, file=sys.stderr)
        return proc.returncode

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    captured = json.loads(proc.stdout)
    for row in captured:
        # Never keep even the fake password literal in fixtures if a tool echoed it
        row["stdout"] = row["stdout"].replace(FAKE_PASS, "********")
        row["stderr"] = row["stderr"].replace(FAKE_PASS, "********")
        out_path = OUT_DIR / f"{row['name']}.json"
        out_path.write_text(json.dumps(row, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(
            f"{row['name']:30s} exit={row['exit_code']:3d} "
            f"stdout={len(row['stdout']):5d}B stderr={len(row['stderr']):4d}B "
            f"timed_out={row['timed_out']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
