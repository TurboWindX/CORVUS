# Putting the harness inside the VM

Run from the host in Git Bash, after `Setup-Guest.ps1` (SSH with the key works).
Each step was run this way on 2026-12-04; nothing here needs a password or elevation
on the host.

```bash
G=vantage/hyperv/guest
bash $G/run.sh $G/1-Install-Wsl.ps1          # VM platform + WSL package from Microsoft's GitHub releases
                                             # (signature checked before install), then the VM restarts
bash $G/run.sh $G/2-Install-Ubuntu.ps1       # Ubuntu 24.04 for WSL, stored on the data disk E:
bash $G/push.sh $G/3-install-docker.sh C:/th/docker-install.sh
bash $G/run.sh <(echo 'wsl.exe -d Ubuntu-24.04 -u root -- bash /mnt/c/th/docker-install.sh')   # Docker Engine + compose
git ls-files -co --exclude-standard -z | tar --null -T - -czf /tmp/harness.tgz                 # source, no keys
bash $G/push.sh "$(cygpath -m /tmp/harness.tgz)" C:/th/harness.tgz
bash $G/push.sh $G/4-harness-up.sh C:/th/harness-up.sh
bash $G/run.sh <(echo 'wsl.exe -d Ubuntu-24.04 -u root -- bash /mnt/c/th/harness-up.sh')       # build and start, lab profile
bash $G/run.sh $G/5-Register-KeepAlive.ps1   # start-up task that keeps WSL (and so the harness) running; restarts the VM
```

An engagement of its own (2026-12-07): the folder lives outside the source tree, at
`/opt/th-engagements/<name>` in the VM's Ubuntu (`scope.yaml` readable by all, `vpn/` for
root only), and runs as compose project `th-<name>` with its own data volume:

```bash
bash $G/push.sh "$(cygpath -m /tmp/harness.tgz)" C:/th/harness.tgz
bash $G/push.sh $G/4-harness-up.sh C:/th/harness-up.sh
bash $G/push.sh $G/6-engagement-up.sh C:/th/engagement-up.sh
bash $G/run.sh <(echo 'wsl.exe -d Ubuntu-24.04 -u root -- bash /mnt/c/th/harness-up.sh --unpack-only')
bash $G/run.sh <(echo 'wsl.exe -d Ubuntu-24.04 -u root -- bash /mnt/c/th/engagement-up.sh goad')
```

`engagement-up.sh` stops whatever other harness project is running first.

Both start scripts add `compose.vantage.yaml`: core is given `/run/th-vantage` read-only and
shows, on the Network page, what the host reported of the fence on this VM's uplink (see
"What the harness in the VM is shown" in the README one folder up). A harness started before
that file existed has to be started again with it to show anything.

From the host, `vantage/hyperv/Connect-Harness.ps1` carries the VM's GUI to
http://127.0.0.1:8788 over SSH (`-Token` prints the first-run setup token, `-Login` opens the
one-time Claude Code sign-in in the assistant container, `-Shell` gives a shell as the
unprivileged account `thoperator`).

In the VM the GUI is at http://127.0.0.1:8787. First run: the one-time setup token is in
`wsl -d Ubuntu-24.04 -u root -- docker compose -f /opt/turboharness/compose.yaml logs core`.

`Test-FirewallOnContainers.ps1` is the measurement behind the egress lock's limit: Windows
Firewall blocks container traffic, but an allow rule tied to an adapter does not let it out
(it arms a timed undo before it changes anything).

## Check Point Mobile Access Portal Agent (2026-12-04)

- The agent needs Java. Installed: Eclipse Temurin JRE 8 (checksum and signature checked).
- Portal showed "internal error (code 50)" at the compliance scanner. Cause, from
  `%TEMP%\cshell\cshell.elg`: the scanner file the gateway hands out is signed by Check Point
  under "DigiCert Assured ID Root CA", a root Temurin's trust list no longer has (Windows does).
- Applied: `Add-JavaTrustedRoot.ps1` (adds that one root from Windows' store to Java's;
  `-Remove` undoes it; the untouched list is kept beside it as `cacerts.before-th`).
- Confirmed the same day: scan passes, SSL Network Extender installs and connects in network
  mode (its own adapter, split tunnel). The "CPSigner" line was not the problem.
