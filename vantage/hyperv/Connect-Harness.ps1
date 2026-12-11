<#
.SYNOPSIS
  Reach the harness that runs inside the VM, from this machine, over SSH with the VM's key.
  Nothing is opened on the network: the GUI stays on the VM's loopback and is carried here
  through the SSH connection.

.EXAMPLE
  .\Connect-Harness.ps1                 # GUI at http://127.0.0.1:8788 until Ctrl+C
  .\Connect-Harness.ps1 -Token          # same, and first print the one-time setup token line
  .\Connect-Harness.ps1 -Login          # one-time sign-in of the assistant behind the console in the GUI:
                                        # opens Claude Code in the assistant container; sign in with
                                        # your subscription, then /exit
  .\Connect-Harness.ps1 -Shell          # a shell in the VM's Ubuntu as an unprivileged account, in the
                                        # operator workspace, for a Claude Code terminal of your own
#>
param(
    [ValidatePattern('^[a-z0-9][a-z0-9-]{0,30}$')][string]$Engagement = 'goad',
    [ValidateRange(1024, 65535)][int]$LocalPort = 8788,
    [string]$Vm = 'Turbo@10.213.90.10',
    [switch]$Token,
    [switch]$Login,
    [switch]$Shell
)

$keys = Join-Path $PSScriptRoot 'keys'
$ssh = @(
    '-i', (Join-Path $keys 'th-vpn-vm_ed25519'),
    '-o', 'IdentitiesOnly=yes',
    '-o', 'StrictHostKeyChecking=yes',
    '-o', ('UserKnownHostsFile=' + (Join-Path $keys 'known_hosts')),
    '-o', 'ConnectTimeout=10'
)

if ($Login) {
    # The sign-in is stored in this engagement's assistant volume and nowhere else.
    & ssh.exe @ssh -t $Vm "wsl.exe -d Ubuntu-24.04 -u root -- docker compose -p th-$Engagement exec assistant claude"
    return
}

if ($Shell) {
    # thoperator: no sudo, no Docker, cannot read VPN profiles; the workspace is read-only to it.
    & ssh.exe @ssh -t $Vm 'wsl.exe -d Ubuntu-24.04 -u thoperator --cd /opt/turboharness/operator'
    return
}

if ($Token) {
    $line = & ssh.exe @ssh $Vm "wsl.exe -d Ubuntu-24.04 -u root -- docker compose -p th-$Engagement logs core" |
        Select-String 'setup token' | Select-Object -Last 1
    if ($line) { $line.Line } else { 'No setup token in the log: this instance is already set up.' }
}

"GUI: http://127.0.0.1:$LocalPort   (Ctrl+C here closes it)"
& ssh.exe @ssh -N -o ExitOnForwardFailure=yes -L "127.0.0.1:${LocalPort}:127.0.0.1:8787" $Vm
