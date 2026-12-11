<#
Host side, no elevation: runs PowerShell inside the VM over SSH with the harness key.

  .\Invoke-Guest.ps1 'Get-NetAdapter | Format-Table'
  Get-Content script.ps1 -Raw | .\Invoke-Guest.ps1 -User Turbo
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, ValueFromPipeline = $true, Position = 0)][string]$Script,
    [string]$User = "Turbo",
    [string]$Address = "10.213.90.10"
)
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$keys = Join-Path $here "keys"
# sent encoded: quotes and dollar signs survive the two shells on the way
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('$ProgressPreference = "SilentlyContinue"' + "`n" + $Script))
& "$env:SystemRoot\System32\OpenSSH\ssh.exe" -i (Join-Path $keys "th-vpn-vm_ed25519") -o BatchMode=yes -o IdentitiesOnly=yes `
    -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$(Join-Path $keys 'known_hosts')" -o ConnectTimeout=10 `
    "$User@$Address" "powershell -NoProfile -EncodedCommand $encoded"
