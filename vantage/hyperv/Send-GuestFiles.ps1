#Requires -RunAsAdministrator
<#
Host side, with the VM running and Windows installed: copies the two guest scripts and the
PUBLIC half of the harness key into C:\th in the VM. The private key never leaves the host.

  .\Send-GuestFiles.ps1
#>
[CmdletBinding()]
param([string]$Name = "th-vpn-vm")
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$key = Join-Path $here "keys\th-vpn-vm_ed25519.pub"
if (-not (Test-Path $key)) { throw "Public key not found: $key" }
# the integration service that allows host-to-guest file copy (found by its fixed id, the name is translated)
Get-VMIntegrationService -VMName $Name | Where-Object { $_.Id -like "*6C09BB55-D683-4DA0-8931-C9BF705F6480" } | Enable-VMIntegrationService
foreach ($file in @((Join-Path $here "Setup-Guest.ps1"), (Join-Path $here "Set-EgressLock.ps1"), (Join-Path $here "run-setup.cmd"), $key)) {
    foreach ($try in 1..15) {   # the copy service in the VM needs a moment after it is switched on
        try {
            Copy-VMFile -Name $Name -SourcePath $file -DestinationPath ("C:\th\" + (Split-Path $file -Leaf)) -CreateFullPath -FileSource Host -Force
            Write-Host "copied $(Split-Path $file -Leaf)"
            break
        } catch {
            if ($try -eq 15) { throw }
            Start-Sleep -Seconds 2
        }
    }
}
Write-Host ""
Write-Host "In the VM: Win+R, type C:\th\run-setup.cmd, press Enter, answer Yes to the elevation prompt."
