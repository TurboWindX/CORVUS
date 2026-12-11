#Requires -RunAsAdministrator
<#
Run INSIDE the VM, once, as administrator, after Windows setup.

  .\Setup-Guest.ps1 -PublicKey "ssh-ed25519 AAAA... turboharness"

  - names the two adapters "uplink" and "pivot" (the pivot one is found by its fixed MAC)
  - gives "pivot" the address 10.213.90.10/24, no gateway, no DNS
  - installs the Windows OpenSSH server, key login only, listening on the pivot address only,
    reachable only from the pivot network
The harness later reaches client systems THROUGH this VM over that SSH connection.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$PublicKey,
    [string]$PivotMac = "00-15-5D-5A-0A-0A",
    [string]$Address = "10.213.90.10",
    [string]$PivotNetwork = "10.213.90.0/24"
)
$ErrorActionPreference = "Stop"
if ($PublicKey -notmatch '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-\S+) [A-Za-z0-9+/=]+( .*)?$') { throw "That does not look like an SSH public key." }

# 1. adapters
$pivot = Get-NetAdapter | Where-Object { $_.MacAddress -eq $PivotMac }
if (-not $pivot) { throw "No adapter with MAC $PivotMac. Is the 'pivot' adapter attached to the VM?" }
if ($pivot.Name -ne "pivot") { Rename-NetAdapter -Name $pivot.Name -NewName "pivot" }
$others = @(Get-NetAdapter -Physical | Where-Object { $_.MacAddress -ne $PivotMac })
if ($others.Count -eq 1 -and $others[0].Name -ne "uplink") { Rename-NetAdapter -Name $others[0].Name -NewName "uplink" }
Set-NetIPInterface -InterfaceAlias "pivot" -Dhcp Disabled
if (-not (Get-NetIPAddress -InterfaceAlias "pivot" -IPAddress $Address -ErrorAction SilentlyContinue)) {
    Get-NetIPAddress -InterfaceAlias "pivot" -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
    New-NetIPAddress -InterfaceAlias "pivot" -IPAddress $Address -PrefixLength ([int]($PivotNetwork.Split("/")[1])) | Out-Null
}
Set-DnsClient -InterfaceAlias "pivot" -RegisterThisConnectionsAddress $false
Disable-NetAdapterBinding -Name "pivot" -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue

# 2. OpenSSH server
$capability = Get-WindowsCapability -Online | Where-Object { $_.Name -like "OpenSSH.Server*" }
if ($capability.State -ne "Installed") { Add-WindowsCapability -Online -Name $capability.Name | Out-Null }
$config = "$env:ProgramData\ssh\sshd_config"
if (-not (Test-Path $config)) { Start-Service sshd; Stop-Service sshd }   # first start writes the default file
$marker = "# --- TurboHarness ---"
$text = Get-Content $config -Raw
if ($text -notmatch [regex]::Escape($marker)) {
    # global settings must come before the Match blocks of the default file, so they go on top
    $ours = @(
        $marker
        "ListenAddress $Address"
        "PasswordAuthentication no"
        "KbdInteractiveAuthentication no"
        "PubkeyAuthentication yes"
        "AllowTcpForwarding yes"
        "GatewayPorts no"
        "PermitTunnel no"
        "# --- end ---"
        ""
    ) -join "`r`n"
    Set-Content -Path $config -Value ($ours + $text) -Encoding ascii
}
# members of Administrators log in with this file, and sshd refuses it unless only they can write it
$keys = "$env:ProgramData\ssh\administrators_authorized_keys"
Set-Content -Path $keys -Value $PublicKey -Encoding ascii
icacls.exe $keys /inheritance:r /grant "*S-1-5-32-544:F" /grant "*S-1-5-18:F" | Out-Null

# 3. reachable from the pivot network only
Get-NetFirewallRule -Name "OpenSSH-Server-In-TCP" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
Get-NetFirewallRule -Name "TH-SSH-Pivot" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -Name "TH-SSH-Pivot" -DisplayName "TurboHarness: SSH from the pivot network" -Direction Inbound `
    -Action Allow -Protocol TCP -LocalPort 22 -InterfaceAlias "pivot" -RemoteAddress $PivotNetwork | Out-Null

Set-Service sshd -StartupType Automatic
# the pivot address may not be up yet when the service starts at boot: let Windows try again
sc.exe failure sshd reset= 86400 actions= restart/5000/restart/5000/restart/15000 | Out-Null
# PowerShell as the shell for SSH sessions
New-Item -Path "HKLM:\SOFTWARE\OpenSSH" -Force | Out-Null
New-ItemProperty -Path "HKLM:\SOFTWARE\OpenSSH" -Name DefaultShell -PropertyType String -Force `
    -Value "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" | Out-Null
Restart-Service sshd
Write-Host "Done. sshd listens on ${Address}:22, key login only, from $PivotNetwork only."
Write-Host "Shut down and take a checkpoint named 'clean' before installing the VPN client."
