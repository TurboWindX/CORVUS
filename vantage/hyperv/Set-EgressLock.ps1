#Requires -RunAsAdministrator
<#
Run INSIDE the VM, as administrator, once the VPN client is installed and has connected at least once.

  .\Set-EgressLock.ps1 -VpnGateway 203.0.113.10 -VpnAdapter "Ethernet 3"
  .\Set-EgressLock.ps1 -Off

Purpose: if the VPN drops, nothing may fall back to the uplink. After this, outbound traffic is
blocked by default and allowed only:
  - on "uplink": to the VPN gateway address(es), plus DHCP (and DNS if -AllowDns)
  - on the VPN adapter: anything
  - on "pivot": the pivot network
MEASURED 2026-12-04: this covers Windows' own programs only. Traffic from WSL / Docker in the VM is
not matched by allow rules tied to an adapter, so with this lock on, containers reach nothing at
all (safe, but the harness cannot work).
FOR A VM THAT RUNS THE HARNESS, use Set-UplinkFence.ps1 on the host instead: its rules sit on the
virtual switch and hold for container traffic too (measured 2026-12-15).
OTHER WAYS FORWARD, none proven with packets for a VPN that lives in this Windows: WSL in mirrored
mode (the gate's own lock then sees the VPN adapter); a watcher that keeps the allow rule for
the target ranges only while their route points at the VPN adapter; or routes for the target
ranges that lead nowhere without the VPN. Until one is: lab targets only from the VM (proven
2026-12-07 for WireGuard the gate runs itself).
CHECK IT after applying (the script prints how). Some VPN clients bring their own firewall and
switch the Windows one off; in that case this lock does nothing and the script says so.
#>
[CmdletBinding(DefaultParameterSetName = "On")]
param(
    [Parameter(ParameterSetName = "On", Mandatory = $true)][string[]]$VpnGateway,
    [Parameter(ParameterSetName = "On", Mandatory = $true)][string]$VpnAdapter,
    [Parameter(ParameterSetName = "On")][switch]$AllowDns,
    [Parameter(ParameterSetName = "On")][string]$PivotNetwork = "10.213.90.0/24",
    [Parameter(ParameterSetName = "Off", Mandatory = $true)][switch]$Off
)
$ErrorActionPreference = "Stop"
$group = "TurboHarness egress lock"
Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Remove-NetFirewallRule

if ($Off) {
    Set-NetFirewallProfile -All -DefaultOutboundAction Allow
    Write-Host "Egress lock removed: outbound traffic is allowed by default again."
    return
}
foreach ($address in $VpnGateway) { [void][System.Net.IPAddress]::Parse($address) }   # addresses, not names
foreach ($name in @("uplink", "pivot", $VpnAdapter)) {
    if (-not (Get-NetAdapter -Name $name -ErrorAction SilentlyContinue)) { throw "No adapter named '$name'. Nothing was changed." }
}
$off = @(Get-NetFirewallProfile | Where-Object { -not $_.Enabled })
if ($off.Count) { throw "Windows Firewall is switched off for: $($off.Name -join ', '). Another product may own the firewall; this lock would do nothing. Nothing was changed." }

function Allow([string]$Name, [hashtable]$Rule) {
    New-NetFirewallRule -Name "TH-OUT-$Name" -DisplayName "TurboHarness out: $Name" -Group $group `
        -Direction Outbound -Action Allow @Rule | Out-Null
}
Allow "vpn-gateway" @{ InterfaceAlias = "uplink"; RemoteAddress = $VpnGateway }
Allow "dhcp" @{ InterfaceAlias = "uplink"; Protocol = "UDP"; LocalPort = 68; RemotePort = 67 }
if ($AllowDns) { Allow "dns" @{ InterfaceAlias = "uplink"; Protocol = "UDP"; RemotePort = 53; RemoteAddress = "DNS" } }
Allow "through-vpn" @{ InterfaceAlias = $VpnAdapter }
Allow "pivot" @{ InterfaceAlias = "pivot"; RemoteAddress = $PivotNetwork }
Set-NetFirewallProfile -All -DefaultOutboundAction Block

Write-Host "Egress lock on. Check it now:"
Write-Host "  VPN connected:     Test-NetConnection <a client address> -Port 445     -> should succeed"
Write-Host "  VPN disconnected:  Test-NetConnection 1.1.1.1 -Port 443                -> must FAIL"
Write-Host "  VPN disconnected:  Test-NetConnection <a client address> -Port 445     -> must FAIL"
Write-Host "Undo: .\Set-EgressLock.ps1 -Off"
