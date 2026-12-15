#Requires -RunAsAdministrator
<#
Host side, as administrator: fences the VM's uplink at the hypervisor, so that the only thing the
VM can reach without the VPN is the VPN gateway.

  .\Set-UplinkFence.ps1 -VpnGateway 203.0.113.10
  .\Set-UplinkFence.ps1 -Status
  .\Set-UplinkFence.ps1 -Off

Purpose: if the VPN drops, nothing may fall back to the uplink. The rules are Hyper-V extended port
ACLs on the VM's "uplink" adapter. They are applied by the virtual switch, outside the guest, so
they hold for everything that leaves the VM by that adapter (Windows' own programs, WSL,
containers), and a VPN client that takes over the guest's firewall cannot switch them off.

With the fence on, the uplink carries:
  - both ways: the VPN gateway address(es), every protocol and port
  - DHCP, so the VM keeps its lease: out, UDP to 255.255.255.255 port 67; in, UDP from port 67 to
    port 68 (-NoDhcp leaves both out)
  - nothing else, IPv4 or IPv6. No DNS: give the gateway as an address, and if the client wants
    its name, put it in the guest's hosts file.
No rule names this computer's address on the switch, so the fence does not go stale when that
address changes (the Default Switch takes a new one at every start of this computer).
The "pivot" adapter is not touched.

What it does not do:
  - It does not choose what goes through the tunnel; the engagement's scope does that.
  - Every port of the gateway address is open, and a reply is not told from a new connection.
  - Frames that are not IP (ARP among them) pass: they reach this computer's side of the switch
    and no further.
  - A VPN that signs in through a web page elsewhere (SAML) cannot sign in while fenced:
    connect first, fence after.
  - Restoring a checkpoint: not measured. The rules are expected to be part of what a checkpoint
    holds, so a restore would bring back the rules the checkpoint was taken with (none, for
    "clean"). Fence again after every restore, and check with -Status.
  - This script owns the adapter's rules: -Off and a new fence remove every port ACL on it,
    extended or not.

After every change, and on -Status, the harness in the VM is told what the rules are (Send-Report,
below; -NoReport tells nobody). "Fenced" is said only of this fence's rules and no other.

MEASURED 2026-12-15 with Test-UplinkFence.ps1 (see README.md). Why extended rules: the plain port
ACLs (Add-VMNetworkAdapterAcl) also stop ARP for an address they deny, so the VM loses its gateway
as soon as its neighbour cache empties; allowing the gateway's address brings ARP back and with it
this computer's DNS relay. Extended rules let ARP through and need no such address.
#>
[CmdletBinding(DefaultParameterSetName = "On")]
param(
    [Parameter(ParameterSetName = "On", Mandatory = $true)][string[]]$VpnGateway,
    [Parameter(ParameterSetName = "On")][switch]$NoDhcp,
    [Parameter(ParameterSetName = "Off", Mandatory = $true)][switch]$Off,
    [Parameter(ParameterSetName = "Status", Mandatory = $true)][switch]$Status,
    [string]$Name = "th-vpn-vm",
    [string]$Adapter = "uplink",
    # where the harness in the VM is told what the rules are (see Send-Report); -NoReport tells nobody
    [switch]$NoReport,
    [string]$GuestAddress = "10.213.90.10",
    [string]$GuestUser = "Turbo",
    [ValidatePattern('^[A-Za-z0-9._-]{1,64}$')][string]$Distro = "Ubuntu-24.04"
)
$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "FenceReport.ps1")   # what a list of rules amounts to, and the report of it

if (-not (Get-VMNetworkAdapter -VMName $Name -Name $Adapter -ErrorAction SilentlyContinue)) {
    throw "VM $Name has no network adapter named '$Adapter'. Nothing was changed."
}
$on = @{ VMName = $Name; VMNetworkAdapterName = $Adapter }
$denyWeight = $script:FenceWeights.Deny
$dhcpWeight = $script:FenceWeights.Dhcp
$gatewayWeight = $script:FenceWeights.Gateway

function Get-Rules { @(Get-VMNetworkAdapterExtendedAcl @on) }
function Get-PlainRules { @(Get-VMNetworkAdapterAcl @on) }
function Show-Rules {
    $rules = Get-Rules
    $plain = Get-PlainRules
    if (-not $rules.Count -and -not $plain.Count) { Write-Host "No rules on ${Name}/${Adapter}: the uplink is open."; return }
    $rules | Sort-Object Direction, @{ Expression = "Weight"; Descending = $true } | ForEach-Object {
        Write-Host ("  {0,-8} {1,-5} weight {2,-4} remote {3,-16} protocol {4,-4} local port {5,-4} remote port {6}{7}" -f `
            $_.Direction, $_.Action, $_.Weight, $_.RemoteIPAddress, $_.Protocol, $_.LocalPort, $_.RemotePort,
            $(if ((Get-FenceRuleKind $_) -eq "foreign") { "   <- not a rule of this fence" } else { "" }))
    }
    $plain | ForEach-Object { Write-Host ("  plain port ACL, not this fence's: {0} {1} {2}" -f $_.Action, $_.Direction, $_.RemoteAddress) }
    if ((Get-FenceState $rules $plain).State -eq "fenced") { Write-Host "Fence on for ${Name}/${Adapter}." }
    else { Write-Host "Rules exist on ${Name}/${Adapter}, but they are not this fence: treat the uplink as open." }
}

<#
Tells the harness in the VM what the rules on its uplink are, as read back just now (never what this
run meant to set): one line of JSON in /run/th-vantage of the VM's Linux, which its core shows on the
Network page as "reported by the host". That folder is in memory: the report is gone at every start
of the VM, so an old one cannot outlive the machine it was written for. A VM that is not running is
told nothing and needs nothing. The one case to mind is printed as a warning: a running VM that could
not be told keeps showing what it was told before.
#>
function Send-Report {
    if ($NoReport) { return }
    $state = Get-FenceState (Get-Rules) (Get-PlainRules)
    if ((Get-VM -Name $Name).State -ne "Running") {
        Write-Host "VM $Name is not running: nothing in it to tell. Once it is up, -Status tells its harness what the rules are."
        return
    }
    $told = $false
    try {
        $client = New-Object Net.Sockets.TcpClient
        $open = $false
        try { $open = $client.ConnectAsync($GuestAddress, 22).Wait(2000) } catch { } finally { $client.Dispose() }
        if ($open) {
            $encoded = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes((ConvertTo-FenceReportJson $state)))
            $guest = '$env:WSL_UTF8 = "1"; [Text.Encoding]::ASCII.GetString([Convert]::FromBase64String("' + $encoded + '")) | wsl.exe -d ' + $Distro +
                ' -u root -- sh -c "mkdir -p /run/th-vantage && cat > /run/th-vantage/uplink.json.new && chmod 644 /run/th-vantage/uplink.json.new' +
                ' && mv /run/th-vantage/uplink.json.new /run/th-vantage/uplink.json && echo report-written"'
            $answer = @(& (Join-Path $PSScriptRoot "Invoke-Guest.ps1") -Script $guest -User $GuestUser -Address $GuestAddress)
            $told = [bool]($answer -match "report-written")
        }
    } catch { }
    if ($told) { Write-Host "The harness in the VM was told: uplink $($state.State)." }
    else {
        Write-Warning ("The harness in VM $Name was NOT told (no answer on ${GuestAddress}, or no Linux '$Distro' in it). " +
            "Its Network page keeps what it was told before, which may now be wrong. Tell it: .\Set-UplinkFence.ps1 -Status")
    }
}

if ($Status) { Show-Rules; Send-Report; return }

if ($Off) {
    Get-Rules | Remove-VMNetworkAdapterExtendedAcl
    Get-PlainRules | Remove-VMNetworkAdapterAcl
    if ((Get-Rules).Count -or (Get-PlainRules).Count) { throw "Rules are still present on ${Name}/${Adapter} after removal." }
    Write-Host "Fence removed: the uplink of $Name is open again."
    Send-Report
    return
}

# addresses, not names: a name would be looked up now and the fence would follow nothing afterwards
$seenGateways = [System.Collections.Generic.HashSet[string]]::new()
$gateways = @(foreach ($address in $VpnGateway) {
    $ip = [System.Net.IPAddress]::Parse($address)
    if ($ip.AddressFamily -ne "InterNetwork") { throw "$address is not an IPv4 address. The fence was measured with IPv4 gateways only. Nothing was changed." }
    $bytes = $ip.GetAddressBytes()
    if ("$ip" -eq "0.0.0.0" -or "$ip" -eq "255.255.255.255" -or $bytes[0] -eq 127) {
        throw "$ip cannot be a VPN gateway address. Nothing was changed."
    }
    if ($seenGateways.Add("$ip")) { "$ip" }
})
if ($gateways.Count -gt 16) {
    throw "At most 16 VPN gateway addresses are supported (got $($gateways.Count)). Nothing was changed."
}

# A fence that is already on stays closed while its allow rules change: the old ones go first,
# the deny rules are left alone. Anything else on the adapter is removed and the fence built new.
Get-PlainRules | Remove-VMNetworkAdapterAcl
Get-Rules | Where-Object { "$($_.Action)" -eq "Allow" } | Remove-VMNetworkAdapterExtendedAcl
if ((Get-Rules).Count -ne 2 -or -not (Test-FenceDenyAll (Get-Rules))) {
    Get-Rules | Remove-VMNetworkAdapterExtendedAcl
    Add-VMNetworkAdapterExtendedAcl @on -Action Deny -Direction Outbound -Weight $denyWeight
    Add-VMNetworkAdapterExtendedAcl @on -Action Deny -Direction Inbound -Weight $denyWeight
}
if (-not (Test-FenceDenyAll (Get-Rules))) {
    throw "The deny-all rules were added but are not read back as expected. Treat the uplink as open; look with -Status, undo with -Off."
}
$weight = $gatewayWeight
foreach ($gateway in $gateways) {
    Add-VMNetworkAdapterExtendedAcl @on -Action Allow -Direction Outbound -RemoteIPAddress $gateway -Weight $weight
    Add-VMNetworkAdapterExtendedAcl @on -Action Allow -Direction Inbound -RemoteIPAddress $gateway -Weight $weight
    $weight++
}
if (-not $NoDhcp) {
    Add-VMNetworkAdapterExtendedAcl @on -Action Allow -Direction Outbound -Protocol UDP -RemoteIPAddress "255.255.255.255" -RemotePort 67 -Weight $dhcpWeight
    Add-VMNetworkAdapterExtendedAcl @on -Action Allow -Direction Inbound -Protocol UDP -LocalPort 68 -RemotePort 67 -Weight $dhcpWeight
}

Show-Rules
if ((Get-FenceState (Get-Rules) (Get-PlainRules)).State -ne "fenced") {
    throw "The rules were written but do not read back as this fence (list above). Treat the uplink as open; undo with -Off."
}
Send-Report
Write-Host "Measure it: .\Test-UplinkFence.ps1 (with the VPN disconnected, nothing but the gateway may answer,"
Write-Host "from Windows and from a container)."
Write-Host "Undo: .\Set-UplinkFence.ps1 -Off"
