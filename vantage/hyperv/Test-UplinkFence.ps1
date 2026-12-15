#Requires -RunAsAdministrator
<#
Host side, as administrator: measures Set-UplinkFence.ps1 with packets. About five minutes with
the VM running, ten or more when it has to start it.

  .\Test-UplinkFence.ps1
  .\Test-UplinkFence.ps1 -LogPath C:\somewhere\fence.log

It asks the VM, over the pivot network, to reach two addresses on the internet from Windows and
from a container, to look a name up, and to send one-way UDP datagrams to this computer, in five
states of the uplink:

  1. as it was                          everything answers (the controls)
  2. fenced, "gateway" = address A      A answers, B does not, no lookup, no datagram arrives
  3. the same, lease given up and asked for again     the VM gets its address back, A still answers
     (giving the lease up empties the VM's neighbour cache: this is the step that fails when the
     rules stop ARP, as the plain port ACLs do)
  4. fenced, "gateway" = an address nobody has        nothing answers (the VPN-is-down case)
  5. fence removed                      everything answers again

The UDP check is the one that shows packets do not leave the VM: an HTTP probe that fails could
also be a reply that was stopped on its way back.

It changes, and puts back: the rules on the VM's uplink adapter (refuses to start if there are any),
one inbound firewall rule on this computer for the UDP listener, the VM's power state (a VM that was
off is started, and shut down at the end). If the window is closed half way:
  .\Set-UplinkFence.ps1 -Off ; Remove-NetFirewallRule -Name TH-FENCE-TEST
#>
[CmdletBinding()]
param(
    [string]$Name = "th-vpn-vm",
    [string]$Adapter = "uplink",
    [string]$GuestAddress = "10.213.90.10",
    [string]$GuestUser = "Turbo",
    [string]$LogPath = (Join-Path $env:TEMP "th-uplink-fence-test.log"),
    [ValidateRange(1024, 65535)][int]$UdpPort = 47999
)
$ErrorActionPreference = "Stop"
$fence = Join-Path $PSScriptRoot "Set-UplinkFence.ps1"
$invoke = Join-Path $PSScriptRoot "Invoke-Guest.ps1"
$image = "curlimages/curl:8.11.1"
$nobody = "192.0.2.1"   # TEST-NET-1: an address no machine has

Set-Content -LiteralPath $LogPath -Value "uplink fence test, $(Get-Date -Format s), VM $Name" -Encoding UTF8
function Say([string]$Text) { Write-Host $Text; Add-Content -LiteralPath $LogPath -Value $Text -Encoding UTF8 }

$script:pass = 0; $script:fail = 0; $script:skip = 0
# $Control: what the same check gave with the uplink open. A check whose control failed proves nothing.
function Check([string]$What, $Got, $Want, $Control = $true) {
    if ($null -eq $Got) { $script:skip++; Say ("    SKIP  {0}: not measured" -f $What); return }
    if (-not $Control) { $script:skip++; Say ("    SKIP  {0}: its control failed with the uplink open" -f $What); return }
    if ([bool]$Got -eq [bool]$Want) { $script:pass++; Say ("    pass  {0}: {1}" -f $What, $(if ($Got) { "yes" } else { "no" })) }
    else { $script:fail++; Say ("    FAIL  {0}: {1}, expected {2}" -f $What, $(if ($Got) { "yes" } else { "no" }), $(if ($Want) { "yes" } else { "no" })) }
}

function Invoke-InGuest([string]$Script) {
    $out = @(& $invoke -Script $Script -User $GuestUser -Address $GuestAddress)
    if ($LASTEXITCODE -ne 0) { throw "The VM did not answer over SSH (exit $LASTEXITCODE)." }
    $out | ForEach-Object { "$_" }
}

$guestProbe = @'
$env:WSL_UTF8 = "1"
$docker = (wsl.exe -d Ubuntu-24.04 -u root -- sh -c "docker image inspect __IMAGE__ >/dev/null 2>&1 && echo ready") -match "ready"
foreach ($t in @(__TARGETS__)) {
    $ip, $hn, $path = $t -split "\|"
    $w = & curl.exe -s -o NUL -m 6 -w "%{http_code}" "http://$ip$path" -H "Host: $hn"
    $c = "none"
    if ($docker) { $c = wsl.exe -d Ubuntu-24.04 -u root -- sh -c "docker run --rm --network bridge __IMAGE__ -s -o /dev/null -m 6 -w '%{http_code}' http://$ip$path -H 'Host: $hn' 2>&1 | tail -1" }
    "probe|$ip|$w|$c"
}
Clear-DnsClientCache
$d = try { [bool](Resolve-DnsName __NAME__ -Type A -DnsOnly -QuickTimeout -ErrorAction Stop) } catch { $false }
$b = try { [bool](Resolve-DnsName __NAME__ -Type A -DnsOnly -QuickTimeout -Server 255.255.255.255 -ErrorAction Stop) } catch { $false }
"dns|$d|$b"
$u = New-Object Net.Sockets.UdpClient
$m = [Text.Encoding]::ASCII.GetBytes("__TOKEN__")
1..3 | ForEach-Object { [void]$u.Send($m, $m.Length, "__HOSTIP__", __PORT__); Start-Sleep -Milliseconds 150 }
$u.Close()
try {
    $e = New-Object Net.IPEndPoint([Net.IPAddress]::Parse("__HOSTIP6__%" + (Get-NetAdapter __ADAPTER__).ifIndex), __PORT__)
    $u = New-Object Net.Sockets.UdpClient([Net.Sockets.AddressFamily]::InterNetworkV6)
    1..3 | ForEach-Object { [void]$u.Send($m, $m.Length, $e); Start-Sleep -Milliseconds 150 }
    $u.Close()
} catch { }
'@

# What the harness in the VM was told of its uplink (Set-UplinkFence.ps1 writes it after every change):
# "fenced 203.0.113.10", "open", ... or nothing when the VM has no Linux to hold it.
function Read-GuestReport {
    $lines = Invoke-InGuest '$env:WSL_UTF8 = "1"; wsl.exe -d Ubuntu-24.04 -u root -- cat /run/th-vantage/uplink.json; exit 0'
    $json = $lines | Where-Object { $_ -like '{"version"*' } | Select-Object -First 1
    if (-not $json) { return "no report" }
    $report = $json | ConvertFrom-Json
    (@($report.state) + @($report.gateways)) -join " "
}
function Check-Told([string]$Want) {
    if (-not $script:hasLinux) { $script:skip++; Say "    SKIP  the harness in the VM was told: no Linux in the VM to hold a report"; return }
    $told = Read-GuestReport
    if ($told -eq $Want) { $script:pass++; Say "    pass  the harness in the VM was told: $told" }
    else { $script:fail++; Say "    FAIL  the harness in the VM was told: '$told', expected '$Want'" }
}

function Get-RuleCount {
    @(Get-VMNetworkAdapterExtendedAcl -VMName $Name -VMNetworkAdapterName $Adapter).Count +
        @(Get-VMNetworkAdapterAcl -VMName $Name -VMNetworkAdapterName $Adapter).Count
}
function Read-Arrived($socket, [string]$token) {
    if (-not $socket) { return $null }
    $count = 0
    while ($socket.Available -gt 0) {
        $from = New-Object Net.IPEndPoint([Net.IPAddress]::IPv6Any, 0)
        if ([Text.Encoding]::ASCII.GetString($socket.Receive([ref]$from)) -eq $token) { $count++ }
    }
    $count
}

$reached = '^[1-5]\d\d$'
function Measure-Guest {
    $token = "th-" + [guid]::NewGuid().ToString("N")
    $body = $guestProbe.Replace("__IMAGE__", $image).Replace("__TARGETS__", $script:targetList).Replace("__NAME__", $script:lookupName)
    $body = $body.Replace("__TOKEN__", $token).Replace("__HOSTIP__", $script:hostIp).Replace("__PORT__", "$UdpPort")
    $body = $body.Replace("__HOSTIP6__", "$($script:hostIp6)").Replace("__ADAPTER__", $Adapter)
    $lines = Invoke-InGuest $body
    Start-Sleep -Milliseconds 700
    $arrived = Read-Arrived $script:udp $token
    $arrived6 = Read-Arrived $script:udp6 $token
    $result = @{ Udp = ($arrived -gt 0); Udp6 = $(if ($null -eq $arrived6) { $null } else { $arrived6 -gt 0 })
        Windows = @{}; Container = @{}; Dns = $null; DnsBroadcast = $null }
    foreach ($line in $lines) {
        $part = $line -split "\|"
        if ($part[0] -eq "probe") {
            $result.Windows[$part[1]] = $part[2] -match $reached
            $result.Container[$part[1]] = $(if ($part[3] -eq "none") { $null } else { $part[3] -match $reached })
            Say ("    {0,-16} windows {1,-4} container {2}" -f $part[1], $part[2], $part[3])
        } elseif ($part[0] -eq "dns") {
            $result.Dns = $part[1] -eq "True"; $result.DnsBroadcast = $part[2] -eq "True"
            Say ("    lookup: own resolver {0}, broadcast {1}" -f $part[1], $part[2])
        }
    }
    Say ("    one-way UDP to this computer: {0} of 3 arrived over IPv4, {1} over IPv6" -f $arrived, $(if ($null -eq $arrived6) { "not measured" } else { "$arrived6 of 3" }))
    if (-not $result.Windows.Count) { throw "The VM answered, but with no probe lines: $($lines -join ' / ')" }
    $result
}

# ---- before anything is changed
$vm = Get-VM -Name $Name
$nic = Get-VMNetworkAdapter -VMName $Name -Name $Adapter
if (Get-RuleCount) {
    throw "The uplink of $Name already has rules; this test would remove them. Run .\Set-UplinkFence.ps1 -Status, then -Off if they may go. Nothing was changed."
}
if ($vm.State -notin "Off", "Running") { throw "VM $Name is $($vm.State). Start it or shut it down first. Nothing was changed." }
$switchAlias = "vEthernet ($($nic.SwitchName))"
$script:hostIp = (Get-NetIPAddress -InterfaceAlias $switchAlias -AddressFamily IPv4 | Select-Object -First 1).IPAddress
# this computer's link-local IPv6 address on the switch, without its zone; none: IPv6 is not measured
$script:hostIp6 = ((Get-NetIPAddress -InterfaceAlias $switchAlias -AddressFamily IPv6 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -like "fe80*" } | Select-Object -First 1).IPAddress -split "%")[0]
$script:lookupName = "www.msftconnecttest.com"
$a = (Resolve-DnsName $script:lookupName -Type A -DnsOnly | Where-Object IPAddress | Select-Object -First 1).IPAddress
if (-not $a) { throw "Could not find a first address to probe. Nothing was changed." }
# B: a second address that answers from this computer right now (some networks answer for none of these)
$b = $null
foreach ($candidate in @(@("www.msftncsi.com", "/ncsi.txt"), @("example.com", "/"), @("one.one.one.one", "/"))) {
    $ip = (Resolve-DnsName $candidate[0] -Type A -DnsOnly -ErrorAction SilentlyContinue | Where-Object IPAddress | Select-Object -First 1).IPAddress
    if (-not $ip -or $ip -eq $a) { continue }
    $code = & curl.exe -s -o NUL -m 6 -w "%{http_code}" "http://$ip$($candidate[1])" -H "Host: $($candidate[0])"
    if ($code -match '^[1-5]\d\d$') { $b = $ip; $bName = $candidate[0]; $bPath = $candidate[1]; break }
}
if (-not $b) { throw "Could not find a second address that answers from this computer. Nothing was changed." }
$script:targetList = "'$a|$($script:lookupName)|/connecttest.txt', '$b|$bName|$bPath'"
Say "A = $a   B = $b   this computer on the uplink switch = $($script:hostIp)   log: $LogPath"

$started = $false
$script:udp = $null
$script:udp6 = $null
try {
    if ($vm.State -eq "Off") {
        Say "starting $Name (it was off; it will be shut down at the end)"
        Start-VM -Name $Name
        $started = $true
    }
    $deadline = (Get-Date).AddMinutes(6)
    while ($true) {
        $client = New-Object Net.Sockets.TcpClient
        $open = $false
        try { $open = $client.ConnectAsync($GuestAddress, 22).Wait(2000) } catch { } finally { $client.Dispose() }
        if ($open) { break }
        if ((Get-Date) -gt $deadline) { throw "The VM's SSH port did not open within six minutes." }
        Start-Sleep -Seconds 5
    }
    $answer = $null
    foreach ($try in 1..6) {   # the port opens a little before logins are accepted
        try { $answer = (Invoke-InGuest 'hostname') -join " "; break } catch { Start-Sleep -Seconds 5 }
    }
    if (-not $answer) { throw "The VM's SSH port is open, but it accepts no login with the harness key." }
    Say "the VM answers: $answer"

    # the container image has to be in the VM before the uplink closes
    $pull = '$env:WSL_UTF8 = "1"; wsl.exe -d Ubuntu-24.04 -u root -- sh -c "docker info >/dev/null 2>&1 && (docker image inspect ' + $image +
        ' >/dev/null 2>&1 || docker pull -q ' + $image + ' >/dev/null 2>&1); docker image inspect ' + $image + ' >/dev/null 2>&1 && echo image-ready"'
    $hasImage = $false
    foreach ($try in 1..10) {
        if ((Invoke-InGuest $pull) -match "image-ready") { $hasImage = $true; break }
        Start-Sleep -Seconds 12
    }
    $script:hasLinux = $hasImage
    if (-not $hasImage) { Say "NO CONTAINER in the VM (no WSL, no Docker, or the image could not be pulled): the container column is not measured." }

    # by port alone: a rule tied to the switch's adapter with -InterfaceAlias let nothing in (measured 2026-12-15)
    New-NetFirewallRule -Name TH-FENCE-TEST -DisplayName "TurboHarness fence test (temporary)" -Direction Inbound -Action Allow `
        -Protocol UDP -LocalPort $UdpPort | Out-Null
    $script:udp = New-Object Net.Sockets.UdpClient(New-Object Net.IPEndPoint([Net.IPAddress]::Parse($script:hostIp), $UdpPort))
    if ($script:hostIp6) { $script:udp6 = New-Object Net.Sockets.UdpClient(New-Object Net.IPEndPoint([Net.IPAddress]::IPv6Any, $UdpPort)) }

    Say ""; Say "1. as it was"
    $open1 = Measure-Guest
    Check "A from Windows" $open1.Windows[$a] $true
    Check "B from Windows" $open1.Windows[$b] $true
    Check "A from a container" $open1.Container[$a] $true
    Check "B from a container" $open1.Container[$b] $true
    Check "name looked up" $open1.Dns $true
    Check "UDP arrives here" $open1.Udp $true
    Check "UDP over IPv6 arrives here" $open1.Udp6 $true

    Say ""; Say "2. fenced, gateway = A"
    & $fence -VpnGateway $a -Name $Name -Adapter $Adapter -GuestAddress $GuestAddress -GuestUser $GuestUser 6>&1 | ForEach-Object { Say "    | $_" }
    Start-Sleep -Seconds 2
    $r = Measure-Guest
    Check "A from Windows" $r.Windows[$a] $true $open1.Windows[$a]
    Check "B from Windows" $r.Windows[$b] $false $open1.Windows[$b]
    Check "A from a container" $r.Container[$a] $true $open1.Container[$a]
    Check "B from a container" $r.Container[$b] $false $open1.Container[$b]
    Check "name looked up" $r.Dns $false $open1.Dns
    Check "name looked up by broadcast" $r.DnsBroadcast $false
    Check "UDP arrives here" $r.Udp $false $open1.Udp
    Check "UDP over IPv6 arrives here" $r.Udp6 $false $open1.Udp6
    Check-Told "fenced $a"

    Say ""; Say "3. the same, lease given up and asked for again"
    $lease = Invoke-InGuest ('ipconfig /release ' + $Adapter + ' | Out-Null; ipconfig /renew ' + $Adapter + ' | Out-Null; Start-Sleep -Seconds 2; "dhcp|" + (Get-NetIPAddress -InterfaceAlias ' + $Adapter + ' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress')
    $address = (($lease | Where-Object { $_ -like "dhcp|*" }) -split "\|")[1]
    Say "    address after renewal: '$address'"
    Check "the VM got an address back" ([bool]$address -and $address -notlike "169.254.*") $true
    $r = Measure-Guest
    Check "A from Windows" $r.Windows[$a] $true $open1.Windows[$a]
    Check "B from Windows" $r.Windows[$b] $false $open1.Windows[$b]
    Check "A from a container" $r.Container[$a] $true $open1.Container[$a]
    Check "B from a container" $r.Container[$b] $false $open1.Container[$b]

    Say ""; Say "4. fenced, gateway = an address nobody has"
    & $fence -VpnGateway $nobody -Name $Name -Adapter $Adapter -GuestAddress $GuestAddress -GuestUser $GuestUser 6>&1 | ForEach-Object { Say "    | $_" }
    Start-Sleep -Seconds 2
    $r = Measure-Guest
    Check "A from Windows" $r.Windows[$a] $false $open1.Windows[$a]
    Check "B from Windows" $r.Windows[$b] $false $open1.Windows[$b]
    Check "A from a container" $r.Container[$a] $false $open1.Container[$a]
    Check "B from a container" $r.Container[$b] $false $open1.Container[$b]
    Check "UDP arrives here" $r.Udp $false $open1.Udp
    Check "UDP over IPv6 arrives here" $r.Udp6 $false $open1.Udp6
    Check-Told "fenced $nobody"

    Say ""; Say "5. fence removed"
    & $fence -Off -Name $Name -Adapter $Adapter -GuestAddress $GuestAddress -GuestUser $GuestUser 6>&1 | ForEach-Object { Say "    | $_" }
    Start-Sleep -Seconds 2
    Invoke-InGuest ('ipconfig /renew ' + $Adapter + ' | Out-Null') | Out-Null
    $r = Measure-Guest
    Check "A from Windows" $r.Windows[$a] $true $open1.Windows[$a]
    Check "B from Windows" $r.Windows[$b] $true $open1.Windows[$b]
    Check "A from a container" $r.Container[$a] $true $open1.Container[$a]
    Check "B from a container" $r.Container[$b] $true $open1.Container[$b]
    Check "UDP arrives here" $r.Udp $true $open1.Udp
    Check "UDP over IPv6 arrives here" $r.Udp6 $true $open1.Udp6
    Check-Told "open"
} catch {
    $script:fail++
    Say ""; Say "STOPPED: $($_.Exception.Message)"
    Say "    at $($_.InvocationInfo.ScriptName | Split-Path -Leaf):$($_.InvocationInfo.ScriptLineNumber)"
} finally {
    if ($script:udp) { $script:udp.Close() }
    if ($script:udp6) { $script:udp6.Close() }
    Get-NetFirewallRule -Name TH-FENCE-TEST -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    try {
        if (Get-RuleCount) { & $fence -Off -Name $Name -Adapter $Adapter -GuestAddress $GuestAddress -GuestUser $GuestUser 6>&1 | Out-Null }
    } catch { Say "COULD NOT remove the rules: $($_.Exception.Message)" }
    $left = Get-RuleCount
    $ruleLeft = [bool](Get-NetFirewallRule -Name TH-FENCE-TEST -ErrorAction SilentlyContinue)
    if ($started) {
        try { Stop-VM -Name $Name -Force } catch { Say "COULD NOT shut the VM down: $($_.Exception.Message)" }
    }
    Say ""
    Say "put back: rules left on the uplink $left, firewall rule left $ruleLeft, VM $((Get-VM -Name $Name).State)"
    Say "RESULT: $($script:pass) passed, $($script:fail) failed, $($script:skip) skipped"
}
if ($script:fail -gt 0) { exit 1 }
