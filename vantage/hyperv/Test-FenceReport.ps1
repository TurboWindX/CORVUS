<#
No elevation, no VM: tries FenceReport.ps1 on made-up lists of rules, shaped as
Get-VMNetworkAdapterExtendedAcl gave them on 2026-12-15.

  .\Test-FenceReport.ps1            exit code 0 when every case holds
  .\Test-FenceReport.ps1 -Json      prints the report of a fence, for core's reader to be tried on

What it guards: the report says "fenced" only for the fence's own rules and no other. One rule the
fence does not write turns the answer to "other", which the harness shows as open.
#>
param([switch]$Json)
$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "FenceReport.ps1")

function Rule($Direction, $Action, $Weight, $Remote = "ANY", $Protocol = "ANY", $LocalPort = "ANY", $RemotePort = "ANY", $Local = "ANY") {
    [pscustomobject]@{ Direction = $Direction; Action = $Action; Weight = $Weight; LocalIPAddress = $Local; RemoteIPAddress = $Remote
        Protocol = $Protocol; LocalPort = $LocalPort; RemotePort = $RemotePort }
}
$deny = @((Rule Outbound Deny 1), (Rule Inbound Deny 1))
$gateway = @((Rule Outbound Allow 100 "203.0.113.10"), (Rule Inbound Allow 100 "203.0.113.10"))
$second = @((Rule Outbound Allow 101 "198.51.100.7"), (Rule Inbound Allow 101 "198.51.100.7"))
$dhcp = @((Rule Outbound Allow 50 "255.255.255.255" UDP ANY 67), (Rule Inbound Allow 50 ANY UDP 68 67))
$fence = $deny + $gateway + $dhcp

if ($Json) { ConvertTo-FenceReportJson (Get-FenceState $fence @()) ([datetime]"2026-12-15T16:20:05Z"); return }

$script:failed = 0
function Case([string]$What, $Rules, $Plain, [string]$State, [string]$Gateways = "", [bool]$Dhcp = $false) {
    $got = Get-FenceState $Rules $Plain
    $ok = $got.State -eq $State -and (@($got.Gateways) -join ",") -eq $Gateways -and $got.Dhcp -eq $Dhcp
    if (-not $ok) { $script:failed++ }
    "{0}  {1}: {2}{3}" -f $(if ($ok) { "pass" } else { "FAIL" }), $What, $got.State,
        $(if ($ok) { "" } else { " [$(@($got.Gateways) -join ',')] dhcp=$($got.Dhcp), expected $State [$Gateways] dhcp=$Dhcp" })
}

Case "no rule at all" @() @() "open"
Case "the fence" $fence @() "fenced" "203.0.113.10" $true
# As Set-UplinkFence.ps1 calls it: the lists come out of functions, and an empty one arrives as $null.
function Get-Nothing { @() }
function Get-Fence { $fence }
Case "no rule at all, lists handed over by functions" (Get-Nothing) (Get-Nothing) "open"
Case "the fence, lists handed over by functions" (Get-Fence) (Get-Nothing) "fenced" "203.0.113.10" $true
Case "nothing but null" $null $null "open"
Case "the fence without DHCP" ($deny + $gateway) @() "fenced" "203.0.113.10"
Case "two gateways, sorted" ($deny + $gateway + $second + $dhcp) @() "fenced" "198.51.100.7,203.0.113.10" $true
Case "deny-all only, no gateway" $deny @() "other"
Case "allow rules with no deny-all" ($gateway + $dhcp) @() "other"
Case "one deny-all rule missing" (@($deny[0]) + $gateway) @() "other"
Case "a plain port ACL beside the fence" $fence @([pscustomobject]@{ Action = "Allow"; Direction = "Both"; RemoteAddress = "0.0.0.0/0" }) "other"
Case "a plain port ACL alone" @() @([pscustomobject]@{ Action = "Deny"; Direction = "Both"; RemoteAddress = "0.0.0.0/0" }) "other"
Case "an allow-everything rule above the fence" ($fence + @(Rule Outbound Allow 200)) @() "other"
Case "an allow rule for a range" ($fence + @(Rule Outbound Allow 150 "10.0.0.0/8")) @() "other"
Case "an allow rule at a weight the fence does not use" ($fence + @(Rule Outbound Allow 60 "198.51.100.7")) @() "other"
Case "an allow rule for one port" ($fence + @(Rule Outbound Allow 120 "198.51.100.7" TCP ANY 443)) @() "other"
Case "a gateway allowed out and not in" ($deny + @($gateway[0])) @() "other"
Case "gateways that differ out and in" ($deny + @($gateway[0], $second[1])) @() "other"
Case "half of DHCP" ($deny + $gateway + @($dhcp[0])) @() "other"
Case "DHCP to any address, not the broadcast" ($deny + $gateway + @((Rule Outbound Allow 50 ANY UDP ANY 67), $dhcp[1])) @() "other"
Case "a rule bound to a local address" ($deny + @((Rule Outbound Allow 100 "203.0.113.10" ANY ANY ANY "172.28.137.167"), $gateway[1])) @() "other"
Case "a second deny rule of another shape" ($fence + @(Rule Outbound Deny 30 "203.0.113.10")) @() "other"

$line = ConvertTo-FenceReportJson (Get-FenceState $fence @()) ([datetime]"2026-12-15T16:20:05Z")
$want = '{"version":1,"state":"fenced","gateways":["203.0.113.10"],"dhcp":true,"written_at":"2026-12-15T16:20:05Z"}'
if ($line -ne $want) { $script:failed++; "FAIL  the report of the fence: $line" } else { "pass  the report of the fence: $line" }
$line = ConvertTo-FenceReportJson (Get-FenceState @() @()) ([datetime]"2026-12-15T16:20:05Z")
$want = '{"version":1,"state":"open","gateways":[],"dhcp":false,"written_at":"2026-12-15T16:20:05Z"}'
if ($line -ne $want) { $script:failed++; "FAIL  the report of an open uplink: $line" } else { "pass  the report of an open uplink: $line" }

if ($script:failed) { "$($script:failed) failed"; exit 1 }
"all passed"
