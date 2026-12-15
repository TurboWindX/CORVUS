<#
Functions only, shared by Set-UplinkFence.ps1: what a list of port ACLs read from the VM's uplink
amounts to, and the report of it that is written into the VM. Running this file changes nothing
and needs no elevation, so the reading of the rules can be tried with made-up rules.

The report is what core/src/turboharness/vantage_report.py reads: keep the two in step.
#>

# A rule with a higher weight wins (measured 2026-12-15); a weight is used once per direction.
$script:FenceWeights = @{ Deny = 1; Dhcp = 50; Gateway = 100 }   # Gateway: the first; the next ones follow

function Test-FenceAny($Value) { "$Value" -eq "ANY" }

function Test-FenceIPv4([string]$Value) {
    $ip = $null
    [System.Net.IPAddress]::TryParse($Value, [ref]$ip) -and $ip.AddressFamily -eq "InterNetwork" -and "$ip" -eq $Value
}

# What one extended rule is to the fence: deny, gateway, dhcp, or foreign (not one the fence writes).
function Get-FenceRuleKind($Rule) {
    $action = "$($Rule.Action)"
    $direction = "$($Rule.Direction)"
    $localAny = Test-FenceAny $Rule.LocalIPAddress
    if ($action -eq "Deny" -and $Rule.Weight -eq $script:FenceWeights.Deny -and $localAny -and (Test-FenceAny $Rule.RemoteIPAddress) -and
        (Test-FenceAny $Rule.Protocol) -and (Test-FenceAny $Rule.LocalPort) -and (Test-FenceAny $Rule.RemotePort)) { return "deny" }
    if ($action -eq "Allow" -and $Rule.Weight -ge $script:FenceWeights.Gateway -and $localAny -and (Test-FenceIPv4 "$($Rule.RemoteIPAddress)") -and
        (Test-FenceAny $Rule.Protocol) -and (Test-FenceAny $Rule.LocalPort) -and (Test-FenceAny $Rule.RemotePort)) { return "gateway" }
    if ($action -eq "Allow" -and $Rule.Weight -eq $script:FenceWeights.Dhcp -and $localAny -and "$($Rule.Protocol)" -eq "UDP" -and "$($Rule.RemotePort)" -eq "67") {
        if ($direction -eq "Outbound" -and "$($Rule.RemoteIPAddress)" -eq "255.255.255.255" -and (Test-FenceAny $Rule.LocalPort)) { return "dhcp" }
        if ($direction -eq "Inbound" -and (Test-FenceAny $Rule.RemoteIPAddress) -and "$($Rule.LocalPort)" -eq "68") { return "dhcp" }
    }
    "foreign"
}

# True when the lowest rule of each direction denies everything.
function Test-FenceDenyAll($Rules) {
    foreach ($direction in "Inbound", "Outbound") {
        if (-not (@($Rules) | Where-Object { $null -ne $_ -and "$($_.Direction)" -eq $direction -and (Get-FenceRuleKind $_) -eq "deny" })) { return $false }
    }
    $true
}

<#
What the rules amount to:
  open    no rule at all
  fenced  the fence's rules and no other: both deny-all rules, at least one gateway allowed both
          ways, and DHCP both ways or not at all
  other   anything else. One rule the fence does not write is enough: it may open the uplink, and
          this script does not judge by how much. The uplink is to be taken as open.
#>
function Get-FenceState($Rules, $PlainRules) {
    # An empty list that a function hands over arrives here as $null, and @($null) counts one:
    # count what is not null. (Seen 2026-12-15: a fence with no plain ACL was read as "other".)
    $rules = @($Rules | Where-Object { $null -ne $_ })
    $plain = @($PlainRules | Where-Object { $null -ne $_ })
    $state = @{ State = "other"; Gateways = @(); Dhcp = $false }
    if (-not $rules.Count -and -not $plain.Count) { $state.State = "open"; return $state }
    if ($plain.Count -or -not (Test-FenceDenyAll $rules)) { return $state }
    $kinds = @($rules | ForEach-Object { Get-FenceRuleKind $_ })
    if ($kinds -contains "foreign") { return $state }
    $out = @($rules | Where-Object { (Get-FenceRuleKind $_) -eq "gateway" -and "$($_.Direction)" -eq "Outbound" } | ForEach-Object { "$($_.RemoteIPAddress)" } | Sort-Object -Unique)
    $in = @($rules | Where-Object { (Get-FenceRuleKind $_) -eq "gateway" -and "$($_.Direction)" -eq "Inbound" } | ForEach-Object { "$($_.RemoteIPAddress)" } | Sort-Object -Unique)
    if (-not $out.Count -or ($out -join ",") -ne ($in -join ",")) { return $state }
    $dhcp = @($rules | Where-Object { (Get-FenceRuleKind $_) -eq "dhcp" } | ForEach-Object { "$($_.Direction)" } | Sort-Object -Unique)
    if ($dhcp.Count -eq 1) { return $state }
    $state.State = "fenced"; $state.Gateways = $out; $state.Dhcp = ($dhcp.Count -eq 2)
    $state
}

# The report as one line of JSON. Every value is a word of ours, an address that was parsed, or a time.
function ConvertTo-FenceReportJson($State, [datetime]$At = (Get-Date)) {
    $written = $At.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", [System.Globalization.CultureInfo]::InvariantCulture)
    $gateways = (@($State.Gateways) | ForEach-Object { '"' + $_ + '"' }) -join ","
    '{"version":1,"state":"' + $State.State + '","gateways":[' + $gateways + '],"dhcp":' + $(if ($State.Dhcp) { "true" } else { "false" }) +
        ',"written_at":"' + $written + '"}'
}
