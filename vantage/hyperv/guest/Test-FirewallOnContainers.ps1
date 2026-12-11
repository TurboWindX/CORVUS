function Probe($label) {
    $r = wsl.exe -d Ubuntu-24.04 -u root -- sh -c "docker run --rm --network bridge curlimages/curl:8.11.1 -s -o /dev/null -m 6 -w '%{http_code}' http://$script:ip/connecttest.txt -H 'Host: www.msftconnecttest.com' 2>&1 | tail -1"
    $w = & curl.exe -s -o NUL -m 6 -w "%{http_code}" "http://$script:ip/connecttest.txt" -H "Host: www.msftconnecttest.com"
    "{0,-58} container {1}   windows {2}" -f $label, $r, $w
}
$script:ip = (Resolve-DnsName www.msftconnecttest.com -Type A -DnsOnly | Where-Object IPAddress | Select-Object -First 1).IPAddress
$before = Get-NetFirewallProfile | ForEach-Object { $_.Name + "=" + $_.DefaultOutboundAction }
"before: " + ($before -join " ")

# dead man's switch: whatever happens to this session, the default goes back in 4 minutes
$undo = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -Command `"Set-NetFirewallProfile -All -DefaultOutboundAction NotConfigured; Get-NetFirewallRule -Name TH-TEST-* | Remove-NetFirewallRule`""
Register-ScheduledTask -TaskName "TH-TEST-UNDO" -Action $undo -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(4)) -User SYSTEM -RunLevel Highest -Force | Out-Null

try {
    Probe "1. as it was"
    Set-NetFirewallProfile -All -DefaultOutboundAction Block
    Probe "2. outbound blocked by default, no allow rule"
    New-NetFirewallRule -Name TH-TEST-A -DisplayName "TH test" -Direction Outbound -Action Allow -RemoteAddress $script:ip -InterfaceAlias "pivot" | Out-Null
    Probe "3. + allowed on adapter 'pivot' only (wrong way out)"
    Remove-NetFirewallRule -Name TH-TEST-A
    New-NetFirewallRule -Name TH-TEST-B -DisplayName "TH test" -Direction Outbound -Action Allow -RemoteAddress $script:ip -InterfaceAlias "uplink" | Out-Null
    Probe "4. + allowed on adapter 'uplink' only (right way out)"
    Remove-NetFirewallRule -Name TH-TEST-B
    New-NetFirewallRule -Name TH-TEST-C -DisplayName "TH test" -Direction Outbound -Action Allow -RemoteAddress $script:ip | Out-Null
    Probe "5. + allowed on any adapter"
} finally {
    Get-NetFirewallRule -Name TH-TEST-* -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Set-NetFirewallProfile -All -DefaultOutboundAction NotConfigured
    Unregister-ScheduledTask -TaskName "TH-TEST-UNDO" -Confirm:$false
}
Probe "6. everything put back"
"after: " + ((Get-NetFirewallProfile | ForEach-Object { $_.Name + "=" + $_.DefaultOutboundAction }) -join " ") + "  test rules left: " + @(Get-NetFirewallRule -Name TH-TEST-* -ErrorAction SilentlyContinue).Count + "  undo task left: " + [bool](Get-ScheduledTask -TaskName TH-TEST-UNDO -ErrorAction SilentlyContinue)
Get-NetAdapter | Sort-Object Name | ForEach-Object { "adapter: " + $_.Name + " | " + $_.InterfaceDescription }
