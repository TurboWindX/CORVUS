#Requires -RunAsAdministrator
<#
Host side: boots the VM from its DVD and gets past "Press any key to boot from CD or DVD"
(the prompt lasts a few seconds; missing it ends on the "No operating system was loaded" page).
Starts the VM, or resets it if it is already running, presses Enter for about 8 seconds and
opens the VM window. Use only before Windows is installed: a reset does not shut down cleanly.

  .\Start-Install.ps1
#>
[CmdletBinding()]
param([string]$Name = "th-vpn-vm")
$ErrorActionPreference = "Stop"
$vm = Get-VM -Name $Name
if ($vm.State -eq "Running") { Restart-VM -Name $Name -Force -Type Reset } else { Start-VM -Name $Name }
foreach ($i in 1..20) {
    try {
        $system = Get-WmiObject -Namespace "root\virtualization\v2" -Class Msvm_ComputerSystem -Filter "ElementName='$Name'"
        $keyboard = $system.GetRelated("Msvm_Keyboard") | Select-Object -First 1
        if ($keyboard) { [void]$keyboard.TypeKey(13) }
    } catch { }
    Start-Sleep -Milliseconds 400
}
Start-Process vmconnect.exe -ArgumentList "localhost", $Name
Write-Host "Windows Setup should be on screen in the VM window. Check with Get-VmScreen.ps1 if unsure."
