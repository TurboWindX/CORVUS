#Requires -RunAsAdministrator
<#
Host side, VM shut down: makes the VM able to run the whole harness inside it
(containers need virtualization inside the VM), not only a VPN client.

  .\Set-VmForHarness.ps1

  - exposes virtualization to the VM (needed for WSL 2 / Docker inside it)
  - fixed memory (with virtualization exposed, Hyper-V does not resize memory while the VM runs)
  - more processors
  - a second virtual disk for harness and engagement data: removing that one file removes the data
#>
[CmdletBinding()]
param(
    [string]$Name = "th-vpn-vm",
    [int]$MemoryGB = 10,
    [int]$Processors = 6,
    [int]$DataDiskGB = 80
)
$ErrorActionPreference = "Stop"
$vm = Get-VM -Name $Name
if ($vm.State -ne "Off") { throw "VM $Name is $($vm.State). Shut it down from inside Windows first. Nothing was changed." }
$freeGB = [math]::Round((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1MB, 1)
if ($freeGB -lt $MemoryGB + 2) { throw "Only $freeGB GB of memory free on this computer; the VM would not start with $MemoryGB GB. Free some or pass -MemoryGB. Nothing was changed." }

Set-VMProcessor -VMName $Name -Count $Processors -ExposeVirtualizationExtensions $true
Set-VMMemory -VMName $Name -DynamicMemoryEnabled $false -StartupBytes ($MemoryGB * 1GB)

$data = Join-Path (Split-Path -Parent $vm.HardDrives[0].Path) "$Name-data.vhdx"
if (Test-Path $data) {
    Write-Host "data disk already exists: $data"
} else {
    New-VHD -Path $data -SizeBytes ($DataDiskGB * 1GB) -Dynamic | Out-Null
    Add-VMHardDiskDrive -VMName $Name -Path $data
    Write-Host "added data disk $data ($DataDiskGB GB, grows as used). In the VM it appears empty: initialise and format it once."
}
# boot from the installed disk from now on
Set-VMFirmware -VMName $Name -FirstBootDevice (Get-VMHardDiskDrive -VMName $Name | Select-Object -First 1)
Write-Host "VM ${Name}: $Processors processors, $MemoryGB GB fixed memory, virtualization exposed."
