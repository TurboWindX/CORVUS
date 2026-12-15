#Requires -RunAsAdministrator
<#
Creates the Hyper-V VM that carries a vendor VPN client (Check Point and the like)
so that the client never has to be installed on this computer.

  .\New-VpnVm.ps1 -IsoPath C:\path\to\Win11.iso
  .\New-VpnVm.ps1 -IsoPath C:\path\to\Win11.iso -Folder D:\HyperV

What it makes:
  - internal switch "th-pivot" (this computer <-> VM only, no route out), host side 10.213.90.1/24
  - a generation 2 VM with a virtual TPM (Windows 11 needs it), two network adapters:
      "uplink"  on the Default Switch  (how the VM reaches the VPN gateway)
      "pivot"   on th-pivot, fixed MAC (how the harness reaches the VM)
  - the ISO in the DVD drive, DVD first in the boot order

It changes nothing that already exists: a switch or VM with the same name stops the script.
Windows setup itself is done by hand in the VM window (you choose the account and password).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$IsoPath,
    [string]$Name = "th-vpn-vm",
    [string]$Folder,   # default: where Hyper-V on this computer keeps its virtual machines
    [int]$DiskGB = 64,
    [int]$StartupMemoryGB = 4,
    [int]$MaximumMemoryGB = 6,
    [int]$Processors = 4,
    [string]$PivotSwitch = "th-pivot",
    [string]$HostPivotAddress = "10.213.90.1",
    [string]$PivotMac = "00155D5A0A0A"
)
$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $IsoPath)) { throw "ISO not found: $IsoPath" }
if (Get-VM -Name $Name -ErrorAction SilentlyContinue) { throw "A VM named $Name already exists. Nothing was changed." }
$uplink = Get-VMSwitch -Name "Default Switch" -ErrorAction SilentlyContinue
if (-not $uplink) { throw "The Hyper-V 'Default Switch' was not found. Nothing was changed." }
# The VM and the disks of its checkpoints grow (90 GB and more with the harness inside). To keep
# them off the system drive for every VM of this computer: Set-VMHost -VirtualMachinePath D:\HyperV, once.
if (-not $Folder) { $Folder = (Get-VMHost).VirtualMachinePath }
Write-Host "folder for the VM: $Folder"
$drive = (Split-Path -Qualifier $Folder).TrimEnd(":")
if (-not (Get-PSDrive -Name $drive -PSProvider FileSystem -ErrorAction SilentlyContinue)) { throw "Drive ${drive}: not found. Pass -Folder on a drive that exists. Nothing was changed." }
$freeGB = [math]::Round((Get-PSDrive -Name $drive).Free / 1GB)
if ($freeGB -lt 40) { throw "Only $freeGB GB free on ${drive}: . A Windows 11 VM needs about 30 GB. Nothing was changed." }

# 1. the pivot network: this computer and the VM, nothing else
$switch = Get-VMSwitch -Name $PivotSwitch -ErrorAction SilentlyContinue
if ($switch) {
    if ($switch.SwitchType -ne "Internal") { throw "Switch $PivotSwitch exists and is not internal. Nothing was changed." }
    Write-Host "switch $PivotSwitch already exists, reusing it"
} else {
    New-VMSwitch -Name $PivotSwitch -SwitchType Internal | Out-Null
    Write-Host "created internal switch $PivotSwitch"
}
$alias = "vEthernet ($PivotSwitch)"
foreach ($try in 1..20) {   # the host adapter of a new switch takes a moment to appear
    if (Get-NetAdapter -Name $alias -ErrorAction SilentlyContinue) { break }
    Start-Sleep -Milliseconds 500
}
if (-not (Get-NetIPAddress -InterfaceAlias $alias -IPAddress $HostPivotAddress -ErrorAction SilentlyContinue)) {
    New-NetIPAddress -InterfaceAlias $alias -IPAddress $HostPivotAddress -PrefixLength 24 | Out-Null
    Write-Host "host side of ${PivotSwitch}: $HostPivotAddress/24"
}
# no forwarding between this network and any other
Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -Forwarding Disabled

# 2. the VM
$vmFolder = Join-Path $Folder $Name
$disk = Join-Path $vmFolder "$Name.vhdx"
New-Item -ItemType Directory -Force -Path $vmFolder | Out-Null
New-VM -Name $Name -Generation 2 -Path $Folder -MemoryStartupBytes ($StartupMemoryGB * 1GB) `
    -NewVHDPath $disk -NewVHDSizeBytes ($DiskGB * 1GB) -SwitchName "Default Switch" | Out-Null
Set-VM -Name $Name -ProcessorCount $Processors -DynamicMemory -MemoryMinimumBytes 2GB `
    -MemoryMaximumBytes ($MaximumMemoryGB * 1GB) -AutomaticCheckpointsEnabled $false `
    -AutomaticStartAction Nothing -AutomaticStopAction ShutDown -CheckpointType Standard `
    -Notes "TurboHarness: carries a vendor VPN client. Engagement data stays in the engagement folder, not here."
# the adapter New-VM made (its default name depends on the Windows display language)
Get-VMNetworkAdapter -VMName $Name | Rename-VMNetworkAdapter -NewName "uplink"
Add-VMNetworkAdapter -VMName $Name -SwitchName $PivotSwitch -Name "pivot" -StaticMacAddress $PivotMac

# Windows 11 needs a TPM and secure boot
Set-VMKeyProtector -VMName $Name -NewLocalKeyProtector
Enable-VMTPM -VMName $Name
Set-VMFirmware -VMName $Name -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows

$dvd = Add-VMDvdDrive -VMName $Name -Path $IsoPath -Passthru
Set-VMFirmware -VMName $Name -FirstBootDevice $dvd

Write-Host ""
Write-Host "VM $Name created (not started)."
Write-Host "Next:"
Write-Host "  1. Start-VM $Name ; vmconnect localhost $Name      (press a key at 'Press any key to boot from CD')"
Write-Host "  2. Install Windows, choose your own account and password."
Write-Host "  3. In the VM, as administrator: Setup-Guest.ps1 (see README.md in this folder)."
Write-Host "  4. Checkpoint-VM $Name -SnapshotName clean     before installing the VPN client."
