#Requires -RunAsAdministrator
<#
Saves a picture of what the VM's screen shows right now (host side, no agent in the VM).

  .\Get-VmScreen.ps1 -Path C:\temp\screen.png
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Path,
    [string]$Name = "th-vpn-vm",
    [int]$Width = 1024,
    [int]$Height = 768
)
$ErrorActionPreference = "Stop"
$ns = "root\virtualization\v2"
$vm = Get-WmiObject -Namespace $ns -Class Msvm_ComputerSystem -Filter "ElementName='$Name'"
if (-not $vm) { throw "No VM named $Name" }
$service = Get-WmiObject -Namespace $ns -Class Msvm_VirtualSystemManagementService
$settings = $vm.GetRelated("Msvm_VirtualSystemSettingData", "Msvm_SettingsDefineState", $null, $null, "SettingData", "ManagedElement", $false, $null) | Select-Object -First 1
$result = $service.GetVirtualSystemThumbnailImage($settings.Path.Path, $Width, $Height)
if ($result.ReturnValue -ne 0 -or -not $result.ImageData) { throw "No screen image (code $($result.ReturnValue)). Is the VM running?" }
Add-Type -AssemblyName System.Drawing
$format = [System.Drawing.Imaging.PixelFormat]::Format16bppRgb565
$bitmap = New-Object System.Drawing.Bitmap($Width, $Height, $format)
$area = New-Object System.Drawing.Rectangle(0, 0, $Width, $Height)
$bits = $bitmap.LockBits($area, [System.Drawing.Imaging.ImageLockMode]::WriteOnly, $format)
[System.Runtime.InteropServices.Marshal]::Copy($result.ImageData, 0, $bits.Scan0, [math]::Min($result.ImageData.Length, $bits.Stride * $Height))
$bitmap.UnlockBits($bits)
$bitmap.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)
$bitmap.Dispose()
Write-Host "saved $Path"
