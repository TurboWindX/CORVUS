<#
One door to the scripts in this folder: the VM that carries a vendor VPN client and the harness.

  .\vantage.ps1                       what exists and what state it is in (same as: status);
                                      as administrator it also tells the harness in the VM what
                                      the rules on its uplink are
  .\vantage.ps1 new -IsoPath C:\path\Win11.iso [-Folder D:\HyperV]
  .\vantage.ps1 install               boots the Windows installer and opens the VM's window
  .\vantage.ps1 send                  copies the guest scripts and the public key into the VM
  .\vantage.ps1 harness               VM shut down: sizes it to run the harness inside
  .\vantage.ps1 fence 203.0.113.10    VPN connected: closes the uplink to all but the gateway
  .\vantage.ps1 unfence               opens the uplink again
  .\vantage.ps1 test                  measures the fence with packets, puts everything back
  .\vantage.ps1 reset                 between clients: back to the checkpoint "clean", uplink open
  .\vantage.ps1 connect [-Token | -Login | -Shell] [-Engagement goad]

Every command but connect needs PowerShell as administrator. Each one runs the script of this
folder that does the work (named in the list printed by an unknown command); options that are not
offered here are given to that script directly. README.md has the order and what is not proven.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = "High")]
param(
    [Parameter(Position = 0)][string]$Command = "status",
    # fence: the VPN gateway's address(es)
    [Parameter(Position = 1, ValueFromRemainingArguments = $true)][string[]]$Address,
    [string]$Name = "th-vpn-vm",
    [string]$IsoPath,       # new
    [string]$Folder,        # new
    [switch]$NoDhcp,        # fence
    [switch]$Token,         # connect
    [switch]$Login,         # connect
    [switch]$Shell,         # connect
    [string]$Engagement,    # connect
    [string]$GuestAddress = "10.213.90.10"
)
$ErrorActionPreference = "Stop"
$here = $PSScriptRoot
$works = [ordered]@{
    status  = "(this script)"
    new     = "New-VpnVm.ps1"
    install = "Start-Install.ps1"
    send    = "Send-GuestFiles.ps1"
    harness = "Set-VmForHarness.ps1"
    fence   = "Set-UplinkFence.ps1"
    unfence = "Set-UplinkFence.ps1 -Off"
    test    = "Test-UplinkFence.ps1"
    reset   = "(this script)"
    connect = "Connect-Harness.ps1"
}
if (-not $works.Contains($Command)) {
    Write-Host "Unknown command '$Command'. The commands, and the script each one runs:"
    $works.GetEnumerator() | ForEach-Object { Write-Host ("  {0,-8} {1}" -f $_.Key, $_.Value) }
    exit 2
}
$admin = (New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if ($Command -notin "status", "connect" -and -not $admin) {
    throw "'$Command' needs PowerShell started as administrator. Nothing was changed."
}
if ($Address -and $Command -ne "fence") { throw "'$Command' takes no address ($($Address -join ' ')). Nothing was changed." }

switch ($Command) {
    "status" {
        Write-Host "vantage point $Name"
        if (-not $admin) {
            Write-Host "  VM and fence: not read (that needs PowerShell started as administrator)"
        } else {
            $vm = Get-VM -Name $Name -ErrorAction SilentlyContinue
            if (-not $vm) { Write-Host "  VM: none. Create it with: .\vantage.ps1 new -IsoPath <Windows 11 ISO>"; return }
            Write-Host ("  VM: {0}, {1} processors, {2} GB memory, in {3}" -f $vm.State, $vm.ProcessorCount, [math]::Round($vm.MemoryStartup / 1GB), $vm.Path)
            $checkpoints = @(Get-VMCheckpoint -VMName $Name | ForEach-Object { $_.Name })
            Write-Host ("  checkpoints: " + $(if ($checkpoints.Count) { $checkpoints -join ", " } else { "none" }))
            Get-VMNetworkAdapter -VMName $Name | ForEach-Object { Write-Host ("  adapter {0} on switch {1}" -f $_.Name, $_.SwitchName) }
            Write-Host "  uplink:"
            & (Join-Path $here "Set-UplinkFence.ps1") -Status -Name $Name -GuestAddress $GuestAddress
        }
        $client = New-Object Net.Sockets.TcpClient
        $open = $false
        try { $open = $client.ConnectAsync($GuestAddress, 22).Wait(2000) } catch { } finally { $client.Dispose() }
        Write-Host ("  SSH to the VM on the pivot network ({0}): {1}" -f $GuestAddress, $(if ($open) { "answers" } else { "no answer" }))
    }
    "new" {
        if (-not $IsoPath) { throw "new needs -IsoPath <Windows 11 ISO>. Nothing was changed." }
        $options = @{ IsoPath = $IsoPath; Name = $Name }
        if ($Folder) { $options.Folder = $Folder }
        & (Join-Path $here "New-VpnVm.ps1") @options
    }
    "install" { & (Join-Path $here "Start-Install.ps1") -Name $Name }
    "send" { & (Join-Path $here "Send-GuestFiles.ps1") -Name $Name }
    "harness" { & (Join-Path $here "Set-VmForHarness.ps1") -Name $Name }
    "fence" {
        if (-not $Address) { throw "fence needs the VPN gateway's address: .\vantage.ps1 fence 203.0.113.10. Nothing was changed." }
        & (Join-Path $here "Set-UplinkFence.ps1") -VpnGateway $Address -Name $Name -NoDhcp:$NoDhcp -GuestAddress $GuestAddress
    }
    "unfence" { & (Join-Path $here "Set-UplinkFence.ps1") -Off -Name $Name -GuestAddress $GuestAddress }
    "test" { & (Join-Path $here "Test-UplinkFence.ps1") -Name $Name -GuestAddress $GuestAddress }
    "reset" {
        $clean = Get-VMCheckpoint -VMName $Name -Name "clean" -ErrorAction SilentlyContinue
        if (-not $clean) { throw "VM $Name has no checkpoint named 'clean'. Nothing was changed." }
        if (-not $PSCmdlet.ShouldProcess($Name, "restore the checkpoint 'clean' (taken $($clean.CreationTime)): everything done in the VM since then is lost")) { return }
        Restore-VMCheckpoint -VMName $Name -Name "clean" -Confirm:$false
        # Whatever rules the restore left on the uplink, the state after a reset is one thing: open.
        Write-Host "uplink rules found after the restore:"
        & (Join-Path $here "Set-UplinkFence.ps1") -Status -Name $Name -GuestAddress $GuestAddress
        & (Join-Path $here "Set-UplinkFence.ps1") -Off -Name $Name -GuestAddress $GuestAddress
        Write-Host "VM $Name is back at 'clean' ($((Get-VM -Name $Name).State)). Fence it again once the next client's VPN is connected."
    }
    "connect" {
        $options = @{ Vm = "Turbo@$GuestAddress" }
        if ($Engagement) { $options.Engagement = $Engagement }
        & (Join-Path $here "Connect-Harness.ps1") @options -Token:$Token -Login:$Login -Shell:$Shell
    }
}
