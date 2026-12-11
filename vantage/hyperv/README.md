# A Windows VM that carries a vendor VPN client

For client VPNs that exist only as a Windows program with a window (Check Point,
GlobalProtect, AnyConnect...). The client lives in a Hyper-V VM, never on the
host, and so does the whole harness: compose stack, browser, Burp, assistant
(decided 2026-12-04). Tools leave through the VPN client's adapter.

```
host (hypervisor only) --(th-pivot 10.213.90.0/24, SSH, management only)--> VM
VM: harness in WSL 2 / Docker --> Windows --> VPN adapter --> client network
                                          \--> uplink: VPN gateway only, once locked
```

## Steps

1. Get a Windows 11 ISO (your own, or Microsoft's download page).
2. Host, PowerShell as administrator:
   `.\New-VpnVm.ps1 -IsoPath C:\path\Win11.iso`
3. Host, PowerShell as administrator: `.\Start-Install.ps1` (boots from the DVD, presses
   the key for "Press any key to boot from CD or DVD", opens the VM window). Install
   Windows, choose your own account and password; a local account is enough.
   `.\Get-VmScreen.ps1 -Path <file.png>` saves a picture of the VM screen at any time.
4. Host, PowerShell as administrator, VM running and Windows installed:
   `.\Send-GuestFiles.ps1` (copies the two guest scripts and the public half of the
   harness key into `C:\th`). Then in the VM, PowerShell as administrator, the
   command it prints.
5. Shut down. To run the whole harness inside the VM (decided 2026-12-04):
   host, as administrator, `.\Set-VmForHarness.ps1`
   (virtualization exposed, 10 GB fixed memory, a second disk for data).
   Then `Checkpoint-VM th-vpn-vm -SnapshotName clean`.
6. Install the VPN client, connect once, note the gateway address and the name of
   the adapter it created (`Get-NetAdapter`).
7. In the VM: `.\Set-EgressLock.ps1 -VpnGateway <address> -VpnAdapter "<name>"`,
   then run the three checks it prints.

Between clients: `Restore-VMCheckpoint -VMName th-vpn-vm -Name clean`. No client
data should be stored in the VM.

## Limits

- Run for real (2026-12-04): everything here except `Set-EgressLock.ps1`. State reached:
  Windows 11 Home in the VM, SSH with key login on the pivot address only, 6 processors,
  8 GB fixed memory, virtualization exposed, data disk E: (80 GB), checkpoint `clean`
  taken with the VM shut down, before any VPN client or harness.
- `Invoke-Guest.ps1 '<PowerShell>'` runs a command in the VM from the host without elevation.
- Windows Home has no Remote Desktop host: no enhanced session, so no clipboard or file
  paste into the VM window. Files go in over SSH (`scp`) or `Send-GuestFiles.ps1`.
- The uplink goes out through this computer's own internet connection. If the
  client only accepts connections from the office VPN's address, the office VPN
  client has to run inside the VM too, connected first.
- `Set-EgressLock.ps1` relies on Windows Firewall. A VPN client that ships its
  own firewall may switch it off; the script refuses in that case.
- The harness runs in the VM (steps in `guest/`), but the fence for its traffic is not
  built: Windows Firewall can block container traffic, yet cannot tie it to one adapter
  (measured 2026-12-04 with `Test-FirewallOnContainers.ps1`: an allow rule tied to an
  adapter lets Windows' own traffic out, and not container traffic). Until that is solved and tested with a VPN adapter
  present: lab targets only from the VM.
