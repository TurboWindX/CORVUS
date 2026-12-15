# A Windows VM that carries a vendor VPN client

For client VPNs that exist only as a Windows program with a window (Check Point,
GlobalProtect, AnyConnect...). The client lives in a Hyper-V VM, never on the
host, and so does the whole harness: compose stack, browser, Burp, assistant
(decided 2026-12-04). Tools leave through the VPN client's adapter.

```
host (hypervisor only) --(th-pivot 10.213.90.0/24, SSH, management only)--> VM
VM: harness in WSL 2 / Docker --> Windows --> VPN adapter --> client network
                                          \--> uplink: VPN gateway only, once fenced
                                               (rules on the virtual switch, outside the VM)
```

## One door

`.\vantage.ps1` runs the scripts below by short names, and with no command says what
exists: the VM, its checkpoints, its adapters, the rules on its uplink, whether it answers
on the pivot network.

```
.\vantage.ps1 new -IsoPath C:\path\Win11.iso     step 2      .\vantage.ps1 fence <address>    step 7
.\vantage.ps1 install                            step 3      .\vantage.ps1 unfence
.\vantage.ps1 send                               step 4      .\vantage.ps1 test               the fence, measured
.\vantage.ps1 harness                            step 5      .\vantage.ps1 reset              between clients
.\vantage.ps1 connect                            the GUI     .\vantage.ps1                    status
```

Every command but `connect` needs PowerShell as administrator. Run so far (2026-12-15):
`status` without elevation, and the refusals (an unknown command, a command that needs
elevation, an address given to a command that takes none). Not run through this script:
anything elevated. The scripts behind `fence`, `unfence` and `test` were run on their own
that day; `reset` (restore `clean`, then remove whatever rules the uplink has) has not been
run at all.

## Steps

1. Get a Windows 11 ISO (your own, or Microsoft's download page).
2. Host, PowerShell as administrator:
   `.\New-VpnVm.ps1 -IsoPath C:\path\Win11.iso` (the VM goes where Hyper-V on this computer
   keeps its machines; `-Folder D:\HyperV` puts it elsewhere. Count 90 GB and more once the
   harness is inside and checkpoints exist.)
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
7. Host, PowerShell as administrator, VPN connected:
   `.\Set-UplinkFence.ps1 -VpnGateway <address>`. From then on the uplink carries the
   gateway and the VM's DHCP lease, nothing else: if the VPN drops, nothing falls back to
   this computer's internet connection. `-Status` shows the rules, `-Off` removes them.
   A client that signs in through a web page (SAML) has to be connected before the fence
   goes on, and the fence taken off to sign in again.

Between clients: `Restore-VMCheckpoint -VMName th-vpn-vm -Name clean`, then fence again
for the next gateway and check with `.\Set-UplinkFence.ps1 -Status` (a restore is expected
to bring back the rules the checkpoint was taken with, which is none; not measured). No
client data should be stored in the VM.

## The fence, measured

`.\Test-UplinkFence.ps1` (host, as administrator, about ten minutes with the VM's start)
measures the fence with packets and puts everything back. Run on 2026-12-15, 35 checks, all
passed (three of them: the harness in the VM was told "fenced" with the right gateway, then
"open"). With an internet address standing in for the gateway:

| Uplink | From Windows in the VM | From a container in the VM | Name lookup | One-way UDP to this computer |
|---|---|---|---|---|
| open | both addresses answer | both answer | answers | arrives, IPv4 and IPv6 |
| fenced, gateway = A | A answers, B does not | A answers, B does not | none | none, IPv4 and IPv6 |
| same, after the lease is given up and asked for again | VM gets its address back; A answers, B does not | A answers, B does not | none | none |
| fenced, gateway = an address nobody has | nothing answers | nothing answers | none | none |
| open again | both answer | both answer | answers | arrives |

The one-way UDP column is what shows that packets do not leave the VM; a probe that only
fails to get an answer could be a reply stopped on its way back.

## What the harness in the VM is shown

Nothing inside the VM can see rules that sit on the host's switch, so the host tells it.
After every change, and on `-Status`, `Set-UplinkFence.ps1` reads the rules back and writes
what it read (never what it meant to set) into the VM: one line of JSON in `/run/th-vantage`
of the VM's Linux. A core started with `guest/compose.vantage.yaml` (the two start scripts in
`guest/` add it) shows it on the Network page as **Uplink fence (on the host)**: on with its
gateways, open, or no report, each with "reported by the host" and the report's age.

- It is a report, not a measurement, and the page says so. Core decides nothing on it.
- "Fenced" is said only of the fence's own rules and no other. One rule the fence does not
  write (an allow rule added by hand, a plain port ACL) turns the report to "rules that are
  not the fence's: take it as open". `.\Test-FenceReport.ps1` holds that with made-up rules,
  without elevation or a VM.
- The folder is in memory: a report is gone at every start of the VM, so an old one cannot
  outlive the machine it was written for. After a start, `.\vantage.ps1` (status) tells the
  harness again.
- The one way it can be wrong: the VM is running, cannot be reached over SSH, and the rules
  change. The script warns when that happens; the page keeps the older report until the VM
  is told or restarts.
- No text of the file reaches the page or the assistant: core takes a state out of three,
  addresses it parsed, a flag and a time, and refuses the file whole otherwise.
- Proven so far (2026-12-15): the host writes the report into the running VM and it reads
  back right in each state (`Test-UplinkFence.ps1`); core reads such a file and refuses
  what is not one (`core/tests/test_vantage_report.py`); the card, in a browser with
  invented answers. Not yet: the card in a harness running in the VM, which needs that
  harness started again with `compose.vantage.yaml`.

The rules are Hyper-V *extended* port ACLs. The plain ones were tried first and set aside
(measured the same day): they stop ARP for an address they deny, so the VM loses its gateway
as soon as its neighbour cache empties, and allowing the gateway's address to bring ARP back
also opens this computer's DNS relay to the VM.

## Limits

- Run for real (2026-12-04): everything here except the fence. State reached:
  Windows 11 Home in the VM, SSH with key login on the pivot address only, 6 processors,
  8 GB fixed memory, virtualization exposed, data disk E: (80 GB), checkpoint `clean`
  taken with the VM shut down, before any VPN client or harness.
- `Invoke-Guest.ps1 '<PowerShell>'` runs a command in the VM from the host without elevation.
- Windows Home has no Remote Desktop host: no enhanced session, so no clipboard or file
  paste into the VM window. Files go in over SSH (`scp`) or `Send-GuestFiles.ps1`.
- The uplink goes out through this computer's own internet connection. If the
  client only accepts connections from the office VPN's address, the office VPN
  client has to run inside the VM too, connected first.
- The fence has not been run with a vendor VPN client connected. Not known until it is:
  whether each client stays connected under it (a client that also talks to other
  addresses, for a licence or a posture check, would need them given as gateways too), and
  whether traffic from the harness's containers is carried into the client's adapter at
  all. Until one such run: lab targets only from the VM.
- The fence closes the uplink. It does not choose what goes through the tunnel (the
  engagement's scope does), every port of the gateway address stays open, and frames that
  are not IP reach this computer's side of the switch.
- `Set-EgressLock.ps1` is the older lock, inside the VM, on Windows Firewall. It holds for
  Windows' own programs only: with it on, containers reach nothing (measured 2026-12-04
  with `Test-FirewallOnContainers.ps1`: an allow rule tied to an adapter lets Windows' own
  traffic out, and not container traffic), and a VPN client that ships its own firewall
  may switch Windows' off. Use it only for a VM that carries the client and no harness.
