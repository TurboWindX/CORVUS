#!/bin/bash
# usage: push.sh <local file> <remote path like C:/th/file>   Copies a file into the VM over SSH.
K="$(cd "$(dirname "$0")/.." && pwd -W)/keys"
/c/Windows/System32/OpenSSH/scp.exe -q -i "$K/th-vpn-vm_ed25519" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$K/known_hosts" "$1" "Turbo@10.213.90.10:$2"
