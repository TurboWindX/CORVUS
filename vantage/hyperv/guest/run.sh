#!/bin/bash
# usage: run.sh <script.ps1>   Runs a PowerShell script file inside the VM over SSH (key login), stderr merged remotely.
K="$(cd "$(dirname "$0")/.." && pwd -W)/keys"
enc=$( { printf '$ProgressPreference = "SilentlyContinue"; $env:WSL_UTF8 = 1\n& {\n'; cat "$1"; printf '\n} 2>&1 | ForEach-Object { "$_" }\n'; } | iconv -f utf-8 -t utf-16le | base64 -w0 )
/c/Windows/System32/OpenSSH/ssh.exe -i "$K/th-vpn-vm_ed25519" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$K/known_hosts" -o ConnectTimeout=10 -o ServerAliveInterval=30 Turbo@10.213.90.10 "powershell -NoProfile -OutputFormat Text -EncodedCommand $enc" 2>&1 | grep -v -E '^#< CLIXML|<Objs '
