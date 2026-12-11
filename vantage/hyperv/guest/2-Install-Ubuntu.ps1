"--- after restart ---"
"vm platform: " + (Get-WindowsOptionalFeature -Online -FeatureName VirtualMachinePlatform).State
wsl.exe --version | Select-Object -First 2
"--- install Ubuntu 24.04 on the data disk ---"
New-Item -ItemType Directory -Force -Path E:\wsl | Out-Null
wsl.exe --install -d Ubuntu-24.04 --no-launch --location E:\wsl\harness
"install exit: $LASTEXITCODE"
wsl.exe --list --verbose
"--- first run as root ---"
wsl.exe -d Ubuntu-24.04 -u root -- sh -c "id; uname -r; head -2 /etc/os-release; ip -4 -o addr show eth0; ip route | head -3"
"run exit: $LASTEXITCODE"
