"--- feature ---"
$r = Enable-WindowsOptionalFeature -Online -FeatureName VirtualMachinePlatform -All -NoRestart
"VirtualMachinePlatform: restart needed = " + $r.RestartNeeded
"--- WSL package from Microsoft's GitHub releases ---"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$rel = Invoke-RestMethod -Uri https://api.github.com/repos/microsoft/WSL/releases/latest -Headers @{ "User-Agent" = "curl" }
$asset = $rel.assets | Where-Object { $_.name -match '\.x64\.msi$' } | Select-Object -First 1
"release " + $rel.tag_name + "  file " + $asset.name + "  MB " + [math]::Round($asset.size/1MB)
New-Item -ItemType Directory -Force -Path E:\install | Out-Null
$msi = Join-Path E:\install $asset.name
Invoke-WebRequest -UseBasicParsing -Uri $asset.browser_download_url -OutFile $msi
$sig = Get-AuthenticodeSignature $msi
"signature: " + $sig.Status + "  " + $sig.SignerCertificate.Subject
if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch "O=Microsoft Corporation") { "NOT installing: signature check failed"; return }
$p = Start-Process msiexec.exe -ArgumentList "/i", "`"$msi`"", "/quiet", "/norestart" -Wait -PassThru
"msiexec exit: " + $p.ExitCode
"restarting"
shutdown.exe /r /t 3
