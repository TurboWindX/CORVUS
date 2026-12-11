@echo off
rem Runs the guest setup and keeps a log. Asks for elevation itself when started without it.
fltmc >nul 2>&1
if errorlevel 1 (
  powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& 'C:\th\Setup-Guest.ps1' -PublicKey (Get-Content 'C:\th\th-vpn-vm_ed25519.pub') *>&1 | Tee-Object -FilePath 'C:\th\setup.log'"
echo.
echo Finished. This window can be closed.
timeout /t 60
