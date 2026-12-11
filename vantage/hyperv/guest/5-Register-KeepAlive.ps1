$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\wsl.exe" -Argument "-d Ubuntu-24.04 -u root --exec /bin/sleep infinity"
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\$env:USERNAME" -LogonType S4U -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName "TurboHarness WSL" -Description "Keeps the WSL distribution that runs the harness up from Windows start, without anyone signed in." -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | ForEach-Object { "task registered: " + $_.TaskName + " state " + $_.State }
"restarting to test a cold start"
shutdown.exe /r /t 3
