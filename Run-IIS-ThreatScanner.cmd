@echo off
rem Launches the IIS Threat Scanner dashboard with Windows PowerShell 5.x.
rem The EMN Security edition is not code-signed, so this launcher sets the execution policy to
rem Bypass for this one PowerShell process only. Nothing on the computer is changed.
rem Check IIS-ThreatScanner.ps1 against SHA256SUMS.txt from the release before you run it.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -STA -ExecutionPolicy Bypass -File "%~dp0IIS-ThreatScanner.ps1" %*
