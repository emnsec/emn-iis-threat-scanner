@echo off
rem Launches the IIS Threat Scanner dashboard with Windows PowerShell 5.x.
rem AllSigned applies to this process only: the script must carry a valid, trusted signature.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -STA -ExecutionPolicy AllSigned -File "%~dp0IIS-ThreatScanner.ps1" %*
