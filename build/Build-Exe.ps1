#Requires -Version 5.0
<#
.SYNOPSIS
    Builds IIS-ThreatScanner.exe (dashboard) and IIS-ThreatScanner-Console.exe (console / Server
    Core / RMM) from IIS-ThreatScanner.ps1 with PS2EXE, and optionally Authenticode-signs both.

.DESCRIPTION
    PS2EXE (https://github.com/MScholtes/PS2EXE, PowerShell Gallery module "ps2exe") compiles a
    small .NET host that embeds the script and runs it in-process with Windows PowerShell 5.1.
    Both executables:
      * request Administrator rights (UAC prompt) through their manifest
      * carry the EMN Security icon and version information from the script
      * pass command-line arguments to the script (for example -NoGui -DaysBack 10)
    The dashboard build has no console window. Use the Console build on Server Core and in
    scheduled tasks or RMM tools: it writes to the console and returns the scanner exit code.

.PARAMETER OutputDir
    Where to write the executables. Default: ..\dist next to this script.

.PARAMETER CertThumbprint
    Thumbprint of a code-signing certificate in Cert:\CurrentUser\My or Cert:\LocalMachine\My.
    If omitted and exactly one code-signing certificate is found in CurrentUser\My, it is used.
    Use -NoSign to skip signing.

.PARAMETER TimestampServer
    RFC 3161 timestamp URL from your certificate authority. Default: DigiCert.

.PARAMETER NoSign
    Build without signing (for example in CI).

.EXAMPLE
    .\build\Build-Exe.ps1
    Builds both executables into .\dist and signs them with your code-signing certificate.

.EXAMPLE
    .\build\Build-Exe.ps1 -CertThumbprint 0123456789ABCDEF0123456789ABCDEF01234567
#>
[CmdletBinding()]
param(
    [string]$OutputDir,
    [string]$CertThumbprint,
    [string]$TimestampServer = 'http://timestamp.digicert.com',
    [switch]$NoSign
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Path $PSScriptRoot -Parent
if (-not $OutputDir) { $OutputDir = Join-Path $root 'dist' }
$source = Join-Path $root 'IIS-ThreatScanner.ps1'
$icon = Join-Path $root 'brands\emnsecurity\favicon.ico'

if (-not (Test-Path -LiteralPath $source)) { throw "Scanner script not found: $source" }
if (-not (Test-Path -LiteralPath $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null }

# ---- PS2EXE module ----
if (-not (Get-Module -ListAvailable -Name ps2exe)) {
    Write-Host 'Installing the ps2exe module from the PowerShell Gallery (current user)...' -ForegroundColor Cyan
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    if (-not (Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue)) {
        Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Scope CurrentUser -Force | Out-Null
    }
    Install-Module -Name ps2exe -MinimumVersion 1.0.13 -Scope CurrentUser -Repository PSGallery -Force -AllowClobber
}
Import-Module ps2exe
$ps2exe = Get-Command -Name Invoke-ps2exe
Write-Host ('Using ps2exe {0}' -f (Get-Module ps2exe).Version) -ForegroundColor DarkGray

# ---- Version from the script ----
$text = [IO.File]::ReadAllText($source)
$ver = '1.0.0'
if ($text -match "\`$ScannerVersion\s*=\s*'(\d+\.\d+\.\d+)'") { $ver = $Matches[1] }
$fileVersion = $ver + '.0'

function Invoke-Build {
    param([string]$OutFile, [bool]$NoConsole, [string]$Title)
    $p = @{
        inputFile    = $source
        outputFile   = $OutFile
        requireAdmin = $true
        title        = $Title
        description  = 'Read-only audit for NemesIIS (CVE-2026-142748), IIS2Bleed (CVE-2026-145705) and CVE-2026-105519'
        product      = 'IIS Threat Scanner'
        company      = 'EMN Security LLC'
        copyright    = ('(c) {0} EMN Security LLC' -f (Get-Date).Year)
        version      = $fileVersion
    }
    if ($NoConsole) { $p.noConsole = $true }
    if (Test-Path -LiteralPath $icon) { $p.iconFile = $icon }
    foreach ($opt in @('DPIAware', 'winFormsDPIAware', 'STA')) {
        if ($ps2exe.Parameters.ContainsKey($opt)) { $p[$opt] = $true }
    }
    if (Test-Path -LiteralPath $OutFile) { Remove-Item -LiteralPath $OutFile -Force }
    Invoke-ps2exe @p | Out-Null
    if (-not (Test-Path -LiteralPath $OutFile)) { throw "Build failed: $OutFile was not created." }
    Write-Host ('Built {0}' -f $OutFile) -ForegroundColor Green
}

$guiExe = Join-Path $OutputDir 'IIS-ThreatScanner.exe'
$cliExe = Join-Path $OutputDir 'IIS-ThreatScanner-Console.exe'
Invoke-Build -OutFile $guiExe -NoConsole $true  -Title 'IIS Threat Scanner'
Invoke-Build -OutFile $cliExe -NoConsole $false -Title 'IIS Threat Scanner (console)'

# ---- Signing ----
if ($NoSign) {
    Write-Host 'Not signed (-NoSign). Sign before distributing.' -ForegroundColor Yellow
} else {
    $cert = $null
    if ($CertThumbprint) {
        $cert = Get-ChildItem -Path Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert | Where-Object { $_.Thumbprint -eq $CertThumbprint } | Select-Object -First 1
        if (-not $cert) { throw "Code-signing certificate $CertThumbprint not found in CurrentUser\My or LocalMachine\My." }
    } else {
        $certs = @(Get-ChildItem -Path Cert:\CurrentUser\My -CodeSigningCert | Where-Object { $_.NotAfter -gt (Get-Date) })
        if ($certs.Count -eq 1) { $cert = $certs[0] }
        elseif ($certs.Count -gt 1) { throw ('More than one code-signing certificate found. Pass -CertThumbprint. Candidates: ' + (($certs | ForEach-Object { $_.Thumbprint + ' (' + $_.Subject + ')' }) -join '; ')) }
    }
    if (-not $cert) {
        Write-Host 'No code-signing certificate found: executables are NOT signed. Use -CertThumbprint, or -NoSign to silence this.' -ForegroundColor Yellow
    } else {
        foreach ($f in @($guiExe, $cliExe)) {
            $sig = Set-AuthenticodeSignature -FilePath $f -Certificate $cert -HashAlgorithm SHA256 -TimestampServer $TimestampServer
            Write-Host ('Signed {0}: {1}' -f (Split-Path $f -Leaf), $sig.Status) -ForegroundColor $(if ($sig.Status -eq 'Valid') { 'Green' } else { 'Yellow' })
        }
    }
}

Write-Host ''
Get-ChildItem -LiteralPath $OutputDir -Filter '*.exe' | ForEach-Object {
    Write-Host ('{0}  {1:N0} KB  SHA256 {2}' -f $_.Name, ($_.Length / 1KB), (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash)
}
