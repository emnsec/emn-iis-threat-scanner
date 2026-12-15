# IIS Threat Scanner

**A free, read-only scanner from [EMN Security](https://emnsecurity.com).**

> **Use it only on systems you own or are authorized to assess.** The scanner reads configuration, logs and event data from the machines you point it at. It changes nothing on them.

A read-only PowerShell tool that checks one or many Windows machines for the December 2026 IIS / ASP.NET vulnerabilities and collects evidence of compromise.

| CVE | Name | What the scanner checks |
|---|---|---|
| CVE-2026-142748 | NemesIIS (.NET Framework / ASP.NET pre-auth RCE) | `System.Web.dll` version for .NET 4.x and 3.5 against the December 8 fixed builds, and whether classic ASP.NET is registered in IIS |
| CVE-2026-145705 | IIS2Bleed (HTTP.sys out-of-bounds read) | December 8 cumulative update (KB + OS build), HTTP/2 / HTTP/3 registry state, static `machineKey` values, 8.3 short names on `web.config` |
| CVE-2026-105519 | IIS path equivalence (exploited zero-day) | December 10 out-of-band update (KB + OS build, pending restart), sites that combine Forms authentication with `web.config` authorization rules |

The compromise hunt checks:
- `o_XXXXXX.txt` files in `Windows\Temp`
- new or changed script, binary and config files in every site's web root, including web-shell code
- the IIS worker process (`w3wp.exe`) starting shells or recon tools (Security event 4688 and Sysmon)
- `w3wp.exe` writing files (Sysmon)
- Microsoft Defender detections and unexpected restarts or crashes
- IIS and HTTPERR logs: NemesIIS request patterns, indicator IPs, path-equivalence variants, and 8.3 short-name probes followed by 206 Partial Content responses

**Read-only:** the scanner never changes configuration, deletes files or applies mitigations.

## Downloads: two releases

Each version is published as two releases on the **Releases** page. Both run the same scanner and give the same results; pick one.

| Release | Tag | Files | Choose it when |
|---|---|---|---|
| **Windows app (.exe)** | `v2.3.0-exe` | `IIS-ThreatScanner.exe` (dashboard), `IIS-ThreatScanner-Console.exe` (text only), `servers.example.txt`, `SHA256SUMS.txt` | **Most people.** Double-click, click **Yes** at the Administrator prompt |
| **PowerShell script** | `v2.3.0-ps` | `IIS-ThreatScanner-PowerShell-v2.3.0.zip` (the script, the launcher and the example list), the same files loose, `SHA256SUMS.txt` | Your EDR blocks PS2EXE files, or you want to read the code before running it. Extract the ZIP and double-click `Run-IIS-ThreatScanner.cmd` |

**Publishing the two releases** (Releases > **Draft a new release**, once for each):
1. Tag `v2.3.0-exe` (or `v2.3.0-ps`), **Create new tag on publish**, target `main`.
2. Title `IIS Threat Scanner 2.3.0 - Windows app (.exe)` (or `- PowerShell script`).
3. Paste the raw text of `docs/releases/v2.3.0-exe.md` (or `v2.3.0-ps.md`) as the description, and click **Publish release**.

The **Release** workflow reads the tag's ending (`-exe` or `-ps`), builds only that release's files, and attaches them. A tag with no ending, such as `v2.3.0`, still gets every file in one release.

## Requirements

- Windows PowerShell **5.0 or 5.1** (`powershell.exe`). Built-in on Windows 10/11 and Server 2016+. Server 2012 R2 needs WMF 5.1.
- Works with or without IIS installed, on Desktop Experience or Server Core (Server Core runs in console mode automatically).
- No dependency on the `WebAdministration` or `ServerManager` modules.
- Administrator rights on each target for complete results.
- Remote targets: WinRM (default) **or** the `C$` admin share plus RPC/WMI (automatic fallback).

## Quick start

Dashboard (scans this computer by default; add servers in the left pane):
```powershell
powershell.exe -NoProfile -File .\IIS-ThreatScanner.ps1
```
Or double-click `Run-IIS-ThreatScanner.cmd` (script release), or `IIS-ThreatScanner.exe` (Windows app release, or build it yourself: see **Building the EXE**).

Fleet audit from a server list, console only:
```powershell
.\IIS-ThreatScanner.ps1 -ServerListPath .\servers.txt -NoGui -DaysBack 10
```

Specific servers with alternate credentials:
```powershell
.\IIS-ThreatScanner.ps1 -ComputerName web01,web02 -Credential (Get-Credential) -NoGui
```

### Parameters

| Parameter | Default | Purpose |
|---|---|---|
| `-ComputerName` | this computer | One or more targets |
| `-ServerListPath` | none | Text file, one server per line (`#` comments allowed) |
| `-DaysBack` | Days since December 7, 2026 | Hunt window for logs, events and file changes. By default it starts the day before Microsoft released the fixes and grows by one each day (9 on December 15, 2026) |
| `-NoGui` | off | Console mode for RMM / scheduled tasks |
| `-OutputPrefix` | `.\IIS_Audit_<timestamp>` (console) | Report path prefix |
| `-Credential` | current user | WinRM, WMI/RPC and remote event logs |
| `-ThrottleLimit` | 16 | Parallel WinRM sessions |
| `-SkipLogScan` | off | Skip the IIS / HTTPERR log scan |
| `-TrustedScannerIP` | none | Your own scanners (addresses or IPv4 CIDR). Their requests are kept as Info and never raise a verdict |

### Outputs

| File | Contents |
|---|---|
| `<prefix>_Summary.csv` | One row per server: verdicts, versions, hit counts, top client IPs |
| `<prefix>_DetailedEvidence.csv` | One row per log line, process event, file change or detection (up to 200 rows per rule per server) |
| `<prefix>_Findings.csv` | Every check with its detail and recommendation |
| `<prefix>_Report.html` | Readable report for sharing |

Dashboard exports go to `C:\Users\Public\Documents\IIS-Audit\`.

### Exit codes (`-NoGui`)

| Code | Meaning |
|---|---|
| 0 | All servers OK |
| 1 | At least one server is vulnerable, needs a restart, or has items to review |
| 2 | Indicators of compromise or suspicious activity found |
| 3 | One or more servers unreachable or errored (and nothing worse) |

## How log hits are rated (false-positive control)

Internet-facing servers get probed constantly. A log line matching an exploit pattern means someone **tried**; it doesn't mean they got in. The scanner therefore rates each request by what the server did with it:

| Server response | Effect on severity |
|---|---|
| **2xx** (served) or **5xx** (reached the application and failed) | Full severity: the request got through |
| **3xx / 4xx** (redirected, refused, not found), or rejected by HTTP.sys (HTTPERR log) | One level lower. A failed exploit probe becomes Warning, and a failed config or path probe becomes Info |
| From a **trusted scanner IP** | Info, rule `Trusted_Scanner`. Indicator IPs are never trusted |
| **Exchange-style probes** (`/autodiscover/autodiscover.json`, `/owa/`, `/ecp/`, `/mapi/`, `/ews/`) | Rule `Other_Product_Probe`. Info unless the server answered with 2xx. These are mass-scanner checks for other products (for example ProxyShell), not these CVEs |

**Every match still appears in the DetailedEvidence CSV**, so nothing is hidden. Only answered requests count toward `IISLog_Hits`, `Top_Attacker_IPs` and the server's verdict, and a server reaches **SUSPICIOUS** only when an exploit-pattern request was actually answered. The log finding's detail shows the breakdown: how many were refused, how many came from trusted scanners, and how many were other-product probes.

**Add your own scanners** so your scheduled vulnerability scans don't show up as attacks:
- type them in the dashboard's **Trusted scanner IPs** box
- pass `-TrustedScannerIP 10.1.2.50,10.20.0.0/24`
- or set them permanently in `$TrustedScannerIPs` near the top of the script.

## Building the EXE

The repo builds two executables from the script with [PS2EXE](https://github.com/MScholtes/PS2EXE), an open-source module on the PowerShell Gallery:

| File | Use |
|---|---|
| `IIS-ThreatScanner.exe` | The dashboard. Double-click it; there is no console window. Asks for Administrator rights (UAC) |
| `IIS-ThreatScanner-Console.exe` | Server Core, scheduled tasks and RMM tools. Prints to the console and returns the exit codes above. Takes the same parameters, for example `IIS-ThreatScanner-Console.exe -NoGui -ServerListPath servers.txt -DaysBack 10` |

Both carry the EMN Security icon and the scanner version, and both pass command-line arguments to the script.

**Build on your workstation:**
```powershell
.\build\Build-Exe.ps1 -NoSign               # unsigned, like the published releases
.\build\Build-Exe.ps1                       # signs with your only code-signing certificate, if you have one
.\build\Build-Exe.ps1 -CertThumbprint <thumbprint>
```
The executables go to `dist\`, which Git ignores. The script prints a SHA256 hash for each one.

**Automatic build:** every push that changes the script triggers the **Build EXE** workflow on GitHub. It builds **unsigned** copies, which you can download from the run's **Artifacts** section on the repo's Actions tab. To sign them for your own organization:
```powershell
Set-AuthenticodeSignature .\IIS-ThreatScanner.exe -Certificate $cert -HashAlgorithm SHA256 -TimestampServer '<your CA timestamp URL>'
```

**Things to know before deploying the EXE:**
- **It is still PowerShell inside.** AMSI and EDR script controls (for example CrowdStrike Script Control) still inspect the embedded script.
- **Attackers use PS2EXE too,** so some EDR products flag unsigned PS2EXE binaries as suspicious. If your EDR blocks them, allow-list them by hash (from `SHA256SUMS.txt`), or use the PowerShell script release.
- **Rebuild after every script change.** The EXE carries a copy of the script from build time.
- **Use the Console EXE on Server Core.** The dashboard EXE shows any console output as pop-up boxes, which aren't readable there.

## How collection works

1. **This computer** is scanned directly.
2. **Remote servers** are scanned over WinRM in parallel. The audit code is sent as text and runs on each server, so nothing is installed.
3. **If WinRM fails**, the scanner falls back to `\\server\C$` for files, WMI `StdRegProv` for the registry, and remote event-log and hotfix queries over RPC. Defender checks are skipped in this mode.
4. Servers unreachable by both methods are reported as `UNREACHABLE`.

Patch state is decided by the **OS build revision (UBR)** first and installed KBs second, so later cumulative updates that replace the December packages still count as patched.

## Branding

The dashboard and HTML report carry the EMN Security logo, icon and colors. They're embedded as base64 in the `BRAND` region near the top of the script, so the script stays a single, signable ASCII file. The source files are in `brands/emnsecurity/`.

- **Unbranded build:** set `LogoBase64` and `IconBase64` to `''`. The scanner falls back to a plain navy header.
- **Your own branding:** replace the two base64 strings and the `Colors` values. To get a file's base64 text:
  ```powershell
  [Convert]::ToBase64String([IO.File]::ReadAllBytes('.\your-logo.png'))
  ```
- If you sign your copy, re-sign it after any change.

## Signing

**The EMN Security releases are not code-signed.** Check every download against the release's `SHA256SUMS.txt` (`Get-FileHash .\<file>`). Because of this:
- `Run-IIS-ThreatScanner.cmd` uses `-ExecutionPolicy Bypass` for its own PowerShell process only. It changes no setting on the computer.
- Windows SmartScreen may show **Windows protected your PC** for the .exe files: **More info** > **Run anyway**, or tick **Unblock** in the file's Properties first.

**Signing your own copy:** if your organization signs internal tools, the script is pure ASCII, so it can be signed without encoding problems:
```powershell
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Select-Object -First 1
Set-AuthenticodeSignature .\IIS-ThreatScanner.ps1 -Certificate $cert -HashAlgorithm SHA256 -TimestampServer '<your CA timestamp URL>'
```
- Re-sign after **every** edit.
- `.gitattributes` stops Git from changing line endings in the `.ps1` file, which would break the signature.
- To run without a prompt, put the signing certificate in each machine's **Trusted Publishers** store (Group Policy works).
- After signing, you can change `-ExecutionPolicy Bypass` in `Run-IIS-ThreatScanner.cmd` to `AllSigned`, so it refuses to run a modified script.

## Known limits

- **Patch data** comes from Microsoft's December 8 and 10, 2026 releases as published by 2026-12-11. Update `$PatchTable` and the NemesIIS thresholds if Microsoft revises them.
- **Server 2012 / 2012 R2 and Windows 11 23H2** are not in Microsoft's fixed-build lists. They are reported as `UNKNOWN - verify`.
- **Indicator IPs and `o_XXXXXX.txt` are unconfirmed.** They are community-reported indicators, not published by Microsoft. IP addresses can be reassigned, so treat a match as a lead to investigate, not proof. Edit `$IocIPs` at the top of the script to add your own or remove them.
- **Forms authentication check:** only reads `web.config` files under site paths. Inherited `applicationHost.config` settings and code-based checks such as `[Authorize]` are not evaluated.
- **Locked-down remote servers:** if a target enforces WDAC / AppLocker, WinRM sessions may run in Constrained Language mode, which limits some checks. The SMB/RPC fallback is not affected.
- **Remote IP addresses:** scanning a remote target by IP address over WinRM needs HTTPS or a TrustedHosts entry. Use host names where possible.
- **No indicators is not proof of safety.** It means nothing was found in the data available on each host.

## Disclaimer

This tool is provided **as is**, without warranty of any kind, express or implied, and **without support**. EMN Security accepts no responsibility or liability for any damage, loss, missed finding or other consequence of downloading or using it. You use it entirely at your own risk.

It helps you check patch status and look for signs of compromise. A clean result means nothing was found in the data available on each host; it is not proof that a host is secure or was never compromised. Always confirm patch levels against the Microsoft Security Update Guide, and follow your own incident-response process if you find indicators.

No support is offered: bug reports, questions and feature requests are not accepted.
