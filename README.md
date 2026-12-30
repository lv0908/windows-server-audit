# windows-server-audit

[![CI](https://github.com/lv0908/windows-server-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/lv0908/windows-server-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

`WindowsServerAudit` is a PowerShell module that checks the health and patch
state of Windows servers and writes the results to the console, CSV, JSON or
an HTML report. It only reads: nothing on the servers is changed.

It checks:

| Check | What it looks at | Status rules (defaults) |
|---|---|---|
| `Services` | Services set to Automatic that are not running | Fail for each one. A list of services that normally stop on their own is excluded. |
| `Disk` | Free space on every fixed disk (`Win32_LogicalDisk`) | Warning below 20% free, Fail below 10% |
| `PendingReboot` | Windows Update and servicing reboot flags, pending file renames, pending computer rename | Warning when any flag is set |
| `Patches` | Last installed update (`Win32_QuickFixEngineering`) and updates waiting to install (Windows Update Agent, search only) | Warning when the last update is older than 35 days. Warning for waiting updates, Fail if any is Critical or Important |
| `Uptime` | Last boot time, OS name and build | Warning after 90 days |
| `Apache` | Apache HTTP Server installs found from services and common folders, version from `httpd.exe` | Fail when older than the minimum you set, Info otherwise |
| `Tomcat` | Apache Tomcat installs found from services and common folders, version from `RELEASE-NOTES` or `lib\catalina.jar` | Fail when older than the minimum you set for that line (9.0, 10.1, 11.0) |
| `Certificates` | Certificates in `LocalMachine\My` | Fail when expired, Warning within 30 days |

Every threshold is a parameter.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7 on the machine that runs the audit.
- PowerShell remoting (WinRM) to each remote server, and an account that can
  read WMI/CIM, the registry and the certificate store there (usually a local
  administrator). The local computer is audited without remoting.
- Nothing has to be installed on the servers. The checks are sent with
  `Invoke-Command` each time.

## Quick start

```powershell
git clone https://github.com/lv0908/windows-server-audit.git
cd windows-server-audit
Import-Module ./WindowsServerAudit/WindowsServerAudit.psd1

# Audit this computer
Invoke-ServerAudit

# Audit several servers and save an HTML report
Invoke-ServerAudit -ComputerName web01, app01, app02 -Credential (Get-Credential) |
    Export-ServerAuditReport -Path ./audit.html
```

Read the server list from a CSV with a `ComputerName` column:

```powershell
Import-Csv ./examples/servers.csv | Invoke-ServerAudit | Export-ServerAuditReport -Path ./audit.csv
```

Show only what needs attention:

```powershell
Invoke-ServerAudit -ComputerName web01, app01 | Where-Object Status -in 'Fail', 'Error', 'Warning'
```

Check Apache and Tomcat against the versions you consider patched:

```powershell
Invoke-ServerAudit -ComputerName web01, app01 -Check Apache, Tomcat `
    -ApacheMinimumVersion 2.4.62 `
    -TomcatMinimumVersion 9.0.98, 10.1.34, 11.0.2
```

`examples/weekly-audit.ps1` puts these together: it reads `servers.csv`, audits
every server and writes a dated HTML and CSV report.

## Sample output

From `tools/New-SampleReport.ps1`, which runs the real evaluation code on
made-up server data (shortened here):

```text
ComputerName Check         Status  Item                                Detail
------------ -----         ------  ----                                ------
web01        Services      Pass                                        All automatic services are running
web01        Disk          Pass    C:                                  31.2 GB free of 80 GB (39%)
web01        Disk          Fail    D:                                  14.6 GB free of 200 GB (7.3%)
web01        PendingReboot Warning                                     Reboot pending: Windows Update
web01        Patches       Pass    Last update installed               KB5048661 installed on 2026-12-11 (19 days ago)
web01        Patches       Pass    Pending updates                     No updates waiting to install
web01        Apache        Fail    Apache 2.4.58                       Older than the minimum 2.4.62. C:\Apache24\bin\httpd.exe (service Apache2.4, Running)
web01        Certificates  Warning CN=web01.example.local              Expires 2027-01-11 (12 days left), thumbprint 3F9A1C0E7B
app01        Services      Fail    Apache Tomcat 9.0 Tomcat9 (Tomcat9) Start type Automatic, state Stopped, exit code 1
app01        Patches       Fail    Pending updates                     2 update(s) waiting, 1 Critical or Important: KB5048654, KB5048715
app01        Uptime        Warning                                     104.5 days since boot at 2026-09-16 21:00. Microsoft Windows Server 2019 Standard 10.0.17763
app01        Tomcat        Fail    Tomcat 9.0.85                       Older than the minimum 9.0.98. C:\Program Files\Apache Software Foundation\Tomcat 9.0 (service Tomcat9, Stopped)
app01        Certificates  Fail    CN=app01.example.local              Expired on 2026-12-26, thumbprint C41E77B209
app02        Connection    Error                                       [app02] Connecting to remote server app02 failed with the following error message : WinRM cannot complete the operation.
```

The full output is in [docs/sample-output.txt](docs/sample-output.txt) and the
HTML version is [docs/sample-report.html](docs/sample-report.html). The HTML
report has a summary table with the count of each status per server, then each
server's findings with the worst first.

Each CI run on GitHub Actions also audits the Windows runner itself and keeps
the HTML and JSON report as the `runner-audit` build artifact.

## Output

`Invoke-ServerAudit` returns one object per finding:

| Property | Example |
|---|---|
| `ComputerName` | `app01` |
| `Check` | `Disk`, `Services`, ... or `Connection` when the server could not be reached |
| `Status` | `Pass`, `Warning`, `Fail`, `Info`, `Error` |
| `Item` | `C:`, a service name, a certificate subject |
| `Detail` | Plain text explanation |
| `Value` | The number or version behind the status (free %, days, version) |
| `CollectedAt` | Time the data was read on the server |

A server that cannot be reached gives one `Connection` / `Error` finding and
the rest of the audit carries on. A check that fails on a server (for example
access denied) gives an `Error` finding for that check only.

`Export-ServerAuditReport -Path <file>` picks the format from the extension
(`.csv`, `.json`, `.html`), or use `-Format`.

## Parameters

| Parameter | Default | Notes |
|---|---|---|
| `-ComputerName` | local computer | Pipeline input works, including `Import-Csv` rows with `ComputerName`, `Name` or `Server` |
| `-Credential` | current user | Used for remoting only |
| `-Check` | all | Any of `Services`, `Disk`, `PendingReboot`, `Patches`, `Uptime`, `Apache`, `Tomcat`, `Certificates` |
| `-DiskWarningPercent` / `-DiskCriticalPercent` | 20 / 10 | |
| `-PatchWarningDays` | 35 | Age of the last installed update |
| `-UptimeWarningDays` | 90 | |
| `-CertificateWarningDays` | 30 | |
| `-ExcludeService` | update helpers and other services that stop on their own | Wildcards allowed. `@()` reports every stopped automatic service |
| `-ApacheMinimumVersion` | none | One per line, for example `2.4.62` |
| `-TomcatMinimumVersion` | none | One per line, for example `9.0.98, 10.1.34` |
| `-ApacheSearchPath` | `C:\Apache24`, `C:\Apache`, `C:\Program Files\Apache Software Foundation` | Searched for `httpd.exe` besides installed services |
| `-TomcatSearchPath` | `C:\Program Files\Apache Software Foundation`, `C:\Tomcat` | Searched for `lib\catalina.jar` besides installed services |
| `-SkipUpdateSearch` | off | Skips the Windows Update Agent search |
| `-OnlineUpdateSearch` | off | Lets the search contact Windows Update or WSUS. By default it uses the server's last scan |
| `-ThrottleLimit` | 32 | Servers audited at the same time |

Full help: `Get-Help Invoke-ServerAudit -Full`.

## How it works

The module has two parts:

- **Collectors** (`WindowsServerAudit/Private/Collector.ps1`) run on the
  server. `Invoke-ServerAudit` copies their definitions into one script block
  and sends it to all servers with a single `Invoke-Command`, so the servers
  need no module installed. They return raw data only.
- **Evaluation** (`Private/Evaluate.ps1`) runs on your machine and turns the raw
  data into findings using the thresholds you passed. Changing a threshold
  never changes what runs on the servers.

All system calls go through small wrapper functions (`Get-WsaSys*`), which the
tests mock. That is how the test suite runs on Linux too.

### Read-only by design

`tests/ReadOnly.Tests.ps1` parses the script block that is sent to servers and
fails the build if it calls any command or .NET/COM method that is not on an
allow list (`Get-CimInstance`, `Get-ItemProperty`, `Get-ChildItem`,
`Get-Content`, the Windows Update searcher and a few in-memory helpers). The
update search uses `CreateUpdateSearcher().Search()` only; the downloader and
installer are never created. Apache versions are read from the file version of
`httpd.exe`, so no binary is run on the server.

## Development

```powershell
Install-Module Pester -MinimumVersion 5.5.0 -Scope CurrentUser
Install-Module PSScriptAnalyzer -Scope CurrentUser

Invoke-Pester ./tests -Output Detailed
Invoke-ScriptAnalyzer -Path . -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
```

CI runs on every push and pull request:

- PSScriptAnalyzer on Windows (errors and warnings fail the build)
- Pester on Windows PowerShell 5.1, PowerShell 7 on Windows and PowerShell 7 on
  Ubuntu. The Windows jobs also run `tests/Integration.Tests.ps1`, which audits
  the runner for real and runs the remote script block in a separate process
  with no module loaded.
- A real audit of the Windows runner, kept as a build artifact

## Licence

MIT. See [LICENSE](LICENSE).
