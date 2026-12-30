<#
Builds docs/sample-report.html and docs/sample-output.txt from made-up data,
so the README can show real output without any real server names.
#>
[CmdletBinding()]
param()

$root = Split-Path -Path $PSScriptRoot -Parent
Import-Module (Join-Path -Path $root -ChildPath 'WindowsServerAudit/WindowsServerAudit.psd1') -Force

$now = [datetime] '2026-12-30T09:00:00'
function Get-SampleResult { param($Check, $Data, $ErrorMessage) [pscustomobject]@{ Check = $Check; Data = $Data; Error = $ErrorMessage } }

$servers = @(
    [pscustomobject]@{
        ComputerName = 'web01'; CollectedAt = $now
        Results      = @(
            Get-SampleResult 'Services' @()
            Get-SampleResult 'Disk' @(
                [pscustomobject]@{ Drive = 'C:'; SizeGB = 80; FreeGB = 31.2; FreePercent = 39 }
                [pscustomobject]@{ Drive = 'D:'; SizeGB = 200; FreeGB = 14.6; FreePercent = 7.3 }
            )
            Get-SampleResult 'PendingReboot' ([pscustomobject]@{ RebootPending = $true; Reasons = @('Windows Update') })
            Get-SampleResult 'Patches' ([pscustomobject]@{ LastInstalledOn = [datetime] '2026-12-11'; LastHotfixId = 'KB5048661'; UpdateSearched = $true; PendingUpdates = @(); SearchError = $null })
            Get-SampleResult 'Uptime' ([pscustomobject]@{ OperatingSystem = 'Microsoft Windows Server 2022 Standard'; Version = '10.0.20348'; LastBootUpTime = $now.AddDays(-19.2) })
            Get-SampleResult 'Apache' @([pscustomobject]@{ Path = 'C:\Apache24\bin\httpd.exe'; ServiceName = 'Apache2.4'; ServiceState = 'Running'; Version = '2.4.58'; Error = $null })
            Get-SampleResult 'Tomcat' @()
            Get-SampleResult 'Certificates' @(
                [pscustomobject]@{ Subject = 'CN=web01.example.local'; Thumbprint = '3F9A1C0E7B'; NotAfter = $now.AddDays(12) }
                [pscustomobject]@{ Subject = 'CN=www.example.com'; Thumbprint = '9B22D4A611'; NotAfter = $now.AddDays(240) }
            )
        )
    }
    [pscustomobject]@{
        ComputerName = 'app01'; CollectedAt = $now
        Results      = @(
            Get-SampleResult 'Services' @([pscustomobject]@{ Name = 'Tomcat9'; DisplayName = 'Apache Tomcat 9.0 Tomcat9'; State = 'Stopped'; Delayed = $false; ExitCode = 1 })
            Get-SampleResult 'Disk' @([pscustomobject]@{ Drive = 'C:'; SizeGB = 120; FreeGB = 21.5; FreePercent = 17.9 })
            Get-SampleResult 'PendingReboot' ([pscustomobject]@{ RebootPending = $false; Reasons = @() })
            Get-SampleResult 'Patches' ([pscustomobject]@{ LastInstalledOn = [datetime] '2026-10-15'; LastHotfixId = 'KB5044281'; UpdateSearched = $true; SearchError = $null; PendingUpdates = @(
                        [pscustomobject]@{ Title = '2026-12 Cumulative Update'; KB = 'KB5048654'; Severity = 'Critical' }
                        [pscustomobject]@{ Title = '2026-12 .NET Framework update'; KB = 'KB5048715'; Severity = '' }
                    ) })
            Get-SampleResult 'Uptime' ([pscustomobject]@{ OperatingSystem = 'Microsoft Windows Server 2019 Standard'; Version = '10.0.17763'; LastBootUpTime = $now.AddDays(-104.5) })
            Get-SampleResult 'Apache' @()
            Get-SampleResult 'Tomcat' @([pscustomobject]@{ Path = 'C:\Program Files\Apache Software Foundation\Tomcat 9.0'; ServiceName = 'Tomcat9'; ServiceState = 'Stopped'; Version = '9.0.85'; Error = $null })
            Get-SampleResult 'Certificates' @([pscustomobject]@{ Subject = 'CN=app01.example.local'; Thumbprint = 'C41E77B209'; NotAfter = $now.AddDays(-4) })
        )
    }
)

$threshold = @{
    DiskWarningPercent = 20; DiskCriticalPercent = 10; PatchWarningDays = 35; UptimeWarningDays = 90
    CertificateWarningDays = 30; ApacheMinimumVersion = @('2.4.62'); TomcatMinimumVersion = @('9.0.98', '10.1.34')
}

$findings = InModuleScope WindowsServerAudit -Parameters @{ Servers = $servers; Threshold = $threshold; Now = $now } {
    param($Servers, $Threshold, $Now)
    foreach ($raw in $Servers) { ConvertTo-WsaFinding -Raw $raw -ComputerName $raw.ComputerName -Threshold $Threshold -Now $Now }
    $unreachable = 'app02'
    New-WsaFinding -ComputerName $unreachable -Check 'Connection' -Status Error -Detail '[app02] Connecting to remote server app02 failed with the following error message : WinRM cannot complete the operation.'
}

$docs = Join-Path -Path $root -ChildPath 'docs'
$findings | Export-ServerAuditReport -Path (Join-Path -Path $docs -ChildPath 'sample-report.html') -Title 'Server audit 2026-12-30'
$table = $findings | Format-Table -AutoSize -Wrap | Out-String -Width 200
$lines = $table -split "`r?`n" | ForEach-Object { $_.TrimEnd() }
[System.IO.File]::WriteAllText((Join-Path -Path $docs -ChildPath 'sample-output.txt'), (($lines -join "`n").Trim() + "`n"))
