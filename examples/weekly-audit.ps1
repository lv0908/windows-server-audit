<#
Audits the servers listed in servers.csv and writes a dated HTML and CSV
report to .\reports. Run it from a machine that can reach the servers over
PowerShell remoting (WinRM, port 5985 or 5986).

    .\weekly-audit.ps1 -Credential (Get-Credential)
#>
[CmdletBinding()]
param(
    [string] $ServerList = (Join-Path -Path $PSScriptRoot -ChildPath 'servers.csv'),
    [string] $OutputFolder = (Join-Path -Path $PSScriptRoot -ChildPath 'reports'),
    [System.Management.Automation.PSCredential]
    [System.Management.Automation.Credential()]
    $Credential = [System.Management.Automation.PSCredential]::Empty
)

Import-Module (Join-Path -Path $PSScriptRoot -ChildPath '../WindowsServerAudit/WindowsServerAudit.psd1')

$auditParams = @{
    ApacheMinimumVersion = '2.4.62'
    TomcatMinimumVersion = '9.0.98', '10.1.34', '11.0.2'
}
if ($Credential -ne [System.Management.Automation.PSCredential]::Empty) { $auditParams.Credential = $Credential }

$findings = Import-Csv -Path $ServerList | Invoke-ServerAudit @auditParams

$stamp = Get-Date -Format 'yyyy-MM-dd'
$findings | Export-ServerAuditReport -Path (Join-Path -Path $OutputFolder -ChildPath "audit-$stamp.html") -Title "Server audit $stamp"
$findings | Export-ServerAuditReport -Path (Join-Path -Path $OutputFolder -ChildPath "audit-$stamp.csv")

# Show only what needs attention.
$findings | Where-Object Status -in 'Fail', 'Error', 'Warning' | Format-Table -AutoSize
