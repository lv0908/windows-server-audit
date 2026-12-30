@{
    RootModule           = 'WindowsServerAudit.psm1'
    ModuleVersion        = '0.1.0'
    GUID                 = '433259eb-13d9-4b17-8978-9ba45667bb29'
    Author               = 'lv0908'
    Copyright            = '(c) 2026 lv0908. MIT License.'
    Description          = 'Read-only audit of Windows servers: stopped automatic services, disk space, pending reboot, patch status, uptime, Apache and Tomcat versions and certificate expiry. Reports to the console, CSV, JSON or HTML.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FormatsToProcess     = @('WindowsServerAudit.Format.ps1xml')
    FunctionsToExport    = @('Invoke-ServerAudit', 'Export-ServerAuditReport')
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    PrivateData          = @{
        PSData = @{
            Tags       = @('Windows', 'WindowsServer', 'Audit', 'Patching', 'Apache', 'Tomcat', 'SRE', 'Operations')
            LicenseUri = 'https://github.com/lv0908/windows-server-audit/blob/main/LICENSE'
            ProjectUri = 'https://github.com/lv0908/windows-server-audit'
        }
    }
}
