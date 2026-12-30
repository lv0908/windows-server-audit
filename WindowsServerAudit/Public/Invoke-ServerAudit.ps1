function Invoke-ServerAudit {
    <#
    .SYNOPSIS
    Runs a read-only health and patch audit on one or more Windows servers.

    .DESCRIPTION
    Collects data on each server and returns one finding per item checked,
    each with a status of Pass, Warning, Fail, Info or Error.

    Checks:
      Services       Services set to start automatically that are not running.
      Disk           Free space on each fixed disk.
      PendingReboot  Reboot flags from Windows Update, servicing, file renames
                     and computer renames.
      Patches        Date of the last installed update, and updates waiting to
                     install from the server's last Windows Update scan.
      Uptime         Days since last boot, with the OS name and version.
      Apache         Apache HTTP Server installs and their versions.
      Tomcat         Apache Tomcat installs and their versions.
      Certificates   Certificates in LocalMachine\My that expired or expire soon.

    Remote servers are reached with PowerShell remoting (WinRM). The local
    computer is audited directly without remoting. Nothing on the servers is
    changed: the module only reads WMI/CIM classes, the registry, files and
    the certificate store.

    .PARAMETER ComputerName
    Servers to audit. Accepts pipeline input, including objects with a
    ComputerName, Name or Server property such as rows from Import-Csv.
    Defaults to the local computer.

    .PARAMETER Credential
    Credential for PowerShell remoting. Not used for the local computer.

    .PARAMETER Check
    Checks to run. Defaults to all of them.

    .PARAMETER ExcludeService
    Service names (wildcards allowed) to ignore in the Services check. The
    default list holds services that are set to Automatic but normally stop
    on their own, such as update helpers. Pass @() to report every one.

    .PARAMETER ApacheMinimumVersion
    Lowest Apache version you accept for each major.minor line, for example
    '2.4.62'. An install below it is reported as Fail.

    .PARAMETER TomcatMinimumVersion
    Lowest Tomcat version you accept for each line, for example
    '9.0.98', '10.1.34'. Each install is compared with the entry for its own
    major.minor line.

    .PARAMETER ApacheSearchPath
    Folders to search for httpd.exe in addition to installed services.

    .PARAMETER TomcatSearchPath
    Folders to search for lib\catalina.jar in addition to installed services.

    .PARAMETER SkipUpdateSearch
    Skips asking Windows Update Agent for updates waiting to install.

    .PARAMETER OnlineUpdateSearch
    Lets Windows Update Agent contact Windows Update or WSUS for the search.
    By default the search uses the result of the server's last scan.

    .EXAMPLE
    Invoke-ServerAudit

    Audits the local computer with all checks.

    .EXAMPLE
    Import-Csv .\servers.csv | Invoke-ServerAudit -Credential (Get-Credential) |
        Export-ServerAuditReport -Path .\audit.html

    Audits every server in a CSV with a ComputerName column and writes an
    HTML report.

    .EXAMPLE
    Invoke-ServerAudit -ComputerName app01, app02 -Check Apache, Tomcat `
        -ApacheMinimumVersion 2.4.62 -TomcatMinimumVersion 9.0.98, 10.1.34 |
        Where-Object Status -eq 'Fail'

    Lists Apache and Tomcat installs that are older than the versions given.
    #>
    [CmdletBinding()]
    [OutputType('WindowsServerAudit.Finding')]
    param(
        [Parameter(Position = 0, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [Alias('CN', 'Name', 'Server')]
        [string[]] $ComputerName = @('localhost'),

        [System.Management.Automation.PSCredential]
        [System.Management.Automation.Credential()]
        $Credential = [System.Management.Automation.PSCredential]::Empty,

        [ValidateSet('Services', 'Disk', 'PendingReboot', 'Patches', 'Uptime', 'Apache', 'Tomcat', 'Certificates')]
        [string[]] $Check = @('Services', 'Disk', 'PendingReboot', 'Patches', 'Uptime', 'Apache', 'Tomcat', 'Certificates'),

        [ValidateRange(1, 99)] [int] $DiskWarningPercent = 20,
        [ValidateRange(0, 99)] [int] $DiskCriticalPercent = 10,
        [ValidateRange(1, 3650)] [int] $PatchWarningDays = 35,
        [ValidateRange(1, 3650)] [int] $UptimeWarningDays = 90,
        [ValidateRange(0, 3650)] [int] $CertificateWarningDays = 30,

        [AllowEmptyCollection()]
        [string[]] $ExcludeService = @(
            'gupdate', 'gupdatem', 'GoogleUpdater*', 'edgeupdate', 'edgeupdatem',
            'MicrosoftEdgeElevationService', 'MapsBroker', 'sppsvc', 'RemoteRegistry',
            'TrustedInstaller', 'tiledatamodelsvc', 'CDPSvc', 'ShellHWDetection',
            'WbioSrvc', 'BITS', 'UsoSvc', 'wuauserv', 'clr_optimization_*',
            'IntelAudioService', 'OneSyncSvc*', 'CDPUserSvc*'
        ),

        [string[]] $ApacheMinimumVersion = @(),
        [string[]] $TomcatMinimumVersion = @(),

        [string[]] $ApacheSearchPath = @('C:\Apache24', 'C:\Apache', 'C:\Program Files\Apache Software Foundation'),
        [string[]] $TomcatSearchPath = @('C:\Program Files\Apache Software Foundation', 'C:\Tomcat'),

        [switch] $SkipUpdateSearch,
        [switch] $OnlineUpdateSearch,

        [ValidateRange(1, 256)] [int] $ThrottleLimit = 32
    )

    begin {
        if ($DiskCriticalPercent -ge $DiskWarningPercent) {
            throw "DiskCriticalPercent ($DiskCriticalPercent) must be lower than DiskWarningPercent ($DiskWarningPercent)."
        }
        foreach ($v in @($ApacheMinimumVersion) + @($TomcatMinimumVersion)) {
            $parsed = $null
            if (-not [version]::TryParse($v, [ref] $parsed)) {
                throw "'$v' is not a version number such as 9.0.98."
            }
        }
        $targets = New-Object System.Collections.Generic.List[string]
    }

    process {
        foreach ($name in $ComputerName) {
            if ($name -and $name.Trim()) { $targets.Add($name.Trim()) }
        }
    }

    end {
        $options = @{
            Check              = [string[]] $Check
            ExcludeService     = [string[]] $ExcludeService
            ApacheSearchPath   = [string[]] $ApacheSearchPath
            TomcatSearchPath   = [string[]] $TomcatSearchPath
            SkipUpdateSearch   = [bool] $SkipUpdateSearch
            OnlineUpdateSearch = [bool] $OnlineUpdateSearch
        }
        $threshold = @{
            DiskWarningPercent     = $DiskWarningPercent
            DiskCriticalPercent    = $DiskCriticalPercent
            PatchWarningDays       = $PatchWarningDays
            UptimeWarningDays      = $UptimeWarningDays
            CertificateWarningDays = $CertificateWarningDays
            ApacheMinimumVersion   = [string[]] $ApacheMinimumVersion
            TomcatMinimumVersion   = [string[]] $TomcatMinimumVersion
        }
        $useCredential = $Credential -ne [System.Management.Automation.PSCredential]::Empty

        $seen = @{}
        $local = New-Object System.Collections.Generic.List[string]
        $remote = New-Object System.Collections.Generic.List[string]
        foreach ($name in $targets) {
            if ($seen.ContainsKey($name.ToLowerInvariant())) { continue }
            $seen[$name.ToLowerInvariant()] = $true
            if (-not $useCredential -and (Test-WsaLocalComputer -ComputerName $name)) { $local.Add($name) }
            else { $remote.Add($name) }
        }

        foreach ($name in $local) {
            Write-Verbose "Auditing $name locally"
            $raw = Invoke-WsaCollector -Options $options
            ConvertTo-WsaFinding -Raw $raw -ComputerName $raw.ComputerName -Threshold $threshold
        }

        if ($remote.Count -eq 0) { return }

        Write-Verbose ("Auditing {0} remote server(s): {1}" -f $remote.Count, ($remote -join ', '))
        $invokeParams = @{
            ComputerName  = $remote.ToArray()
            ScriptBlock   = Get-WsaRemoteScriptBlock
            ArgumentList  = @(, $options)
            ThrottleLimit = $ThrottleLimit
            # Continue so one unreachable server never stops the others, even
            # when the caller runs with -ErrorAction Stop.
            ErrorAction   = 'Continue'
        }
        if ($useCredential) { $invokeParams.Credential = $Credential }

        # Connection errors come back on the error stream. 2>&1 keeps them
        # with the results so each one can be matched to its server.
        $output = @(Invoke-Command @invokeParams 2>&1)
        $remoteErrors = @($output | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
        $rawResults = @($output | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] })

        foreach ($name in $remote) {
            $raw = $rawResults | Where-Object { $_.PSComputerName -eq $name } | Select-Object -First 1
            if ($raw) {
                ConvertTo-WsaFinding -Raw $raw -ComputerName $name -Threshold $threshold
                continue
            }
            $message = 'No data returned'
            foreach ($err in @($remoteErrors)) {
                if ($null -eq $err) { continue }
                $origin = $null
                if ($err.PSObject.Properties['OriginInfo'] -and $err.OriginInfo) { $origin = $err.OriginInfo.PSComputerName }
                if (($err.TargetObject -is [string] -and $err.TargetObject -eq $name) -or ($origin -eq $name) -or ("$err" -like "*$name*")) {
                    $message = ("$err" -replace '\s+', ' ').Trim()
                    break
                }
            }
            New-WsaFinding -ComputerName $name -Check 'Connection' -Status Error -Detail $message
        }
    }
}

function Test-WsaLocalComputer {
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [string] $ComputerName)
    $short = ($ComputerName -split '\.')[0]
    $names = @('localhost', '.', '127.0.0.1', '::1', [System.Environment]::MachineName)
    return ($names -contains $ComputerName) -or ($short -eq [System.Environment]::MachineName)
}

function Get-WsaRemoteScriptBlock {
    # Builds the script block sent to each server: the collector functions
    # followed by a call to Invoke-WsaCollector.
    [CmdletBinding()]
    [OutputType([scriptblock])]
    param()
    $text = New-Object System.Text.StringBuilder
    $null = $text.AppendLine('param([hashtable] $Options)')
    foreach ($name in Get-WsaCollectorFunctionName) {
        $definition = (Get-Command -Name $name -CommandType Function).Definition
        $null = $text.AppendLine("function $name {").AppendLine($definition).AppendLine('}')
    }
    $null = $text.AppendLine('Invoke-WsaCollector -Options $Options')
    [scriptblock]::Create($text.ToString())
}
