# Functions in this file run on the audited server.
#
# Invoke-ServerAudit copies their definitions into the script block that it
# sends over PowerShell remoting, so they must:
#   - work on Windows PowerShell 5.1 as well as PowerShell 7
#   - call only other functions listed in Get-WsaCollectorFunctionName
#   - only read. A test checks this file for cmdlets and methods that change
#     a system (see tests/ReadOnly.Tests.ps1).
#
# The Get-WsaSys* functions are thin wrappers around system calls so that the
# tests can mock them on any operating system.

function Get-WsaSysCimInstance {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $ClassName,
        [string] $Filter
    )
    $params = @{ ClassName = $ClassName; ErrorAction = 'Stop' }
    if ($Filter) { $params.Filter = $Filter }
    Get-CimInstance @params
}

function Get-WsaSysRegistryValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $Name
    )
    $item = Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
    if ($null -ne $item) { $item.$Name }
}

function Test-WsaSysPath {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)
    Test-Path -LiteralPath $Path
}

function Get-WsaSysFileVersion {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)
    $item = Get-Item -LiteralPath $Path -ErrorAction Stop
    $item.VersionInfo.ProductVersion
}

function Get-WsaSysFileText {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)
    Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
}

function Get-WsaSysJarManifest {
    # Returns the text of META-INF/MANIFEST.MF from a jar, opened read-only.
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $entry = $zip.GetEntry('META-INF/MANIFEST.MF')
        if ($null -eq $entry) { return $null }
        $reader = New-Object System.IO.StreamReader($entry.Open())
        try { $reader.ReadToEnd() } finally { $reader.Dispose() }
    }
    finally {
        $zip.Dispose()
    }
}

function Find-WsaSysFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $Filter,
        [int] $Depth = 4
    )
    Get-ChildItem -LiteralPath $Path -Filter $Filter -Recurse -Depth $Depth -File -ErrorAction SilentlyContinue |
        ForEach-Object { $_.FullName }
}

function Get-WsaSysCertificate {
    [CmdletBinding()]
    param([string] $StorePath = 'Cert:\LocalMachine\My')
    Get-ChildItem -Path $StorePath -ErrorAction Stop
}

function Get-WsaSysPendingUpdate {
    # Asks the Windows Update Agent for updates that are not installed.
    # Only the searcher is used, never the downloader or installer.
    # With Online = $false it answers from the server's last scan and does
    # not contact Windows Update or WSUS.
    [CmdletBinding()]
    param([switch] $Online)
    $session = New-Object -ComObject 'Microsoft.Update.Session'
    $searcher = $session.CreateUpdateSearcher()
    $searcher.Online = [bool] $Online
    $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    foreach ($update in $result.Updates) {
        [pscustomobject]@{
            Title    = [string] $update.Title
            KB       = (@($update.KBArticleIDs) | ForEach-Object { "KB$_" }) -join ','
            Severity = [string] $update.MsrcSeverity
        }
    }
}

function Get-WsaParentPath {
    # Windows paths are handled as text so the same code gives the same
    # answer when the tests run on Linux or macOS.
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Path)
    $Path.TrimEnd('\', '/') -replace '[\\/][^\\/]*$', ''
}

function ConvertTo-WsaDate {
    # Win32_QuickFixEngineering.InstalledOn is a string, usually M/d/yyyy,
    # sometimes yyyyMMdd, and on old builds a hex FILETIME.
    [CmdletBinding()]
    [OutputType([datetime])]
    param([AllowNull()] [AllowEmptyString()] [object] $Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value }
    $text = ([string] $Value).Trim()
    if (-not $text) { return $null }
    $formats = [string[]] @('M/d/yyyy', 'MM/dd/yyyy', 'yyyyMMdd', 'yyyy-MM-dd')
    $parsed = [datetime]::MinValue
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    if ([datetime]::TryParseExact($text, $formats, $culture, [System.Globalization.DateTimeStyles]::None, [ref] $parsed)) {
        return $parsed
    }
    if ($text -match '^[0-9a-fA-F]{15,16}$') {
        try { return [datetime]::FromFileTimeUtc([Convert]::ToInt64($text, 16)) } catch { return $null }
    }
    return $null
}

function Get-WsaServiceInfo {
    [CmdletBinding()]
    param([string[]] $ExcludeService = @())
    $services = Get-WsaSysCimInstance -ClassName 'Win32_Service' -Filter "StartMode='Auto' AND State<>'Running'"
    foreach ($service in @($services)) {
        if ($null -eq $service) { continue }
        $excluded = $false
        foreach ($pattern in $ExcludeService) {
            if ($service.Name -like $pattern) { $excluded = $true; break }
        }
        if ($excluded) { continue }
        [pscustomobject]@{
            Name        = [string] $service.Name
            DisplayName = [string] $service.DisplayName
            State       = [string] $service.State
            Delayed     = [bool] $service.DelayedAutoStart
            ExitCode    = [int] $service.ExitCode
        }
    }
}

function Get-WsaDiskInfo {
    [CmdletBinding()]
    param()
    $disks = Get-WsaSysCimInstance -ClassName 'Win32_LogicalDisk' -Filter 'DriveType=3'
    foreach ($disk in @($disks)) {
        if ($null -eq $disk -or -not $disk.Size) { continue }
        [pscustomobject]@{
            Drive       = [string] $disk.DeviceID
            Label       = [string] $disk.VolumeName
            SizeGB      = [math]::Round($disk.Size / 1GB, 1)
            FreeGB      = [math]::Round($disk.FreeSpace / 1GB, 1)
            FreePercent = [math]::Round(($disk.FreeSpace / $disk.Size) * 100, 1)
        }
    }
}

function Get-WsaPendingRebootInfo {
    [CmdletBinding()]
    param()
    $reasons = New-Object System.Collections.Generic.List[string]

    if (Test-WsaSysPath -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
        $reasons.Add('Component Based Servicing')
    }
    if (Test-WsaSysPath -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
        $reasons.Add('Windows Update')
    }
    $renames = Get-WsaSysRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations'
    if (@($renames | Where-Object { $_ }).Count -gt 0) {
        $reasons.Add('Pending file rename')
    }
    $active = Get-WsaSysRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName' -Name 'ComputerName'
    $pending = Get-WsaSysRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName' -Name 'ComputerName'
    if ($active -and $pending -and ($active -ne $pending)) {
        $reasons.Add('Computer rename')
    }

    [pscustomobject]@{
        RebootPending = ($reasons.Count -gt 0)
        Reasons       = [string[]] $reasons.ToArray()
    }
}

function Get-WsaPatchInfo {
    [CmdletBinding()]
    param(
        [switch] $SkipUpdateSearch,
        [switch] $OnlineUpdateSearch
    )
    $hotfixes = @(Get-WsaSysCimInstance -ClassName 'Win32_QuickFixEngineering')
    $latest = $null
    $latestId = $null
    foreach ($hotfix in $hotfixes) {
        if ($null -eq $hotfix) { continue }
        $date = ConvertTo-WsaDate -Value $hotfix.InstalledOn
        if ($date -and (($null -eq $latest) -or ($date -gt $latest))) {
            $latest = $date
            $latestId = [string] $hotfix.HotFixID
        }
    }

    $pendingUpdates = $null
    $searchError = $null
    if (-not $SkipUpdateSearch) {
        try {
            $pendingUpdates = @(Get-WsaSysPendingUpdate -Online:$OnlineUpdateSearch)
        }
        catch {
            $searchError = $_.Exception.Message
        }
    }

    [pscustomobject]@{
        HotfixCount     = $hotfixes.Count
        LastInstalledOn = $latest
        LastHotfixId    = $latestId
        UpdateSearched  = (-not $SkipUpdateSearch) -and (-not $searchError)
        PendingUpdates  = $pendingUpdates
        SearchError     = $searchError
    }
}

function Get-WsaUptimeInfo {
    [CmdletBinding()]
    param()
    $os = Get-WsaSysCimInstance -ClassName 'Win32_OperatingSystem' | Select-Object -First 1
    [pscustomobject]@{
        OperatingSystem = [string] $os.Caption
        Version         = [string] $os.Version
        LastBootUpTime  = [datetime] $os.LastBootUpTime
    }
}

function Get-WsaServiceExecutable {
    # Returns services whose executable file name matches a pattern,
    # with the executable path taken from the service command line.
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $ExePattern)
    $services = Get-WsaSysCimInstance -ClassName 'Win32_Service'
    foreach ($service in @($services)) {
        if ($null -eq $service -or -not $service.PathName) { continue }
        $pathName = [string] $service.PathName
        if ($pathName -match '^\s*"([^"]+)"') { $exe = $Matches[1] }
        elseif ($pathName -match '^\s*(\S+)') { $exe = $Matches[1] }
        else { continue }
        $leaf = ($exe -split '[\\/]')[-1]
        if ($leaf -match $ExePattern) {
            [pscustomobject]@{
                ServiceName = [string] $service.Name
                State       = [string] $service.State
                Executable  = $exe
            }
        }
    }
}

function Get-WsaApacheInfo {
    [CmdletBinding()]
    param([string[]] $SearchPath = @())
    $found = [ordered] @{}

    foreach ($svc in @(Get-WsaServiceExecutable -ExePattern '^httpd\.exe$')) {
        if ($null -eq $svc) { continue }
        $found[$svc.Executable.ToLowerInvariant()] = [pscustomobject]@{
            Path = $svc.Executable; ServiceName = $svc.ServiceName; ServiceState = $svc.State
        }
    }
    foreach ($root in $SearchPath) {
        if (-not (Test-WsaSysPath -Path $root)) { continue }
        foreach ($exe in @(Find-WsaSysFile -Path $root -Filter 'httpd.exe')) {
            if (-not $exe) { continue }
            $key = $exe.ToLowerInvariant()
            if (-not $found.Contains($key)) {
                $found[$key] = [pscustomobject]@{ Path = $exe; ServiceName = $null; ServiceState = $null }
            }
        }
    }

    foreach ($install in $found.Values) {
        $version = $null
        $readError = $null
        try {
            $raw = Get-WsaSysFileVersion -Path $install.Path
            if ($raw -match '(\d+\.\d+\.\d+)') { $version = $Matches[1] }
        }
        catch {
            $readError = $_.Exception.Message
        }
        [pscustomobject]@{
            Path         = $install.Path
            ServiceName  = $install.ServiceName
            ServiceState = $install.ServiceState
            Version      = $version
            Error        = $readError
        }
    }
}

function Get-WsaTomcatVersion {
    # Reads the version of a Tomcat install from RELEASE-NOTES, then from
    # the manifest of lib\catalina.jar.
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $CatalinaHome)
    $notes = $CatalinaHome.TrimEnd('\') + '\RELEASE-NOTES'
    if (Test-WsaSysPath -Path $notes) {
        $text = Get-WsaSysFileText -Path $notes
        if ($text -match 'Apache Tomcat Version (\d+\.\d+\.\d+)') { return $Matches[1] }
    }
    $jar = $CatalinaHome.TrimEnd('\') + '\lib\catalina.jar'
    if (Test-WsaSysPath -Path $jar) {
        $manifest = Get-WsaSysJarManifest -Path $jar
        if ($manifest -match 'Implementation-Version:\s*(\d+\.\d+\.\d+)') { return $Matches[1] }
    }
    return $null
}

function Get-WsaTomcatInfo {
    [CmdletBinding()]
    param([string[]] $SearchPath = @())
    $found = [ordered] @{}

    # Tomcat's Windows service runs a renamed procrun binary, for example
    # bin\Tomcat9.exe //RS//Tomcat9
    foreach ($svc in @(Get-WsaServiceExecutable -ExePattern '^tomcat\d*\.exe$')) {
        if ($null -eq $svc) { continue }
        $catalinaHome = Get-WsaParentPath -Path (Get-WsaParentPath -Path $svc.Executable)
        $found[$catalinaHome.ToLowerInvariant()] = [pscustomobject]@{
            Home = $catalinaHome; ServiceName = $svc.ServiceName; ServiceState = $svc.State
        }
    }
    foreach ($root in $SearchPath) {
        if (-not (Test-WsaSysPath -Path $root)) { continue }
        foreach ($jar in @(Find-WsaSysFile -Path $root -Filter 'catalina.jar')) {
            if (-not $jar) { continue }
            $catalinaHome = Get-WsaParentPath -Path (Get-WsaParentPath -Path $jar)
            $key = $catalinaHome.ToLowerInvariant()
            if (-not $found.Contains($key)) {
                $found[$key] = [pscustomobject]@{ Home = $catalinaHome; ServiceName = $null; ServiceState = $null }
            }
        }
    }

    foreach ($install in $found.Values) {
        $version = $null
        $readError = $null
        try {
            $version = Get-WsaTomcatVersion -CatalinaHome $install.Home
        }
        catch {
            $readError = $_.Exception.Message
        }
        [pscustomobject]@{
            Path         = $install.Home
            ServiceName  = $install.ServiceName
            ServiceState = $install.ServiceState
            Version      = $version
            Error        = $readError
        }
    }
}

function Get-WsaCertificateInfo {
    [CmdletBinding()]
    param()
    foreach ($cert in @(Get-WsaSysCertificate)) {
        if ($null -eq $cert) { continue }
        [pscustomobject]@{
            Subject    = [string] $cert.Subject
            Thumbprint = [string] $cert.Thumbprint
            NotAfter   = [datetime] $cert.NotAfter
            HasPrivateKey = [bool] $cert.HasPrivateKey
        }
    }
}

function Invoke-WsaCollector {
    # Entry point on the audited server. Returns one object with the raw
    # data for each requested check. A check that throws is reported with
    # its error message so the other checks still run.
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Options)

    $results = New-Object System.Collections.Generic.List[object]
    foreach ($check in $Options.Check) {
        $data = $null
        $errorMessage = $null
        try {
            switch ($check) {
                'Services'      { $data = @(Get-WsaServiceInfo -ExcludeService $Options.ExcludeService) }
                'Disk'          { $data = @(Get-WsaDiskInfo) }
                'PendingReboot' { $data = Get-WsaPendingRebootInfo }
                'Patches'       { $data = Get-WsaPatchInfo -SkipUpdateSearch:$Options.SkipUpdateSearch -OnlineUpdateSearch:$Options.OnlineUpdateSearch }
                'Uptime'        { $data = Get-WsaUptimeInfo }
                'Apache'        { $data = @(Get-WsaApacheInfo -SearchPath $Options.ApacheSearchPath) }
                'Tomcat'        { $data = @(Get-WsaTomcatInfo -SearchPath $Options.TomcatSearchPath) }
                'Certificates'  { $data = @(Get-WsaCertificateInfo) }
            }
        }
        catch {
            $errorMessage = $_.Exception.Message
        }
        $results.Add([pscustomobject]@{ Check = $check; Data = $data; Error = $errorMessage })
    }

    [pscustomobject]@{
        ComputerName = [System.Environment]::MachineName
        CollectedAt  = [datetime]::Now
        Results      = $results.ToArray()
    }
}

function Get-WsaCollectorFunctionName {
    # Every function that has to exist on the audited server.
    'Get-WsaSysCimInstance', 'Get-WsaSysRegistryValue', 'Test-WsaSysPath',
    'Get-WsaSysFileVersion', 'Get-WsaSysFileText', 'Get-WsaSysJarManifest',
    'Find-WsaSysFile', 'Get-WsaSysCertificate', 'Get-WsaSysPendingUpdate',
    'Get-WsaParentPath', 'ConvertTo-WsaDate', 'Get-WsaServiceInfo', 'Get-WsaDiskInfo',
    'Get-WsaPendingRebootInfo', 'Get-WsaPatchInfo', 'Get-WsaUptimeInfo',
    'Get-WsaServiceExecutable', 'Get-WsaApacheInfo', 'Get-WsaTomcatVersion',
    'Get-WsaTomcatInfo', 'Get-WsaCertificateInfo', 'Invoke-WsaCollector'
}
