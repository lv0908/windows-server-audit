# Functions in this file run on the machine that started the audit. They turn
# the raw data from Invoke-WsaCollector into findings with a status.

function New-WsaFinding {
    # Builds an object in memory. It changes nothing, so it has no -WhatIf.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    [CmdletBinding()]
    [OutputType('WindowsServerAudit.Finding')]
    param(
        [Parameter(Mandatory)] [string] $ComputerName,
        [Parameter(Mandatory)] [string] $Check,
        [Parameter(Mandatory)] [ValidateSet('Pass', 'Warning', 'Fail', 'Info', 'Error')] [string] $Status,
        [string] $Item = '',
        [string] $Detail = '',
        [object] $Value = $null,
        [Nullable[datetime]] $CollectedAt = $null
    )
    [pscustomobject]@{
        PSTypeName   = 'WindowsServerAudit.Finding'
        ComputerName = $ComputerName
        Check        = $Check
        Status       = $Status
        Item         = $Item
        Detail       = $Detail
        Value        = $Value
        CollectedAt  = $CollectedAt
    }
}

function Get-WsaVersionMinimum {
    # Returns the minimum from the list that covers the same major.minor line
    # as $Version, or nothing when none does.
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [string] $Version,
        [string[]] $Minimum
    )
    if (-not $Version -or -not $Minimum) { return $null }
    $current = [version] $Version
    foreach ($entry in $Minimum) {
        $min = [version] $entry
        if ($min.Major -eq $current.Major -and $min.Minor -eq $current.Minor) { return $entry }
    }
    return $null
}

function Test-WsaVersionBelow {
    # True when $Version is lower than the minimum given for the same
    # major.minor line. Returns $null when no minimum applies.
    [CmdletBinding()]
    param(
        [string] $Version,
        [string[]] $Minimum
    )
    $min = Get-WsaVersionMinimum -Version $Version -Minimum $Minimum
    if ($null -eq $min) { return $null }
    return ([version] $Version -lt [version] $min)
}

function ConvertTo-WsaFinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [object] $Raw,
        [Parameter(Mandatory)] [string] $ComputerName,
        [Parameter(Mandatory)] [hashtable] $Threshold,
        [datetime] $Now = [datetime]::Now
    )

    $at = $Raw.CollectedAt
    $f = @{ ComputerName = $ComputerName; CollectedAt = $at }

    foreach ($result in @($Raw.Results)) {
        $check = [string] $result.Check
        if ($result.Error) {
            New-WsaFinding @f -Check $check -Status Error -Detail ([string] $result.Error)
            continue
        }
        $data = $result.Data

        switch ($check) {
            'Services' {
                $stopped = @($data | Where-Object { $null -ne $_ })
                if ($stopped.Count -eq 0) {
                    New-WsaFinding @f -Check $check -Status Pass -Detail 'All automatic services are running' -Value 0
                }
                foreach ($svc in $stopped) {
                    $detail = "Start type Automatic, state $($svc.State)"
                    if ($svc.Delayed) { $detail += ' (delayed start)' }
                    if ($svc.ExitCode) { $detail += ", exit code $($svc.ExitCode)" }
                    New-WsaFinding @f -Check $check -Status Fail -Item "$($svc.DisplayName) ($($svc.Name))" -Detail $detail
                }
            }

            'Disk' {
                foreach ($disk in @($data | Where-Object { $null -ne $_ })) {
                    $status = 'Pass'
                    if ($disk.FreePercent -lt $Threshold.DiskCriticalPercent) { $status = 'Fail' }
                    elseif ($disk.FreePercent -lt $Threshold.DiskWarningPercent) { $status = 'Warning' }
                    $detail = '{0} GB free of {1} GB ({2}%)' -f $disk.FreeGB, $disk.SizeGB, $disk.FreePercent
                    New-WsaFinding @f -Check $check -Status $status -Item $disk.Drive -Detail $detail -Value $disk.FreePercent
                }
            }

            'PendingReboot' {
                if ($data.RebootPending) {
                    New-WsaFinding @f -Check $check -Status Warning -Detail ('Reboot pending: ' + (@($data.Reasons) -join ', ')) -Value $true
                }
                else {
                    New-WsaFinding @f -Check $check -Status Pass -Detail 'No reboot pending' -Value $false
                }
            }

            'Patches' {
                if ($data.LastInstalledOn) {
                    $age = [int] ($Now - [datetime] $data.LastInstalledOn).TotalDays
                    $status = 'Pass'
                    if ($age -gt $Threshold.PatchWarningDays) { $status = 'Warning' }
                    $detail = '{0} installed on {1:yyyy-MM-dd} ({2} days ago)' -f $data.LastHotfixId, ([datetime] $data.LastInstalledOn), $age
                    New-WsaFinding @f -Check $check -Status $status -Item 'Last update installed' -Detail $detail -Value $age
                }
                else {
                    New-WsaFinding @f -Check $check -Status Info -Item 'Last update installed' -Detail 'No install date found in Win32_QuickFixEngineering'
                }

                if ($data.SearchError) {
                    New-WsaFinding @f -Check $check -Status Error -Item 'Pending updates' -Detail "Update search failed: $($data.SearchError)"
                }
                elseif (-not $data.UpdateSearched) {
                    New-WsaFinding @f -Check $check -Status Info -Item 'Pending updates' -Detail 'Update search skipped'
                }
                else {
                    $updates = @($data.PendingUpdates | Where-Object { $null -ne $_ })
                    if ($updates.Count -eq 0) {
                        New-WsaFinding @f -Check $check -Status Pass -Item 'Pending updates' -Detail 'No updates waiting to install' -Value 0
                    }
                    else {
                        $critical = @($updates | Where-Object { $_.Severity -in 'Critical', 'Important' })
                        $status = 'Warning'
                        if ($critical.Count -gt 0) { $status = 'Fail' }
                        $kbs = @($updates | ForEach-Object { $_.KB } | Where-Object { $_ }) -join ', '
                        $detail = '{0} update(s) waiting, {1} Critical or Important' -f $updates.Count, $critical.Count
                        if ($kbs) { $detail += ": $kbs" }
                        New-WsaFinding @f -Check $check -Status $status -Item 'Pending updates' -Detail $detail -Value $updates.Count
                    }
                }
            }

            'Uptime' {
                $boot = [datetime] $data.LastBootUpTime
                $days = [math]::Round(($Now - $boot).TotalDays, 1)
                $status = 'Pass'
                if ($days -gt $Threshold.UptimeWarningDays) { $status = 'Warning' }
                $detail = '{0} days since boot at {1:yyyy-MM-dd HH:mm}. {2} {3}' -f $days, $boot, $data.OperatingSystem, $data.Version
                New-WsaFinding @f -Check $check -Status $status -Detail $detail.Trim() -Value $days
            }

            { $_ -in 'Apache', 'Tomcat' } {
                $installs = @($data | Where-Object { $null -ne $_ })
                $minimum = $Threshold.ApacheMinimumVersion
                if ($check -eq 'Tomcat') { $minimum = $Threshold.TomcatMinimumVersion }
                if ($installs.Count -eq 0) {
                    New-WsaFinding @f -Check $check -Status Info -Detail "No $check installation found"
                }
                foreach ($install in $installs) {
                    $where = $install.Path
                    if ($install.ServiceName) { $where += " (service $($install.ServiceName), $($install.ServiceState))" }
                    if ($install.Error -or -not $install.Version) {
                        $reason = 'version not found'
                        if ($install.Error) { $reason = $install.Error }
                        New-WsaFinding @f -Check $check -Status Error -Item $install.Path -Detail "Could not read version: $reason"
                        continue
                    }
                    $below = Test-WsaVersionBelow -Version $install.Version -Minimum $minimum
                    if ($null -eq $below) {
                        New-WsaFinding @f -Check $check -Status Info -Item "$check $($install.Version)" -Detail $where -Value $install.Version
                    }
                    elseif ($below) {
                        $min = Get-WsaVersionMinimum -Version $install.Version -Minimum $minimum
                        New-WsaFinding @f -Check $check -Status Fail -Item "$check $($install.Version)" -Detail "Older than the minimum $min. $where" -Value $install.Version
                    }
                    else {
                        New-WsaFinding @f -Check $check -Status Pass -Item "$check $($install.Version)" -Detail $where -Value $install.Version
                    }
                }
            }

            'Certificates' {
                $certs = @($data | Where-Object { $null -ne $_ })
                $ok = 0
                foreach ($cert in $certs) {
                    $days = [int] [math]::Floor(([datetime] $cert.NotAfter - $Now).TotalDays)
                    $expiry = '{0:yyyy-MM-dd}' -f ([datetime] $cert.NotAfter)
                    if ($days -lt 0) {
                        $detail = 'Expired on {0}, thumbprint {1}' -f $expiry, $cert.Thumbprint
                        New-WsaFinding @f -Check $check -Status Fail -Item $cert.Subject -Detail $detail -Value $days
                    }
                    elseif ($days -le $Threshold.CertificateWarningDays) {
                        $detail = 'Expires {0} ({1} days left), thumbprint {2}' -f $expiry, $days, $cert.Thumbprint
                        New-WsaFinding @f -Check $check -Status Warning -Item $cert.Subject -Detail $detail -Value $days
                    }
                    else {
                        $ok++
                    }
                }
                if ($certs.Count -eq 0) {
                    New-WsaFinding @f -Check $check -Status Info -Detail 'No certificates in LocalMachine\My'
                }
                elseif ($ok -gt 0) {
                    New-WsaFinding @f -Check $check -Status Pass -Detail ('{0} certificate(s) valid for more than {1} days' -f $ok, $Threshold.CertificateWarningDays) -Value $ok
                }
            }
        }
    }
}
