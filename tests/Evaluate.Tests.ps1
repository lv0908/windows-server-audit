BeforeAll {
    $modulePath = Join-Path -Path $PSScriptRoot -ChildPath '../WindowsServerAudit/WindowsServerAudit.psd1'
    Import-Module $modulePath -Force

    $script:Threshold = @{
        DiskWarningPercent     = 20
        DiskCriticalPercent    = 10
        PatchWarningDays       = 35
        UptimeWarningDays      = 90
        CertificateWarningDays = 30
        ApacheMinimumVersion   = @('2.4.62')
        TomcatMinimumVersion   = @('9.0.98', '10.1.34')
    }
    $script:Now = [datetime] '2026-12-30T09:00:00'

    # Runs ConvertTo-WsaFinding on one check's raw data.
    function Get-TestFinding {
        param([string] $Check, [object] $Data, [string] $ErrorMessage = $null, [hashtable] $Threshold = $script:Threshold)
        $raw = [pscustomobject]@{
            ComputerName = 'SRV01'
            CollectedAt  = $script:Now
            Results      = @([pscustomobject]@{ Check = $Check; Data = $Data; Error = $ErrorMessage })
        }
        $findings = InModuleScope WindowsServerAudit -Parameters @{ Raw = $raw; Threshold = $Threshold; Now = $script:Now; Name = 'srv01.example.com' } {
            param($Raw, $Threshold, $Now, $Name)
            ConvertTo-WsaFinding -Raw $Raw -ComputerName $Name -Threshold $Threshold -Now $Now
        }
        # The comma keeps a single finding as an array, which Windows
        # PowerShell 5.1 needs for .Count.
        , @($findings)
    }
}

Describe 'ConvertTo-WsaFinding' {

    It 'gives every finding the server name, check and type name' {
        $f = Get-TestFinding -Check 'PendingReboot' -Data ([pscustomobject]@{ RebootPending = $false; Reasons = @() })
        $f[0].ComputerName | Should -Be 'srv01.example.com'
        $f[0].Check | Should -Be 'PendingReboot'
        $f[0].CollectedAt | Should -Be $script:Now
        $f[0].PSObject.TypeNames[0] | Should -Be 'WindowsServerAudit.Finding'
    }

    It 'turns a check error into an Error finding' {
        $f = Get-TestFinding -Check 'Disk' -Data $null -ErrorMessage 'Access denied'
        $f[0].Status | Should -Be 'Error'
        $f[0].Detail | Should -Be 'Access denied'
    }

    Context 'Services' {
        It 'passes when nothing is stopped' {
            $f = Get-TestFinding -Check 'Services' -Data @()
            $f.Count | Should -Be 1
            $f[0].Status | Should -Be 'Pass'
        }

        It 'fails once per stopped service' {
            $data = @(
                [pscustomobject]@{ Name = 'AppPool'; DisplayName = 'App pool'; State = 'Stopped'; Delayed = $false; ExitCode = 1067 }
                [pscustomobject]@{ Name = 'Backup'; DisplayName = 'Backup agent'; State = 'Stopped'; Delayed = $true; ExitCode = 0 }
            )
            $f = Get-TestFinding -Check 'Services' -Data $data
            $f.Count | Should -Be 2
            $f.Status | Should -Be @('Fail', 'Fail')
            $f[0].Item | Should -Be 'App pool (AppPool)'
            $f[0].Detail | Should -BeLike '*exit code 1067'
            $f[1].Detail | Should -BeLike '*(delayed start)'
        }
    }

    Context 'Disk' {
        It 'gives <Expected> at <Free>% free' -TestCases @(
            @{ Free = 45; Expected = 'Pass' }
            @{ Free = 20; Expected = 'Pass' }
            @{ Free = 19.9; Expected = 'Warning' }
            @{ Free = 10; Expected = 'Warning' }
            @{ Free = 9.5; Expected = 'Fail' }
        ) {
            $data = @([pscustomobject]@{ Drive = 'C:'; SizeGB = 100; FreeGB = $Free; FreePercent = $Free })
            $f = Get-TestFinding -Check 'Disk' -Data $data
            $f[0].Status | Should -Be $Expected
            $f[0].Value | Should -Be $Free
        }
    }

    Context 'PendingReboot' {
        It 'warns with the reasons' {
            $f = Get-TestFinding -Check 'PendingReboot' -Data ([pscustomobject]@{ RebootPending = $true; Reasons = @('Windows Update', 'Pending file rename') })
            $f[0].Status | Should -Be 'Warning'
            $f[0].Detail | Should -Be 'Reboot pending: Windows Update, Pending file rename'
        }
    }

    Context 'Patches' {
        It 'passes a recent update with no waiting updates' {
            $data = [pscustomobject]@{ LastInstalledOn = [datetime] '2026-12-10'; LastHotfixId = 'KB5000003'; UpdateSearched = $true; PendingUpdates = @(); SearchError = $null }
            $f = Get-TestFinding -Check 'Patches' -Data $data
            $f.Count | Should -Be 2
            $f[0].Status | Should -Be 'Pass'
            $f[0].Value | Should -Be 20
            $f[0].Detail | Should -Be 'KB5000003 installed on 2026-12-10 (20 days ago)'
            $f[1].Status | Should -Be 'Pass'
        }

        It 'warns when the last update is too old' {
            $data = [pscustomobject]@{ LastInstalledOn = [datetime] '2026-10-01'; LastHotfixId = 'KB5000001'; UpdateSearched = $false; PendingUpdates = $null; SearchError = $null }
            $f = Get-TestFinding -Check 'Patches' -Data $data
            $f[0].Status | Should -Be 'Warning'
            $f[1].Status | Should -Be 'Info'
            $f[1].Detail | Should -Be 'Update search skipped'
        }

        It 'fails when Critical or Important updates are waiting' {
            $updates = @(
                [pscustomobject]@{ Title = 'Cumulative update'; KB = 'KB5000010'; Severity = 'Critical' }
                [pscustomobject]@{ Title = '.NET update'; KB = 'KB5000011'; Severity = '' }
            )
            $data = [pscustomobject]@{ LastInstalledOn = [datetime] '2026-12-10'; LastHotfixId = 'KB5000003'; UpdateSearched = $true; PendingUpdates = $updates; SearchError = $null }
            $f = Get-TestFinding -Check 'Patches' -Data $data
            $f[1].Status | Should -Be 'Fail'
            $f[1].Value | Should -Be 2
            $f[1].Detail | Should -Be '2 update(s) waiting, 1 Critical or Important: KB5000010, KB5000011'
        }

        It 'warns when only optional updates are waiting' {
            $updates = @([pscustomobject]@{ Title = 'Defender update'; KB = 'KB2267602'; Severity = '' })
            $data = [pscustomobject]@{ LastInstalledOn = [datetime] '2026-12-10'; LastHotfixId = 'KB5000003'; UpdateSearched = $true; PendingUpdates = $updates; SearchError = $null }
            (Get-TestFinding -Check 'Patches' -Data $data)[1].Status | Should -Be 'Warning'
        }

        It 'reports a failed update search as an Error' {
            $data = [pscustomobject]@{ LastInstalledOn = $null; LastHotfixId = $null; UpdateSearched = $false; PendingUpdates = $null; SearchError = '0x8024402C' }
            $f = Get-TestFinding -Check 'Patches' -Data $data
            $f[0].Status | Should -Be 'Info'
            $f[1].Status | Should -Be 'Error'
            $f[1].Detail | Should -BeLike '*0x8024402C'
        }
    }

    Context 'Uptime' {
        It 'gives <Expected> after <Days> days' -TestCases @(
            @{ Days = 12; Expected = 'Pass' }
            @{ Days = 120; Expected = 'Warning' }
        ) {
            $data = [pscustomobject]@{ OperatingSystem = 'Microsoft Windows Server 2022 Standard'; Version = '10.0.20348'; LastBootUpTime = $script:Now.AddDays(-$Days) }
            $f = Get-TestFinding -Check 'Uptime' -Data $data
            $f[0].Status | Should -Be $Expected
            $f[0].Value | Should -Be $Days
            $f[0].Detail | Should -BeLike "$Days days since boot*Windows Server 2022 Standard 10.0.20348"
        }
    }

    Context 'Apache and Tomcat' {
        It 'reports Info when nothing is installed' {
            $f = Get-TestFinding -Check 'Apache' -Data @()
            $f[0].Status | Should -Be 'Info'
            $f[0].Detail | Should -Be 'No Apache installation found'
        }

        It 'fails an Apache version below the minimum' {
            $data = @([pscustomobject]@{ Path = 'C:\Apache24\bin\httpd.exe'; ServiceName = 'Apache2.4'; ServiceState = 'Running'; Version = '2.4.58'; Error = $null })
            $f = Get-TestFinding -Check 'Apache' -Data $data
            $f[0].Status | Should -Be 'Fail'
            $f[0].Item | Should -Be 'Apache 2.4.58'
            $f[0].Detail | Should -BeLike 'Older than the minimum 2.4.62. *service Apache2.4, Running*'
        }

        It 'compares each Tomcat with the minimum for its own line' {
            $data = @(
                [pscustomobject]@{ Path = 'C:\tomcat9'; ServiceName = 'Tomcat9'; ServiceState = 'Running'; Version = '9.0.98'; Error = $null }
                [pscustomobject]@{ Path = 'C:\tomcat10'; ServiceName = $null; ServiceState = $null; Version = '10.1.20'; Error = $null }
                [pscustomobject]@{ Path = 'C:\tomcat11'; ServiceName = $null; ServiceState = $null; Version = '11.0.2'; Error = $null }
            )
            $f = Get-TestFinding -Check 'Tomcat' -Data $data
            $f.Status | Should -Be @('Pass', 'Fail', 'Info')
        }

        It 'reports Info when no minimum is set' {
            $noMinimum = $script:Threshold.Clone()
            $noMinimum.ApacheMinimumVersion = @()
            $data = @([pscustomobject]@{ Path = 'C:\Apache24\bin\httpd.exe'; ServiceName = $null; ServiceState = $null; Version = '2.4.58'; Error = $null })
            (Get-TestFinding -Check 'Apache' -Data $data -Threshold $noMinimum)[0].Status | Should -Be 'Info'
        }

        It 'reports an Error when the version cannot be read' {
            $data = @([pscustomobject]@{ Path = 'D:\web\bin\httpd.exe'; ServiceName = $null; ServiceState = $null; Version = $null; Error = 'Access is denied' })
            $f = Get-TestFinding -Check 'Apache' -Data $data
            $f[0].Status | Should -Be 'Error'
            $f[0].Detail | Should -Be 'Could not read version: Access is denied'
        }
    }

    Context 'Certificates' {
        It 'fails expired, warns soon-to-expire and counts the rest' {
            $data = @(
                [pscustomobject]@{ Subject = 'CN=old.example.com'; Thumbprint = 'AA'; NotAfter = $script:Now.AddDays(-3) }
                [pscustomobject]@{ Subject = 'CN=soon.example.com'; Thumbprint = 'BB'; NotAfter = $script:Now.AddDays(10.5) }
                [pscustomobject]@{ Subject = 'CN=ok1.example.com'; Thumbprint = 'CC'; NotAfter = $script:Now.AddDays(200) }
                [pscustomobject]@{ Subject = 'CN=ok2.example.com'; Thumbprint = 'DD'; NotAfter = $script:Now.AddDays(400) }
            )
            $f = Get-TestFinding -Check 'Certificates' -Data $data
            $f.Count | Should -Be 3
            $f[0].Status | Should -Be 'Fail'
            $f[0].Item | Should -Be 'CN=old.example.com'
            $f[1].Status | Should -Be 'Warning'
            $f[1].Value | Should -Be 10
            $f[1].Detail | Should -BeLike 'Expires 2027-01-09 (10 days left), thumbprint BB'
            $f[0].Detail | Should -Be 'Expired on 2026-12-27, thumbprint AA'
            $f[2].Status | Should -Be 'Pass'
            $f[2].Detail | Should -Be '2 certificate(s) valid for more than 30 days'
        }

        It 'reports Info for an empty store' {
            (Get-TestFinding -Check 'Certificates' -Data @())[0].Status | Should -Be 'Info'
        }
    }
}

Describe 'Test-WsaVersionBelow' {
    It 'returns <Expected> for <Version> against <Minimum>' -TestCases @(
        @{ Version = '9.0.85'; Minimum = @('9.0.98'); Expected = $true }
        @{ Version = '9.0.98'; Minimum = @('9.0.98'); Expected = $false }
        @{ Version = '9.0.100'; Minimum = @('9.0.98'); Expected = $false }
        @{ Version = '10.1.5'; Minimum = @('9.0.98', '10.1.34'); Expected = $true }
    ) {
        InModuleScope WindowsServerAudit -Parameters @{ Version = $Version; Minimum = $Minimum } {
            param($Version, $Minimum)
            Test-WsaVersionBelow -Version $Version -Minimum $Minimum
        } | Should -Be $Expected
    }

    It 'returns nothing when no minimum covers the line' {
        InModuleScope WindowsServerAudit { Test-WsaVersionBelow -Version '11.0.1' -Minimum '9.0.98' } | Should -BeNullOrEmpty
    }
}
