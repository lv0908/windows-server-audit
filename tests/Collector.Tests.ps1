BeforeAll {
    $modulePath = Join-Path -Path $PSScriptRoot -ChildPath '../WindowsServerAudit/WindowsServerAudit.psd1'
    Import-Module $modulePath -Force
}

Describe 'Collectors (run on the audited server)' {

    Context 'Get-WsaServiceInfo' {
        BeforeAll {
            Mock -ModuleName WindowsServerAudit Get-WsaSysCimInstance -ParameterFilter { $ClassName -eq 'Win32_Service' } {
                [pscustomobject]@{ Name = 'AppPool'; DisplayName = 'App pool'; State = 'Stopped'; DelayedAutoStart = $false; ExitCode = 1067 }
                [pscustomobject]@{ Name = 'gupdate'; DisplayName = 'Google Update'; State = 'Stopped'; DelayedAutoStart = $true; ExitCode = 0 }
                [pscustomobject]@{ Name = 'clr_optimization_v4'; DisplayName = '.NET optimization'; State = 'Stopped'; DelayedAutoStart = $true; ExitCode = 0 }
            }
        }

        It 'asks WMI only for automatic services that are not running' {
            InModuleScope WindowsServerAudit { $null = Get-WsaServiceInfo }
            Should -Invoke -ModuleName WindowsServerAudit Get-WsaSysCimInstance -Times 1 -ParameterFilter {
                $Filter -eq "StartMode='Auto' AND State<>'Running'"
            }
        }

        It 'drops services that match an exclude pattern' {
            $result = @(InModuleScope WindowsServerAudit { @(Get-WsaServiceInfo -ExcludeService 'gupdate', 'clr_optimization_*') })
            $result.Count | Should -Be 1
            $result[0].Name | Should -Be 'AppPool'
            $result[0].ExitCode | Should -Be 1067
        }

        It 'returns every service when nothing is excluded' {
            $result = @(InModuleScope WindowsServerAudit { @(Get-WsaServiceInfo) })
            $result.Count | Should -Be 3
        }
    }

    Context 'Get-WsaDiskInfo' {
        BeforeAll {
            Mock -ModuleName WindowsServerAudit Get-WsaSysCimInstance -ParameterFilter { $ClassName -eq 'Win32_LogicalDisk' } {
                [pscustomobject]@{ DeviceID = 'C:'; VolumeName = 'OS'; Size = 100GB; FreeSpace = 25GB }
                [pscustomobject]@{ DeviceID = 'D:'; VolumeName = 'Data'; Size = 200GB; FreeSpace = 10GB }
                [pscustomobject]@{ DeviceID = 'E:'; VolumeName = ''; Size = $null; FreeSpace = $null }
            }
        }

        It 'works out free space and skips disks with no size' {
            $result = @(InModuleScope WindowsServerAudit { @(Get-WsaDiskInfo) })
            $result.Count | Should -Be 2
            $result[0].FreePercent | Should -Be 25
            $result[1].Drive | Should -Be 'D:'
            $result[1].FreeGB | Should -Be 10
            $result[1].FreePercent | Should -Be 5
        }
    }

    Context 'Get-WsaPendingRebootInfo' {
        It 'reports no reboot when no flag is set' {
            Mock -ModuleName WindowsServerAudit Test-WsaSysPath { $false }
            Mock -ModuleName WindowsServerAudit Get-WsaSysRegistryValue { 'SRV01' } -ParameterFilter { $Name -eq 'ComputerName' }
            Mock -ModuleName WindowsServerAudit Get-WsaSysRegistryValue { $null } -ParameterFilter { $Name -eq 'PendingFileRenameOperations' }
            $result = InModuleScope WindowsServerAudit { Get-WsaPendingRebootInfo }
            $result.RebootPending | Should -BeFalse
            $result.Reasons.Count | Should -Be 0
        }

        It 'lists every reason that is set' {
            Mock -ModuleName WindowsServerAudit Test-WsaSysPath { $true }
            Mock -ModuleName WindowsServerAudit Get-WsaSysRegistryValue { @('\??\C:\temp\a.dll', '') } -ParameterFilter { $Name -eq 'PendingFileRenameOperations' }
            Mock -ModuleName WindowsServerAudit Get-WsaSysRegistryValue { 'OLDNAME' } -ParameterFilter { $Path -like '*ActiveComputerName' }
            Mock -ModuleName WindowsServerAudit Get-WsaSysRegistryValue { 'NEWNAME' } -ParameterFilter { $Path -like '*ComputerName\ComputerName' }
            $result = InModuleScope WindowsServerAudit { Get-WsaPendingRebootInfo }
            $result.RebootPending | Should -BeTrue
            $result.Reasons | Should -Be @('Component Based Servicing', 'Windows Update', 'Pending file rename', 'Computer rename')
        }

        It 'ignores an empty PendingFileRenameOperations value' {
            Mock -ModuleName WindowsServerAudit Test-WsaSysPath { $false }
            Mock -ModuleName WindowsServerAudit Get-WsaSysRegistryValue { @('', '') } -ParameterFilter { $Name -eq 'PendingFileRenameOperations' }
            Mock -ModuleName WindowsServerAudit Get-WsaSysRegistryValue { 'SRV01' } -ParameterFilter { $Name -eq 'ComputerName' }
            $result = InModuleScope WindowsServerAudit { Get-WsaPendingRebootInfo }
            $result.RebootPending | Should -BeFalse
        }
    }

    Context 'ConvertTo-WsaDate' {
        It 'parses <Text>' -TestCases @(
            @{ Text = '12/9/2026'; Expected = '2026-12-09' }
            @{ Text = '01/15/2026'; Expected = '2026-01-15' }
            @{ Text = '20261103'; Expected = '2026-11-03' }
            @{ Text = '2026-10-01'; Expected = '2026-10-01' }
        ) {
            $date = InModuleScope WindowsServerAudit -Parameters @{ Text = $Text } { param($Text) ConvertTo-WsaDate -Value $Text }
            $date.ToString('yyyy-MM-dd') | Should -Be $Expected
        }

        It 'parses a hex FILETIME' {
            $hex = '{0:x}' -f ([datetime]::new(2026, 3, 4, 0, 0, 0, [System.DateTimeKind]::Utc)).ToFileTimeUtc()
            $date = InModuleScope WindowsServerAudit -Parameters @{ Hex = $hex } { param($Hex) ConvertTo-WsaDate -Value $Hex }
            $date.ToString('yyyy-MM-dd') | Should -Be '2026-03-04'
        }

        It 'returns nothing for empty or unknown text' {
            InModuleScope WindowsServerAudit {
                ConvertTo-WsaDate -Value '' | Should -BeNullOrEmpty
                ConvertTo-WsaDate -Value $null | Should -BeNullOrEmpty
                ConvertTo-WsaDate -Value 'not a date' | Should -BeNullOrEmpty
            }
        }
    }

    Context 'Get-WsaPatchInfo' {
        BeforeAll {
            Mock -ModuleName WindowsServerAudit Get-WsaSysCimInstance -ParameterFilter { $ClassName -eq 'Win32_QuickFixEngineering' } {
                [pscustomobject]@{ HotFixID = 'KB5000001'; InstalledOn = '10/14/2026' }
                [pscustomobject]@{ HotFixID = 'KB5000003'; InstalledOn = '12/9/2026' }
                [pscustomobject]@{ HotFixID = 'KB5000002'; InstalledOn = '' }
            }
        }

        It 'finds the newest install date' {
            Mock -ModuleName WindowsServerAudit Get-WsaSysPendingUpdate { }
            $result = InModuleScope WindowsServerAudit { Get-WsaPatchInfo }
            $result.HotfixCount | Should -Be 3
            $result.LastHotfixId | Should -Be 'KB5000003'
            $result.LastInstalledOn.ToString('yyyy-MM-dd') | Should -Be '2026-12-09'
            $result.UpdateSearched | Should -BeTrue
            @($result.PendingUpdates).Count | Should -Be 0
        }

        It 'uses the offline search unless asked to go online' {
            Mock -ModuleName WindowsServerAudit Get-WsaSysPendingUpdate { }
            InModuleScope WindowsServerAudit { $null = Get-WsaPatchInfo }
            Should -Invoke -ModuleName WindowsServerAudit Get-WsaSysPendingUpdate -Times 1 -ParameterFilter { -not $Online }
            InModuleScope WindowsServerAudit { $null = Get-WsaPatchInfo -OnlineUpdateSearch }
            Should -Invoke -ModuleName WindowsServerAudit Get-WsaSysPendingUpdate -Times 1 -ParameterFilter { $Online }
        }

        It 'returns waiting updates' {
            Mock -ModuleName WindowsServerAudit Get-WsaSysPendingUpdate {
                [pscustomobject]@{ Title = 'Cumulative update'; KB = 'KB5000010'; Severity = 'Critical' }
            }
            $result = InModuleScope WindowsServerAudit { Get-WsaPatchInfo }
            @($result.PendingUpdates).Count | Should -Be 1
            $result.PendingUpdates[0].KB | Should -Be 'KB5000010'
        }

        It 'skips the update search when asked' {
            Mock -ModuleName WindowsServerAudit Get-WsaSysPendingUpdate { }
            $result = InModuleScope WindowsServerAudit { Get-WsaPatchInfo -SkipUpdateSearch }
            $result.UpdateSearched | Should -BeFalse
            Should -Invoke -ModuleName WindowsServerAudit Get-WsaSysPendingUpdate -Times 0
        }

        It 'keeps the hotfix data when the update search fails' {
            Mock -ModuleName WindowsServerAudit Get-WsaSysPendingUpdate { throw 'Exception from HRESULT: 0x8024402C' }
            $result = InModuleScope WindowsServerAudit { Get-WsaPatchInfo }
            $result.UpdateSearched | Should -BeFalse
            $result.SearchError | Should -BeLike '*0x8024402C*'
            $result.LastHotfixId | Should -Be 'KB5000003'
        }
    }

    Context 'Get-WsaApacheInfo' {
        BeforeAll {
            Mock -ModuleName WindowsServerAudit Get-WsaSysCimInstance -ParameterFilter { $ClassName -eq 'Win32_Service' } {
                [pscustomobject]@{ Name = 'Apache2.4'; State = 'Running'; PathName = '"C:\Apache24\bin\httpd.exe" -k runservice' }
                [pscustomobject]@{ Name = 'Spooler'; State = 'Running'; PathName = 'C:\Windows\System32\spoolsv.exe' }
                [pscustomobject]@{ Name = 'NoPath'; State = 'Stopped'; PathName = $null }
            }
            Mock -ModuleName WindowsServerAudit Test-WsaSysPath { $true }
            Mock -ModuleName WindowsServerAudit Find-WsaSysFile -ParameterFilter { $Filter -eq 'httpd.exe' } {
                'C:\Apache24\bin\httpd.exe'
                'D:\web\apache\bin\httpd.exe'
            }
            Mock -ModuleName WindowsServerAudit Get-WsaSysFileVersion -ParameterFilter { $Path -eq 'C:\Apache24\bin\httpd.exe' } { '2.4.58' }
            Mock -ModuleName WindowsServerAudit Get-WsaSysFileVersion -ParameterFilter { $Path -eq 'D:\web\apache\bin\httpd.exe' } { throw 'Access is denied' }
        }

        It 'finds installs from services and search folders without duplicates' {
            $result = @(InModuleScope WindowsServerAudit { @(Get-WsaApacheInfo -SearchPath 'D:\web') })
            $result.Count | Should -Be 2
            $result[0].Path | Should -Be 'C:\Apache24\bin\httpd.exe'
            $result[0].ServiceName | Should -Be 'Apache2.4'
            $result[0].Version | Should -Be '2.4.58'
            $result[1].ServiceName | Should -BeNullOrEmpty
        }

        It 'records a read error for one install and carries on' {
            $result = @(InModuleScope WindowsServerAudit { @(Get-WsaApacheInfo -SearchPath 'D:\web') })
            $result[1].Version | Should -BeNullOrEmpty
            $result[1].Error | Should -Be 'Access is denied'
        }
    }

    Context 'Get-WsaTomcatInfo' {
        BeforeAll {
            $tomcatHome = 'C:\Program Files\Apache Software Foundation\Tomcat 9.0'
            Mock -ModuleName WindowsServerAudit Get-WsaSysCimInstance -ParameterFilter { $ClassName -eq 'Win32_Service' } {
                [pscustomobject]@{ Name = 'Tomcat9'; State = 'Running'; PathName = '"C:\Program Files\Apache Software Foundation\Tomcat 9.0\bin\Tomcat9.exe" //RS//Tomcat9' }
            }
            Mock -ModuleName WindowsServerAudit Test-WsaSysPath { $true }
            Mock -ModuleName WindowsServerAudit Test-WsaSysPath -ParameterFilter { $Path -eq 'D:\apps\tomcat-10\RELEASE-NOTES' } { $false }
            Mock -ModuleName WindowsServerAudit Find-WsaSysFile -ParameterFilter { $Filter -eq 'catalina.jar' } {
                'D:\apps\tomcat-10\lib\catalina.jar'
            }
            Mock -ModuleName WindowsServerAudit Get-WsaSysFileText -ParameterFilter { $Path -eq "$tomcatHome\RELEASE-NOTES" } {
                "                     Apache Tomcat Version 9.0.85`n                            Release Notes"
            }
            Mock -ModuleName WindowsServerAudit Get-WsaSysJarManifest -ParameterFilter { $Path -eq 'D:\apps\tomcat-10\lib\catalina.jar' } {
                "Manifest-Version: 1.0`r`nImplementation-Title: Apache Tomcat`r`nImplementation-Version: 10.1.20`r`n"
            }
        }

        It 'finds the service install and reads RELEASE-NOTES' {
            $result = @(InModuleScope WindowsServerAudit { @(Get-WsaTomcatInfo -SearchPath 'D:\apps') })
            $result[0].Path | Should -Be $tomcatHome
            $result[0].ServiceName | Should -Be 'Tomcat9'
            $result[0].Version | Should -Be '9.0.85'
        }

        It 'falls back to the catalina.jar manifest' {
            $result = @(InModuleScope WindowsServerAudit { @(Get-WsaTomcatInfo -SearchPath 'D:\apps') })
            $result.Count | Should -Be 2
            $result[1].Path | Should -Be 'D:\apps\tomcat-10'
            $result[1].Version | Should -Be '10.1.20'
        }
    }

    Context 'Get-WsaCertificateInfo' {
        It 'returns subject, thumbprint and expiry' {
            Mock -ModuleName WindowsServerAudit Get-WsaSysCertificate {
                [pscustomobject]@{ Subject = 'CN=app01.example.com'; Thumbprint = 'AB12'; NotAfter = [datetime] '2027-01-10'; HasPrivateKey = $true }
            }
            $result = @(InModuleScope WindowsServerAudit { @(Get-WsaCertificateInfo) })
            $result.Count | Should -Be 1
            $result[0].Subject | Should -Be 'CN=app01.example.com'
            $result[0].NotAfter | Should -Be ([datetime] '2027-01-10')
        }
    }

    Context 'Invoke-WsaCollector' {
        It 'runs only the checks asked for' {
            Mock -ModuleName WindowsServerAudit Get-WsaDiskInfo { [pscustomobject]@{ Drive = 'C:' } }
            Mock -ModuleName WindowsServerAudit Get-WsaUptimeInfo { [pscustomobject]@{ LastBootUpTime = [datetime]::Now } }
            Mock -ModuleName WindowsServerAudit Get-WsaServiceInfo { }
            $raw = InModuleScope WindowsServerAudit { Invoke-WsaCollector -Options @{ Check = @('Disk', 'Uptime') } }
            @($raw.Results).Count | Should -Be 2
            $raw.Results[0].Check | Should -Be 'Disk'
            $raw.ComputerName | Should -Be ([System.Environment]::MachineName)
            Should -Invoke -ModuleName WindowsServerAudit Get-WsaServiceInfo -Times 0
        }

        It 'keeps going when one check throws' {
            Mock -ModuleName WindowsServerAudit Get-WsaDiskInfo { throw 'Invalid class' }
            Mock -ModuleName WindowsServerAudit Get-WsaUptimeInfo { [pscustomobject]@{ LastBootUpTime = [datetime]::Now } }
            $raw = InModuleScope WindowsServerAudit { Invoke-WsaCollector -Options @{ Check = @('Disk', 'Uptime') } }
            $raw.Results[0].Error | Should -Be 'Invalid class'
            $raw.Results[1].Error | Should -BeNullOrEmpty
            $raw.Results[1].Data | Should -Not -BeNullOrEmpty
        }
    }
}
