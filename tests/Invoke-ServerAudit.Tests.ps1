BeforeAll {
    $modulePath = Join-Path -Path $PSScriptRoot -ChildPath '../WindowsServerAudit/WindowsServerAudit.psd1'
    Import-Module $modulePath -Force

    function Get-TestRaw {
        param([string] $Name = 'SRV01')
        [pscustomobject]@{
            ComputerName = $Name
            CollectedAt  = [datetime]::Now
            Results      = @(
                [pscustomobject]@{ Check = 'PendingReboot'; Data = [pscustomobject]@{ RebootPending = $false; Reasons = @() }; Error = $null }
            )
        }
    }
}

Describe 'Invoke-ServerAudit' {

    Context 'local computer' {
        BeforeAll {
            Mock -ModuleName WindowsServerAudit Invoke-WsaCollector { Get-TestRaw -Name ([System.Environment]::MachineName) }
            Mock -ModuleName WindowsServerAudit Invoke-Command { }
        }

        It 'audits localhost without remoting' {
            $f = @(Invoke-ServerAudit)
            $f.Count | Should -Be 1
            $f[0].ComputerName | Should -Be ([System.Environment]::MachineName)
            $f[0].Status | Should -Be 'Pass'
            Should -Invoke -ModuleName WindowsServerAudit Invoke-WsaCollector -Times 1
            Should -Invoke -ModuleName WindowsServerAudit Invoke-Command -Times 0
        }

        It 'passes the checks and options to the collector' {
            $null = Invoke-ServerAudit -Check Disk, Apache -ExcludeService 'Foo*' -ApacheSearchPath 'D:\web' -SkipUpdateSearch
            Should -Invoke -ModuleName WindowsServerAudit Invoke-WsaCollector -Times 1 -ParameterFilter {
                ($Options.Check -join ',') -eq 'Disk,Apache' -and
                ($Options.ExcludeService -join ',') -eq 'Foo*' -and
                ($Options.ApacheSearchPath -join ',') -eq 'D:\web' -and
                $Options.SkipUpdateSearch -eq $true
            }
        }

        It 'treats the machine name and "." as local' {
            $null = Invoke-ServerAudit -ComputerName ([System.Environment]::MachineName), '.'
            Should -Invoke -ModuleName WindowsServerAudit Invoke-Command -Times 0
        }

        It 'uses remoting for localhost when a credential is given' {
            $cred = New-Object System.Management.Automation.PSCredential('admin', (New-Object System.Security.SecureString))
            $server = 'localhost'
            $null = Invoke-ServerAudit -ComputerName $server -Credential $cred
            Should -Invoke -ModuleName WindowsServerAudit Invoke-Command -Times 1 -ParameterFilter { $Credential.UserName -eq 'admin' }
            Should -Invoke -ModuleName WindowsServerAudit Invoke-WsaCollector -Times 0
        }
    }

    Context 'remote servers' {
        BeforeAll {
            Mock -ModuleName WindowsServerAudit Invoke-WsaCollector { }
            Mock -ModuleName WindowsServerAudit Invoke-Command {
                foreach ($name in $ComputerName) {
                    if ($name -eq 'down01') {
                        # What Invoke-Command puts on the error stream for a server it cannot reach.
                        $exception = New-Object System.Exception('[down01] Connecting to remote server down01 failed: WinRM cannot complete the operation.')
                        New-Object System.Management.Automation.ErrorRecord($exception, 'PSSessionStateBroken', 'OpenError', $name)
                        continue
                    }
                    $raw = Get-TestRaw -Name $name.ToUpper()
                    $raw | Add-Member -NotePropertyName PSComputerName -NotePropertyValue $name
                    $raw
                }
            }
        }

        It 'sends every remote server in one Invoke-Command call' {
            $servers = 'app01', 'app02'
            $null = Invoke-ServerAudit -ComputerName $servers -ThrottleLimit 8
            Should -Invoke -ModuleName WindowsServerAudit Invoke-Command -Times 1 -Exactly -ParameterFilter {
                ($ComputerName -join ',') -eq 'app01,app02' -and $ThrottleLimit -eq 8 -and $ScriptBlock -is [scriptblock]
            }
        }

        It 'returns findings in the order the servers were given' {
            $servers = 'app02', 'app01'
            $f = @(Invoke-ServerAudit -ComputerName $servers)
            $f.ComputerName | Should -Be @('app02', 'app01')
        }

        It 'reports a server that cannot be reached as a Connection error' {
            $servers = 'app01', 'down01'
            $f = @(Invoke-ServerAudit -ComputerName $servers)
            $f.Count | Should -Be 2
            $down = $f | Where-Object ComputerName -eq 'down01'
            $down.Check | Should -Be 'Connection'
            $down.Status | Should -Be 'Error'
            $down.Detail | Should -BeLike '*WinRM cannot complete the operation*'
        }

        It 'carries on past an unreachable server under -ErrorAction Stop' {
            $servers = 'down01', 'app01'
            $f = @(Invoke-ServerAudit -ComputerName $servers -ErrorAction Stop)
            $f.Count | Should -Be 2
            $f[0].Status | Should -Be 'Error'
            $f[1].Status | Should -Be 'Pass'
        }

        It 'reads server names from the pipeline, including Import-Csv rows' {
            $rows = 'ComputerName', 'app01', 'app02', 'app01' | ConvertFrom-Csv
            $f = @($rows | Invoke-ServerAudit)
            $f.Count | Should -Be 2
        }

        It 'sends a script block that defines the collector and calls it' {
            $server = 'app01'
            $null = Invoke-ServerAudit -ComputerName $server
            Should -Invoke -ModuleName WindowsServerAudit Invoke-Command -Times 1 -ParameterFilter {
                $text = $ScriptBlock.ToString()
                $text -match 'function Invoke-WsaCollector' -and $text.TrimEnd() -match 'Invoke-WsaCollector -Options \$Options$'
            }
        }
    }

    Context 'parameter checks' {
        It 'rejects a critical disk threshold that is not below the warning one' {
            { Invoke-ServerAudit -DiskWarningPercent 10 -DiskCriticalPercent 15 } | Should -Throw '*must be lower*'
        }

        It 'rejects a minimum version that is not a version number' {
            { Invoke-ServerAudit -TomcatMinimumVersion 'nine' } | Should -Throw "*'nine' is not a version number*"
        }

        It 'rejects an unknown check name' {
            { Invoke-ServerAudit -Check 'Firewall' } | Should -Throw
        }
    }
}
