# Runs the real checks against the machine running the tests. Windows only;
# CI runs these on the GitHub-hosted Windows runner.

BeforeDiscovery {
    $script:NotWindows = $env:OS -ne 'Windows_NT'
}

BeforeAll {
    $modulePath = Join-Path -Path $PSScriptRoot -ChildPath '../WindowsServerAudit/WindowsServerAudit.psd1'
    Import-Module $modulePath -Force
}

Describe 'Integration: local Windows machine' -Tag 'Integration' -Skip:$NotWindows {

    BeforeAll {
        $script:Findings = @(Invoke-ServerAudit -SkipUpdateSearch)
    }

    It 'returns findings for every check' {
        $checks = $script:Findings | ForEach-Object { $_.Check } | Sort-Object -Unique
        $checks | Should -Be (@('Apache', 'Certificates', 'Disk', 'Patches', 'PendingReboot', 'Services', 'Tomcat', 'Uptime') | Sort-Object)
    }

    It 'reads <Check> without errors' -TestCases @(
        @{ Check = 'Services' }, @{ Check = 'Disk' }, @{ Check = 'PendingReboot' },
        @{ Check = 'Uptime' }, @{ Check = 'Certificates' }, @{ Check = 'Patches' }
    ) {
        $errors = @($script:Findings | Where-Object { $_.Check -eq $Check -and $_.Status -eq 'Error' })
        $errors | Should -BeNullOrEmpty
    }

    It 'reports the system drive' {
        $disk = $script:Findings | Where-Object { $_.Check -eq 'Disk' -and $_.Item -eq $env:SystemDrive }
        $disk | Should -Not -BeNullOrEmpty
        $disk.Value | Should -BeGreaterThan 0
    }

    It 'finds the installed hotfixes' {
        $last = $script:Findings | Where-Object { $_.Check -eq 'Patches' -and $_.Item -eq 'Last update installed' }
        $last.Status | Should -BeIn 'Pass', 'Warning', 'Info'
    }

    It 'writes an HTML report from real data' {
        $path = Join-Path -Path $TestDrive -ChildPath 'local.html'
        $script:Findings | Export-ServerAuditReport -Path $path
        (Get-Content -Path $path -Raw) | Should -Match $env:COMPUTERNAME
    }

    It 'runs the remote script block on its own in a new process' {
        # Start-Job runs the block in a separate PowerShell process with no
        # module loaded and returns deserialized objects, like remoting does.
        $sb = InModuleScope WindowsServerAudit { Get-WsaRemoteScriptBlock }
        $options = @{ Check = @('Disk', 'Uptime', 'Services', 'Certificates'); ExcludeService = @(); SkipUpdateSearch = $true }
        $job = Start-Job -ScriptBlock $sb -ArgumentList $options
        $raw = $job | Wait-Job -Timeout 120 | Receive-Job
        $job | Remove-Job -Force

        $raw.ComputerName | Should -Be $env:COMPUTERNAME
        @($raw.Results).Count | Should -Be 4
        foreach ($result in $raw.Results) {
            $result.Error | Should -BeNullOrEmpty -Because "$($result.Check) should run in a clean process"
        }
    }
}
