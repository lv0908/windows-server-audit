BeforeAll {
    $modulePath = Join-Path -Path $PSScriptRoot -ChildPath '../WindowsServerAudit/WindowsServerAudit.psd1'
    Import-Module $modulePath -Force

    $at = [datetime] '2026-12-30T09:15:00'
    $script:Findings = InModuleScope WindowsServerAudit -Parameters @{ At = $at } {
        param($At)
        $app01 = 'app01'
        $app02 = 'app02'
        $down01 = 'down01'
        New-WsaFinding -ComputerName $app01 -Check 'Disk' -Status Pass -Item 'C:' -Detail '40 GB free of 100 GB (40%)' -Value 40 -CollectedAt $At
        New-WsaFinding -ComputerName $app01 -Check 'Services' -Status Fail -Item 'App pool (AppPool)' -Detail 'Start type Automatic, state Stopped' -CollectedAt $At
        New-WsaFinding -ComputerName $app02 -Check 'Certificates' -Status Warning -Item 'CN=<app02>&co' -Detail '10 days left' -Value 10 -CollectedAt $At
        New-WsaFinding -ComputerName $down01 -Check 'Connection' -Status Error -Detail 'WinRM cannot complete the operation'
    }
}

Describe 'Export-ServerAuditReport' {

    It 'writes CSV with one row per finding' {
        $path = Join-Path -Path $TestDrive -ChildPath 'audit.csv'
        $script:Findings | Export-ServerAuditReport -Path $path
        $rows = @(Import-Csv -Path $path)
        $rows.Count | Should -Be 4
        $rows[0].ComputerName | Should -Be 'app01'
        $rows[0].Value | Should -Be '40'
        $rows[0].CollectedAt | Should -Be '2026-12-30T09:15:00'
        $rows[3].CollectedAt | Should -Be ''
        ($rows[0].PSObject.Properties.Name -join ',') | Should -Be 'ComputerName,Check,Status,Item,Detail,Value,CollectedAt'
    }

    It 'writes JSON as an array even for one finding' {
        $path = Join-Path -Path $TestDrive -ChildPath 'one.json'
        $script:Findings[0] | Export-ServerAuditReport -Path $path
        $json = Get-Content -Path $path -Raw | ConvertFrom-Json
        @($json).Count | Should -Be 1
        (Get-Content -Path $path -Raw).TrimStart() | Should -BeLike '`[*'
        $json[0].Status | Should -Be 'Pass'
    }

    It 'writes an HTML report with a summary and escaped text' {
        $path = Join-Path -Path $TestDrive -ChildPath 'report.html'
        $file = $script:Findings | Export-ServerAuditReport -Path $path -Title 'Weekly audit' -PassThru
        $file | Should -BeOfType [System.IO.FileInfo]
        $html = Get-Content -Path $path -Raw
        $html | Should -Match '<title>Weekly audit</title>'
        $html | Should -Match '3 server\(s\), 4 finding\(s\)'
        $html | Should -Match 'CN=&lt;app02&gt;&amp;co'
        $html | Should -Not -Match 'CN=<app02>'
        $html | Should -Match '<td class="Fail">Fail</td><td>Services</td>'
    }

    It 'lists the worst status first for each server' {
        $path = Join-Path -Path $TestDrive -ChildPath 'order.html'
        $script:Findings | Export-ServerAuditReport -Path $path
        $html = Get-Content -Path $path -Raw
        $html.IndexOf('<td class="Fail">Fail</td><td>Services') | Should -BeLessThan $html.IndexOf('<td class="Pass">Pass</td><td>Disk')
    }

    It 'uses -Format over the file extension' {
        $path = Join-Path -Path $TestDrive -ChildPath 'report.txt'
        $script:Findings | Export-ServerAuditReport -Path $path -Format Json
        { Get-Content -Path $path -Raw | ConvertFrom-Json } | Should -Not -Throw
    }

    It 'throws when the format cannot be worked out' {
        { $script:Findings | Export-ServerAuditReport -Path (Join-Path -Path $TestDrive -ChildPath 'report.txt') } | Should -Throw '*Cannot tell the format*'
    }

    It 'creates the folder when it does not exist' {
        $path = Join-Path -Path $TestDrive -ChildPath 'new/folder/audit.csv'
        $script:Findings | Export-ServerAuditReport -Path $path
        Test-Path -Path $path | Should -BeTrue
    }

    It 'writes UTF-8 without a byte order mark' {
        $path = Join-Path -Path $TestDrive -ChildPath 'bom.csv'
        $script:Findings | Export-ServerAuditReport -Path $path
        $bytes = [System.IO.File]::ReadAllBytes($path)
        $bytes[0] | Should -Not -Be 0xEF
    }
}
