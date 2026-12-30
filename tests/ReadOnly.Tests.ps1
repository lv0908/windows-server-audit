# The code sent to servers must only read. These tests parse the script block
# that Invoke-ServerAudit sends and fail if it calls any command or method that
# is not on the lists below. Adding a new call means adding it here on purpose.

BeforeAll {
    $modulePath = Join-Path -Path $PSScriptRoot -ChildPath '../WindowsServerAudit/WindowsServerAudit.psd1'
    Import-Module $modulePath -Force

    $script:RemoteText = InModuleScope WindowsServerAudit { (Get-WsaRemoteScriptBlock).ToString() }
    $script:FunctionNames = InModuleScope WindowsServerAudit { @(Get-WsaCollectorFunctionName) }
    $tokens = $null
    $parseErrors = $null
    $script:Ast = [System.Management.Automation.Language.Parser]::ParseInput($script:RemoteText, [ref] $tokens, [ref] $parseErrors)
    $script:ParseErrors = $parseErrors

    $script:AllowedCommands = @(
        'Get-CimInstance', 'Get-ItemProperty', 'Test-Path', 'Get-Item', 'Get-Content',
        'Get-ChildItem', 'Add-Type', 'New-Object', 'ForEach-Object', 'Where-Object',
        'Select-Object'
    )
    $script:AllowedMethods = @(
        # Windows Update Agent: search only
        'CreateUpdateSearcher', 'Search',
        # reading a jar
        'OpenRead', 'GetEntry', 'Open', 'ReadToEnd', 'Dispose',
        # in-memory helpers
        'Add', 'ToArray', 'Contains', 'ToLowerInvariant', 'Trim', 'TrimEnd',
        'TryParseExact', 'FromFileTimeUtc', 'ToInt64', 'Round'
    )
}

Describe 'Remote script block' {

    It 'parses without errors' {
        $script:ParseErrors.Count | Should -Be 0
    }

    It 'defines every collector function' {
        foreach ($name in $script:FunctionNames) {
            $script:RemoteText | Should -Match "function $([regex]::Escape($name)) \{"
        }
    }

    It 'calls only collector functions and read-only cmdlets' {
        $commands = $script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) |
            ForEach-Object { $_.GetCommandName() } | Where-Object { $_ } | Sort-Object -Unique
        $notAllowed = @($commands | Where-Object { $_ -notin $script:AllowedCommands -and $_ -notin $script:FunctionNames })
        $notAllowed | Should -BeNullOrEmpty -Because 'only read-only commands may run on the audited server'
    }

    It 'calls only allowed .NET and COM methods' {
        $methods = $script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true) |
            ForEach-Object { $_.Member.Value } | Sort-Object -Unique
        $notAllowed = @($methods | Where-Object { $_ -notin $script:AllowedMethods })
        $notAllowed | Should -BeNullOrEmpty -Because 'only read-only methods may run on the audited server'
    }

    It 'sets no property except a local splat entry and the update searcher Online flag' {
        $assignments = $script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left -is [System.Management.Automation.Language.MemberExpressionAst] }, $true)
        @($assignments | ForEach-Object { $_.Left.Extent.Text }) | Sort-Object | Should -Be @('$params.Filter', '$searcher.Online')
    }

    It 'opens New-Object only for the update session, lists and a stream reader' {
        $newObjects = $script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'New-Object' }, $true) |
            ForEach-Object { $_.Extent.Text }
        foreach ($text in $newObjects) {
            $text | Should -Match 'Microsoft\.Update\.Session|System\.Collections\.Generic\.List|System\.IO\.StreamReader'
        }
    }

    It 'only runs on the server what the collector list names' {
        $defined = $script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) |
            ForEach-Object { $_.Name }
        ($defined | Sort-Object) | Should -Be ($script:FunctionNames | Sort-Object)
    }
}
