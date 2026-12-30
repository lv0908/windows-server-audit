function Export-ServerAuditReport {
    <#
    .SYNOPSIS
    Saves audit findings to a CSV, JSON or HTML file.

    .DESCRIPTION
    Takes the output of Invoke-ServerAudit and writes it to a file on the
    machine that ran the audit. The format comes from -Format, or from the
    file extension when -Format is not given.

    The HTML report is one self-contained file: a summary table with the
    count of each status per server, then every finding grouped by server
    with the worst status first.

    .EXAMPLE
    Invoke-ServerAudit -ComputerName web01, web02 | Export-ServerAuditReport -Path .\audit.html

    .EXAMPLE
    $findings = Invoke-ServerAudit
    $findings | Export-ServerAuditReport -Path .\audit.csv
    $findings | Export-ServerAuditReport -Path .\audit.json
    #>
    [CmdletBinding()]
    [OutputType([System.IO.FileInfo])]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]
        [psobject[]] $InputObject,

        [Parameter(Mandatory, Position = 0)]
        [string] $Path,

        [ValidateSet('Csv', 'Json', 'Html')]
        [string] $Format,

        [string] $Title = 'Windows server audit',

        [switch] $PassThru
    )

    begin {
        $findings = New-Object System.Collections.Generic.List[object]
    }

    process {
        foreach ($item in $InputObject) {
            if ($null -ne $item) { $findings.Add($item) }
        }
    }

    end {
        if (-not $Format) {
            switch -Regex ([System.IO.Path]::GetExtension($Path)) {
                '^\.csv$' { $Format = 'Csv' }
                '^\.json$' { $Format = 'Json' }
                '^\.html?$' { $Format = 'Html' }
                default { throw "Cannot tell the format from '$Path'. Use -Format Csv, Json or Html." }
            }
        }

        $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $folder = [System.IO.Path]::GetDirectoryName($fullPath)
        if ($folder -and -not (Test-Path -LiteralPath $folder)) {
            $null = New-Item -Path $folder -ItemType Directory -Force
        }

        $rows = @($findings | ForEach-Object { ConvertTo-WsaReportRow -Finding $_ })

        switch ($Format) {
            'Csv' {
                $text = ($rows | ConvertTo-Csv -NoTypeInformation) -join [Environment]::NewLine
            }
            'Json' {
                $text = ConvertTo-Json -InputObject $rows -Depth 4
            }
            'Html' {
                $text = ConvertTo-WsaHtmlReport -Row $rows -Title $Title
            }
        }

        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($fullPath, $text + [Environment]::NewLine, $utf8NoBom)
        Write-Verbose "Wrote $($rows.Count) finding(s) to $fullPath"

        if ($PassThru) { Get-Item -LiteralPath $fullPath }
    }
}

function ConvertTo-WsaReportRow {
    # Flattens a finding into plain strings, so CSV and JSON look the same
    # on Windows PowerShell 5.1 and PowerShell 7.
    [CmdletBinding()]
    param([Parameter(Mandatory)] [psobject] $Finding)
    $collected = ''
    if ($Finding.CollectedAt) { $collected = ([datetime] $Finding.CollectedAt).ToString('yyyy-MM-ddTHH:mm:ss') }
    $value = ''
    if ($null -ne $Finding.Value) { $value = [string] $Finding.Value }
    [pscustomobject][ordered]@{
        ComputerName = [string] $Finding.ComputerName
        Check        = [string] $Finding.Check
        Status       = [string] $Finding.Status
        Item         = [string] $Finding.Item
        Detail       = [string] $Finding.Detail
        Value        = $value
        CollectedAt  = $collected
    }
}

function Get-WsaStatusRank {
    [CmdletBinding()]
    [OutputType([int])]
    param([string] $Status)
    switch ($Status) {
        'Fail' { 0 }
        'Error' { 1 }
        'Warning' { 2 }
        'Info' { 3 }
        'Pass' { 4 }
        default { 5 }
    }
}

function ConvertTo-WsaHtmlReport {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyCollection()] [object[]] $Row = @(),
        [string] $Title = 'Windows server audit'
    )
    $enc = { param($s) [System.Net.WebUtility]::HtmlEncode([string] $s) }
    $statuses = 'Fail', 'Error', 'Warning', 'Info', 'Pass'
    $servers = @($Row | ForEach-Object { $_.ComputerName } | Select-Object -Unique)

    $sb = New-Object System.Text.StringBuilder
    $null = $sb.AppendLine('<!DOCTYPE html>')
    $null = $sb.AppendLine('<html lang="en"><head><meta charset="utf-8">')
    $null = $sb.AppendLine("<title>$(& $enc $Title)</title>")
    $null = $sb.AppendLine(@'
<style>
body { font-family: Segoe UI, Arial, sans-serif; margin: 24px; color: #1f2328; }
h1 { font-size: 22px; margin-bottom: 4px; }
h2 { font-size: 17px; margin-top: 28px; }
p.meta { color: #59636e; margin-top: 0; }
table { border-collapse: collapse; width: 100%; margin-top: 8px; font-size: 13px; }
th, td { border: 1px solid #d1d9e0; padding: 5px 8px; text-align: left; vertical-align: top; }
th { background: #f6f8fa; }
td.n { text-align: right; }
.Fail { background: #ffebe9; color: #82071e; font-weight: 600; }
.Error { background: #fff1e5; color: #953800; font-weight: 600; }
.Warning { background: #fff8c5; color: #7d4e00; }
.Info { color: #59636e; }
.Pass { color: #116329; }
</style>
'@)
    $null = $sb.AppendLine('</head><body>')
    $null = $sb.AppendLine("<h1>$(& $enc $Title)</h1>")
    $generated = [datetime]::Now.ToString('yyyy-MM-dd HH:mm')
    $null = $sb.AppendLine("<p class=""meta"">Generated $generated. $($servers.Count) server(s), $($Row.Count) finding(s).</p>")

    $null = $sb.AppendLine('<h2>Summary</h2>')
    $null = $sb.AppendLine('<table><tr><th>Server</th>' + (($statuses | ForEach-Object { "<th>$_</th>" }) -join '') + '</tr>')
    foreach ($server in $servers) {
        $serverRows = @($Row | Where-Object { $_.ComputerName -eq $server })
        $cells = foreach ($status in $statuses) {
            $count = @($serverRows | Where-Object { $_.Status -eq $status }).Count
            $class = ''
            if ($count -gt 0) { $class = " $status" }
            "<td class=""n$class"">$count</td>"
        }
        $null = $sb.AppendLine("<tr><td>$(& $enc $server)</td>$($cells -join '')</tr>")
    }
    $null = $sb.AppendLine('</table>')

    foreach ($server in $servers) {
        $null = $sb.AppendLine("<h2>$(& $enc $server)</h2>")
        $null = $sb.AppendLine('<table><tr><th>Status</th><th>Check</th><th>Item</th><th>Detail</th></tr>')
        $serverRows = @($Row | Where-Object { $_.ComputerName -eq $server } |
                Sort-Object -Property @{ Expression = { Get-WsaStatusRank -Status $_.Status } }, Check, Item)
        foreach ($r in $serverRows) {
            $status = & $enc $r.Status
            $null = $sb.AppendLine("<tr><td class=""$status"">$status</td><td>$(& $enc $r.Check)</td><td>$(& $enc $r.Item)</td><td>$(& $enc $r.Detail)</td></tr>")
        }
        $null = $sb.AppendLine('</table>')
    }

    $null = $sb.AppendLine('</body></html>')
    $sb.ToString()
}
