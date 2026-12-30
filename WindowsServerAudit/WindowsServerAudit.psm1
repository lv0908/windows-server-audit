$here = $PSScriptRoot
foreach ($folder in 'Private', 'Public') {
    foreach ($file in Get-ChildItem -Path (Join-Path -Path $here -ChildPath $folder) -Filter '*.ps1' | Sort-Object Name) {
        . $file.FullName
    }
}

Export-ModuleMember -Function 'Invoke-ServerAudit', 'Export-ServerAuditReport'
