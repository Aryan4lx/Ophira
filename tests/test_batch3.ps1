# test_batch3.ps1 - Import-CaseCsv memo cache: repeats reuse parsed rows, Save-Rows
# invalidates, external file changes invalidate via mtime+length stamp.
$ErrorActionPreference = 'Stop'
$src = Get-Content (Join-Path $PSScriptRoot '..\Ophira.ps1') -Raw
$pass = 0; $fail = 0
function Check([string]$label, [bool]$ok) {
    if ($ok) { $script:pass++; Write-Host "  [ok] $label" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  [FAIL] $label" -ForegroundColor Red }
}
function Get-Fn([string]$name) {
    $m = [regex]::Match($src, "(?s)function $name \{.*?\r?\n\}")
    if (-not $m.Success) { throw "extract failed: $name" }
    return $m.Value
}
$script:CsvCatMap = @{}
function Write-CaseLog { param([string]$Message, [string]$Color = 'Gray') }
Invoke-Expression (Get-Fn 'Get-CaseCsvPath')
Invoke-Expression (Get-Fn 'Get-CaseCsvFullPath')
Invoke-Expression (Get-Fn 'Save-Rows')
Invoke-Expression (Get-Fn 'Import-CaseCsv')

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("ophira_b3_" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    $CsvDir = $tmp
    Save-Rows -Name 'demo' -Rows @([pscustomobject]@{ A = '1'; B = 'x' })
    $r1 = @(Import-CaseCsv 'demo')
    $r2 = @(Import-CaseCsv 'demo')
    Check "cache: read returns saved row" ($r1.Count -eq 1 -and $r1[0].A -eq '1')

    # Prove the second read reused the parsed objects (no re-parse => same references)
    Check "cache: second import hit returns the cached object instances" ([object]::ReferenceEquals($r1[0], $r2[0]))

    # Save-Rows must invalidate the memoized entry
    Save-Rows -Name 'demo' -Rows @([pscustomobject]@{ A = '2'; B = 'y' }, [pscustomobject]@{ A = '2'; B = 'z' })
    $r3 = @(Import-CaseCsv 'demo')
    Check "cache: Save-Rows invalidation returns fresh content" ($r3.Count -eq 2 -and $r3[0].B -eq 'y' -and -not [object]::ReferenceEquals($r1[0], $r3[0]))

    # External direct write (stamp change) must be seen without Save-Rows
    $f = Join-Path $CsvDir 'demo.csv'
    [IO.File]::WriteAllText($f, "A,B`r`n9,external`r`n", (New-Object System.Text.UTF8Encoding($false)))
    $r4 = @(Import-CaseCsv 'demo')
    Check "cache: external overwrite invalidated by stamp" ($r4.Count -eq 1 -and $r4[0].B -eq 'external')

    # Missing file -> empty, no throw, nothing cached
    $r5 = @(Import-CaseCsv 'nope')
    Check "cache: missing csv returns empty" ($r5.Count -eq 0)

    # # no entries marker cached as empty and not reparsed
    [IO.File]::WriteAllText((Join-Path $CsvDir 'emptyone.csv'), "# no entries`r`n", (New-Object System.Text.UTF8Encoding($false)))
    $e1 = @(Import-CaseCsv 'emptyone')
    $e2 = @(Import-CaseCsv 'emptyone')
    Check "cache: # no entries marker returns empty twice" ($e1.Count -eq 0 -and $e2.Count -eq 0)

    # FAILED marker logs and returns empty (not cached)
    $script:logs = New-Object System.Collections.Generic.List[string]
    function Write-CaseLog { param([string]$Message, [string]$Color = 'Gray') $script:logs.Add($Message) }
    [IO.File]::WriteAllText((Join-Path $CsvDir 'badone.csv'), "FAILED: disk full`r`n", (New-Object System.Text.UTF8Encoding($false)))
    $b1 = @(Import-CaseCsv 'badone')
    $b2 = @(Import-CaseCsv 'badone')
    Check "cache: FAILED marker returns empty and warns each call" ($b1.Count -eq 0 -and $b2.Count -eq 0 -and $script:logs.Count -eq 2)
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host "PASSED: $pass FAILED: $fail"
if ($fail -gt 0) { exit 1 }
exit 0
