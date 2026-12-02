# Test 421: per-rule false-positive notes appendix in the report
# Get-RuleFpNotes: static map rule name -> known benign shapes. Report renders the note only
# for rules that FIRED in this case, with a drift guard: every key must be a real rule name.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$script:fail = 0; $script:pass = 0
$script:src = Get-Content (Join-Path $PSScriptRoot '..\Ophira.ps1') -Raw

function Check([string]$name, [bool]$ok) {
    if ($ok) { $script:pass++; Write-Host ("  PASS  {0}" -f $name) -ForegroundColor Green }
    else { $script:fail++; Write-Host ("  FAIL  {0}" -f $name) -ForegroundColor Red }
}

function Get-Fn([string]$name) {
    $m = [regex]::Match($script:src, "(?s)function $name \{.*?\r?\n\}")
    if (-not $m.Success) { throw "function $name not found" }
    return $m.Value
}

# U1 drift guard: every notes key is a rule the tool actually emits
try {
    Invoke-Expression (Get-Fn 'Get-RuleFpNotes')
    $notes = Get-RuleFpNotes
    Check "U1a: notes map has substance (>= 12 rules)" ($notes.Count -ge 12)
    $emitted = @([regex]::Matches($script:src, '& \$find ''([^'']+)''') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
    $stale = @($notes.Keys | Where-Object { $emitted -notcontains $_ })
    Check "U1b: every notes key is an emitted rule name (stale: $($stale -join '; '))" ($stale.Count -eq 0)
    $short = @($notes.Keys | Where-Object { "$($notes[$_])".Length -lt 40 })
    Check "U2: every note says something (>= 40 chars)" ($short.Count -eq 0)
} catch {
    Check "U1a: notes map has substance (>= 12 rules)" $false
    Check "U1b: every notes key is an emitted rule name" $false
    Check "U2: every note says something (>= 40 chars)" $false
}

# P1: appendix renders after the posture matrix, before the next report section, guarded
$iPost = $script:src.IndexOf('Attack chain coverage')
$iFp = $script:src.IndexOf('False-positive notes (rules that fired)')
Check "P1: appendix section present after the posture matrix" ($iPost -gt 0 -and $iFp -gt $iPost)
Check "P2: Get-Command guard so older harness extractions keep working" ($script:src.Contains("if ((Get-Command Get-RuleFpNotes -ErrorAction SilentlyContinue)"))
$needleFired = '$firedNames = @(Import-CaseCsv ''hunt_findings'')'
Check "P3: renders only rules that FIRED (fired-name filter)" ($script:src.Contains($needleFired))

Write-Host ("RESULT: {0} passed, {1} failed" -f $script:pass, $script:fail)
if ($script:fail -gt 0) { exit 1 }
