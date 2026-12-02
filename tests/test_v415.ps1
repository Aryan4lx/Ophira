# test_v415 - v7.0 fleet sweep history (verdict drift across sweeps)
# Red-green house style: extract real functions from Ophira.ps1, feed synthetic rows.
$ErrorActionPreference = 'Stop'
$script:pass = 0; $script:fail = 0
function Check { param([string]$Name, [bool]$Ok) if ($Ok) { $script:pass++ } else { $script:fail++; Write-Host "  [FAIL] $Name" -ForegroundColor Red } }
$script:src = Get-Content (Join-Path $PSScriptRoot '..\Ophira.ps1') -Raw
function Get-Fn {
    param([string]$Name)
    $m = [regex]::Match($script:src, "(?s)function $Name \{.*?\r?\n\}")
    if (-not $m.Success) { throw "function $Name not found" }
    return $m.Value
}
Invoke-Expression (Get-Fn 'New-FleetHistory')

# ---- F: history function
# F1: empty prev -> one row per current host, stamp carried
$h1 = @(New-FleetHistory -PrevHistory @() -CurrHosts @(
    [pscustomobject]@{ Host = 'BOXA'; Verdict = 'OK'; VerdictRank = 0; Confidence = 25; Signals = ''; Preset = 'quick' },
    [pscustomobject]@{ Host = 'BOXB'; Verdict = 'SUSPICIOUS'; VerdictRank = 2; Confidence = 40; Signals = 'x2'; Preset = 'full' }
) -SweepStamp '2026-12-02 18:00')
Check "F1: first sweep -> one history row per host" ($h1.Count -eq 2 -and "$($h1[0].Sweep)" -eq '2026-12-02 18:00' -and "$($h1[0].Host)" -eq 'BOXA')

# F2: prev history preserved (prepended, so newest sweep is last)
$prev = @([pscustomobject]@{ Sweep = '2026-12-01 09:00'; Host = 'BOXA'; Verdict = 'OK'; Rank = 0; Confidence = '20'; Signals = ''; Preset = 'quick' })
$h2 = @(New-FleetHistory -PrevHistory $prev -CurrHosts @(
    [pscustomobject]@{ Host = 'BOXA'; Verdict = 'LIKELY COMPROMISED'; VerdictRank = 3; Confidence = 74; Signals = 'x7'; Preset = 'full' }
) -SweepStamp '2026-12-02 18:00')
Check "F2: prev rows kept + new row appended" ($h2.Count -eq 2 -and "$($h2[0].Sweep)" -eq '2026-12-01 09:00' -and "$($h2[1].Verdict)" -eq 'LIKELY COMPROMISED')

# F3: rank survives as int-ish (string round-trip safe)
Check "F3: rank carried for badge classes" ("$($h2[1].Rank)" -eq '3')

# ---- W: wiring pins
Check "W1: prev-snapshot loads fleet_history.csv" ($script:src.Contains("'fleet_history.csv'"))
$iHistLoad = $script:src.IndexOf("'fleet_history.csv'")
$iTrend = $script:src.IndexOf('New-FleetTrend -PrevHosts')
Check "W2: history loads with the other previous fleet outputs (before the trend call)" ($iHistLoad -ge 0 -and $iTrend -gt $iHistLoad)
$iHostsExport = $script:src.IndexOf("Export-Csv -LiteralPath `$hostsCsv")
$iHistCall = $script:src.IndexOf('New-FleetHistory -PrevHistory')
Check "W3: history appended after this sweep's fleet_hosts.csv is final" ($iHistCall -gt $iHostsExport -and $iHistCall -gt 0)
Check "W4: fleet report renders a verdict-history section" ($script:src.Contains('Verdict history across sweeps'))
Check "W5: history section reuses the V-rank badge classes" ($script:src.Contains("V`$(`$hr[0].Rank)"))
Check "W6: history meta explains the csv + honest missing-sweep dash" ($script:src.Contains('fleet_history.csv') -and $script:src.Contains('not collected in that sweep'))
Check "W7: last 8 sweeps cap on columns" ($script:src.Contains('Select-Object -Last 8'))

Write-Host ""
Write-Host "test_v415: $script:pass passed, $script:fail failed" -ForegroundColor $(if ($script:fail -eq 0) { 'Green' } else { 'Red' })
if ($script:fail -gt 0) { exit 1 }