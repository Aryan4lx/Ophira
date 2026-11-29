# E2E for v7.0 fleet-over-time trend: two fixture cases, two consecutive Analyze sweeps.
# Sweep 1: baseline (no trend output expected). Mutate verdict + add new shared hash.
# Sweep 2: expect Escalated + NewSharedIndicator rows, fleet_trend.csv, HTML section.
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$tmp = Join-Path $env:TEMP 'ophira_fleet_trend_e2e'
if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force }
New-Item -ItemType Directory -Path $tmp | Out-Null

$fa = Join-Path $tmp 'OPHIRA_BOXA_20261115_120000'
$fb = Join-Path $tmp 'OPHIRA_BOXB_20261115_120000'
powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'make_fixture_case.ps1') -Dest $fa | Out-Null
Copy-Item $fa $fb -Recurse

# distinct fleet identities (host label comes from case.json Computer)
(Get-Content (Join-Path $fa 'case.json') -Raw) -replace 'FIXTURE-BOX', 'BOXA' | Set-Content (Join-Path $fa 'case.json') -Encoding utf8
(Get-Content (Join-Path $fb 'case.json') -Raw) -replace 'FIXTURE-BOX', 'BOXB' | Set-Content (Join-Path $fb 'case.json') -Encoding utf8

# sweep-1 verdicts: BOXA SUSPICIOUS(2), BOXB LIKELY(3)
@{ Level = 'SUSPICIOUS'; LevelRank = 2; ConfidencePercent = 40; Signals = @(); Caveats = @() } |
    ConvertTo-Json -Depth 4 | Set-Content (Join-Path $fa 'verdict.json') -Encoding utf8
@{ Level = 'LIKELY COMPROMISED'; LevelRank = 3; ConfidencePercent = 70; Signals = @(); Caveats = @() } |
    ConvertTo-Json -Depth 4 | Set-Content (Join-Path $fb 'verdict.json') -Encoding utf8

$fail = 0
function Check([string]$Name, [bool]$Ok) {
    if ($Ok) { Write-Host "  PASS  $Name" -ForegroundColor Green }
    else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:fail++ }
}

# ---- sweep 1: baseline ----
$o1 = powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'Ophira.ps1') -Mode Analyze -AnalyzePath $tmp 2>&1 | Out-String
Check 'S1: analyze completed' ($o1 -match 'FLEET|ANALYZ|Report')
Check 'S1: no trend block on first sweep' ($o1 -notmatch 'FLEET TREND vs previous sweep')
$fh = Import-Csv (Join-Path $tmp 'fleet_hosts.csv')
Check 'S1: fleet_hosts has BOXA rank 2' (@($fh | Where-Object { $_.Host -eq 'BOXA' -and $_.VerdictRank -eq '2' }).Count -eq 1)
Check 'S1: fleet_hosts has BOXB rank 3' (@($fh | Where-Object { $_.Host -eq 'BOXB' -and $_.VerdictRank -eq '3' }).Count -eq 1)
$fc = Import-Csv (Join-Path $tmp 'fleet_campaigns.csv')
$fcCount = @($fc).Count
Check ('S1: campaigns exported (' + $fcCount + ' rows)') ($fcCount -ge 1)
Check 'S1: no fleet_trend.csv yet' (-not (Test-Path (Join-Path $tmp 'fleet_trend.csv')))

# ---- mutate between sweeps ----
# BOXA escalates SUSPICIOUS -> LIKELY COMPROMISED
@{ Level = 'LIKELY COMPROMISED'; LevelRank = 3; ConfidencePercent = 72; Signals = @(); Caveats = @() } |
    ConvertTo-Json -Depth 4 | Set-Content (Join-Path $fa 'verdict.json') -Encoding utf8
# a NEW hash appears on BOTH hosts -> shared indicator not present in sweep 1
$phHeader = 'SHA256,Path,Name,Source'
$phRow = 'aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa7777bbbb8888cccc9,C:\Device\HarddiskVolume3\Users\jsmith\dropper2.exe,dropper2.exe,amcache'
Set-Content (Join-Path $fa 'csv\volatile\process_hashes.csv') "$phHeader`r`n$phRow" -Encoding utf8
Set-Content (Join-Path $fb 'csv\volatile\process_hashes.csv') "$phHeader`r`n$phRow" -Encoding utf8

# ---- sweep 2: trend fires ----
$o2 = powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'Ophira.ps1') -Mode Analyze -AnalyzePath $tmp 2>&1 | Out-String
Check 'S2: trend console block present' ($o2 -match 'FLEET TREND vs previous sweep')
Check 'S2: escalation line in console' ($o2 -match 'Escalated')
$ft = Import-Csv (Join-Path $tmp 'fleet_trend.csv')
Check 'S2: fleet_trend.csv exists with rows' (@($ft).Count -ge 2)
Check 'S2: Escalated row for BOXA' (@($ft | Where-Object { $_.Change -eq 'Escalated' -and $_.About -eq 'BOXA' }).Count -eq 1)
Check 'S2: escalation detail carries old -> new' (@($ft | Where-Object { $_.Change -eq 'Escalated' } | Where-Object { $_.Detail -match 'SUSPICIOUS.*->.*LIKELY' }).Count -eq 1)
Check 'S2: NewSharedIndicator row' (@($ft | Where-Object { $_.Change -eq 'NewSharedIndicator' }).Count -eq 1)

# HTML section + csv link
$rep = Get-ChildItem $tmp -Filter '*.html' -Recurse | Select-Object -First 1
Check 'S2: report html exists' ($null -ne $rep)
if ($rep) {
    $h = Get-Content $rep.FullName -Raw
    Check 'S2: HTML fleet trend section' ($h -match 'Fleet trend \(vs previous sweep\)')
    Check 'S2: HTML links fleet_trend.csv' ($h -match 'fleet_trend\.csv')
}

Write-Host ''
if ($fail -gt 0) { Write-Host "E2E FAILED: $fail check(s)" -ForegroundColor Red; exit 1 }
Write-Host 'FLEET TREND E2E: ALL PASS' -ForegroundColor Green
exit 0
